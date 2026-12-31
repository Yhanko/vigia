package issues

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

const (
	workerBatchMaxSize = 64
	workerBatchWindow  = 15 * time.Millisecond
	// workerMaxBatches limits how many organizations save a batch at the same
	// time, so that River always finds free connections in the worker's pool.
	workerMaxBatches = 8
)

type batchItem struct {
	args ingestion.ProcessErrorEventArgs
	done chan error
}

// ProcessErrorEventWorker consumes ingestion.process_error_event jobs on the
// ingest queue (ADR-004, TASKS 2.3, closes CTO #42 & #53).
//
// Jobs that run at the same time are saved together. Each organization has its
// own lane, and a lane saves one batch at a time: two batches of the same
// organization would only wait for each other's locks on the issues rows.
// While a batch is being saved the next one fills up, so batches grow with the
// load. River only marks a job complete after its transaction commits.
type ProcessErrorEventWorker struct {
	river.WorkerDefaults[ingestion.ProcessErrorEventArgs]
	svc     *Service
	batches chan struct{}
	mu      sync.Mutex
	lanes   map[string][]batchItem // by organization; present while it has a goroutine
}

// NewProcessErrorEventWorker constructs a ProcessErrorEventWorker.
func NewProcessErrorEventWorker(svc *Service) *ProcessErrorEventWorker {
	return &ProcessErrorEventWorker{
		svc: svc, batches: make(chan struct{}, workerMaxBatches), lanes: map[string][]batchItem{},
	}
}

// Work puts the event in its organization's lane and waits for the batch to
// commit.
func (w *ProcessErrorEventWorker) Work(ctx context.Context, job *river.Job[ingestion.ProcessErrorEventArgs]) error {
	item := batchItem{args: job.Args, done: make(chan error, 1)}
	org := job.Args.OrganizationID

	w.mu.Lock()
	items, running := w.lanes[org]
	w.lanes[org] = append(items, item)
	w.mu.Unlock()
	if !running {
		go w.runLane(org) //nolint:gosec // G118: a lane serves many jobs; one job's cancel must not stop it
	}

	select {
	case err := <-item.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// runLane saves an organization's events, batch by batch, until none are left.
func (w *ProcessErrorEventWorker) runLane(org string) {
	time.Sleep(workerBatchWindow)
	for {
		w.batches <- struct{}{}
		w.mu.Lock()
		items := w.lanes[org]
		if len(items) == 0 {
			delete(w.lanes, org)
			w.mu.Unlock()
			<-w.batches
			return
		}
		n := min(len(items), workerBatchMaxSize)
		w.lanes[org] = items[n:]
		w.mu.Unlock()
		w.flush(items[:n])
		<-w.batches
	}
}

func (w *ProcessErrorEventWorker) flush(items []batchItem) {
	args := make([]ingestion.ProcessErrorEventArgs, len(items))
	for i, it := range items {
		args[i] = it.args
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if _, err := w.svc.ProcessErrorEventBatch(flushCtx, args); err == nil {
		for _, it := range items {
			it.done <- nil
		}
		return
	}

	// Poison-pill isolation (CTO #58): if the micro-batch fails, replay each
	// event individually so valid events commit and only the invalid event fails.
	// Permanent ErrInvalidInput is wrapped in river.JobCancel (no retries).
	for _, it := range items {
		_, err := w.svc.ProcessErrorEvent(flushCtx, it.args)
		if errors.Is(err, ErrInvalidInput) {
			err = river.JobCancel(err)
		}
		it.done <- err
	}
}

// RetentionSweepArgs is the River job argument for periodic data retention
// sweeps on the maintenance queue (ADR-009 §3.5).
type RetentionSweepArgs struct{}

// Kind implements river.JobArgs.
func (RetentionSweepArgs) Kind() string { return "issues.retention_sweep" }

// InsertOpts pins retention sweeps to the maintenance queue.
func (RetentionSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueMaintenance,
		MaxAttempts: 3,
	}
}

// RetentionSweepWorker runs daily retention sweeps (drop_chunks + batch deletes).
type RetentionSweepWorker struct {
	river.WorkerDefaults[RetentionSweepArgs]
	svc *Service
}

// NewRetentionSweepWorker constructs a RetentionSweepWorker.
func NewRetentionSweepWorker(svc *Service) *RetentionSweepWorker {
	return &RetentionSweepWorker{svc: svc}
}

// Work runs an idempotent retention sweep.
func (w *RetentionSweepWorker) Work(ctx context.Context, _ *river.Job[RetentionSweepArgs]) error {
	_, err := w.svc.RunRetentionSweep(ctx)
	return err
}
