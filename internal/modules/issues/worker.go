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
	workerBatchMaxSize = 16
	workerBatchWindow  = 15 * time.Millisecond
)

type batchItem struct {
	args ingestion.ProcessErrorEventArgs
	done chan error
}

// ProcessErrorEventWorker consumes ingestion.process_error_event jobs on the
// ingest queue (ADR-004, TASKS 2.3, closes CTO #42 & #53).
// Concurrent jobs are transparently coalesced into micro-batches (<= 32 events
// or <= 20ms) and committed via ProcessErrorEventBatch so hot fingerprints
// update each issues row once per batch while River only marks jobs complete
// after the PostgreSQL transaction commits.
type ProcessErrorEventWorker struct {
	river.WorkerDefaults[ingestion.ProcessErrorEventArgs]
	svc   *Service
	mu    sync.Mutex
	queue []batchItem
	timer *time.Timer
}

// NewProcessErrorEventWorker constructs a ProcessErrorEventWorker.
func NewProcessErrorEventWorker(svc *Service) *ProcessErrorEventWorker {
	return &ProcessErrorEventWorker{svc: svc}
}

// Work enqueues the event into the in-process micro-batcher and waits for the
// durable PostgreSQL batch transaction to commit before returning to River.
func (w *ProcessErrorEventWorker) Work(ctx context.Context, job *river.Job[ingestion.ProcessErrorEventArgs]) error {
	ch := make(chan error, 1)

	w.mu.Lock()
	w.queue = append(w.queue, batchItem{args: job.Args, done: ch})
	if len(w.queue) >= workerBatchMaxSize {
		items := w.takeLocked()
		w.mu.Unlock()
		go w.flush(items) //nolint:gosec // G118: batch serves multiple River jobs; must not cancel on single-job cancel
	} else {
		if w.timer == nil {
			w.timer = time.AfterFunc(workerBatchWindow, func() {
				w.mu.Lock()
				items := w.takeLocked()
				w.mu.Unlock()
				if len(items) > 0 {
					w.flush(items)
				}
			})
		}
		w.mu.Unlock()
	}

	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *ProcessErrorEventWorker) takeLocked() []batchItem {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	items := w.queue
	w.queue = nil
	return items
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
