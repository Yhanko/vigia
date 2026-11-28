package issues

import (
	"context"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// ProcessErrorEventWorker consumes ingestion.process_error_event jobs on the
// ingest queue (ADR-004, TASKS 2.3, closes CTO #42).
type ProcessErrorEventWorker struct {
	river.WorkerDefaults[ingestion.ProcessErrorEventArgs]
	svc *Service
}

// NewProcessErrorEventWorker constructs a ProcessErrorEventWorker.
func NewProcessErrorEventWorker(svc *Service) *ProcessErrorEventWorker {
	return &ProcessErrorEventWorker{svc: svc}
}

// Work processes a single error event idempotently inside WithTenantTx.
func (w *ProcessErrorEventWorker) Work(ctx context.Context, job *river.Job[ingestion.ProcessErrorEventArgs]) error {
	_, err := w.svc.ProcessErrorEvent(ctx, job.Args)
	return err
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
