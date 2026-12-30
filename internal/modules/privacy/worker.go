package privacy

import (
	"context"
	"errors"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// ProcessRequestArgs identifies one queued export or erasure. It carries no
// personal data: River keeps discarded jobs for days.
type ProcessRequestArgs struct {
	OrganizationID string `json:"organization_id"`
	RequestID      string `json:"request_id"`
}

// Kind implements river.JobArgs.
func (ProcessRequestArgs) Kind() string { return "privacy.process_request" }

// InsertOpts sends the job to the maintenance queue.
func (ProcessRequestArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueMaintenance, MaxAttempts: 4}
}

// ProcessRequestWorker runs exports and erasures.
type ProcessRequestWorker struct {
	river.WorkerDefaults[ProcessRequestArgs]
	svc *Service
}

// NewProcessRequestWorker builds a ProcessRequestWorker.
func NewProcessRequestWorker(svc *Service) *ProcessRequestWorker {
	return &ProcessRequestWorker{svc: svc}
}

// Timeout allows the largest export (one month of events).
func (*ProcessRequestWorker) Timeout(*river.Job[ProcessRequestArgs]) time.Duration {
	return 30 * time.Minute
}

// Work implements river.Worker. The last failed attempt marks the request as
// failed, so the customer is not left waiting.
func (w *ProcessRequestWorker) Work(ctx context.Context, job *river.Job[ProcessRequestArgs]) error {
	err := w.svc.ProcessRequest(ctx, job.Args.OrganizationID, job.Args.RequestID)
	if err == nil || job.Attempt < job.MaxAttempts {
		return err
	}
	failCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return errors.Join(err, w.svc.FailRequest(failCtx, job.Args.OrganizationID, job.Args.RequestID))
}

// CleanupArgs is the periodic end-of-life job.
type CleanupArgs struct{}

// Kind implements river.JobArgs.
func (CleanupArgs) Kind() string { return "privacy.cleanup" }

// InsertOpts sends the job to the maintenance queue.
func (CleanupArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueMaintenance, MaxAttempts: 3}
}

// CleanupWorker runs Service.Cleanup.
type CleanupWorker struct {
	river.WorkerDefaults[CleanupArgs]
	svc *Service
}

// NewCleanupWorker builds a CleanupWorker.
func NewCleanupWorker(svc *Service) *CleanupWorker { return &CleanupWorker{svc: svc} }

// Timeout allows the purge of a large organization; the rest waits for the next run.
func (*CleanupWorker) Timeout(*river.Job[CleanupArgs]) time.Duration { return 20 * time.Minute }

// Work implements river.Worker.
func (w *CleanupWorker) Work(ctx context.Context, _ *river.Job[CleanupArgs]) error {
	rep, err := w.svc.Cleanup(ctx)
	if rep != (CleanupReport{}) {
		w.svc.logger.InfoContext(ctx, "data cleanup",
			"organizations", rep.PurgedOrganizations, "projects", rep.PurgedProjects,
			"rows", rep.DeletedRows, "objects", rep.OrphanObjects)
	}
	return err
}
