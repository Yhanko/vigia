package collectors

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// RunCollectorArgs executes a single pull collector inside `vigia fetcher`
// on the `collectors` queue (ADR-012 §3.1).
type RunCollectorArgs struct {
	OrganizationID string `json:"organization_id"`
	CollectorID    string `json:"collector_id"`
}

// Kind implements river.JobArgs.
func (RunCollectorArgs) Kind() string { return "collectors.run" }

// InsertOpts pins execution to the `collectors` queue with uniqueness.
func (RunCollectorArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueCollectors,
		MaxAttempts: 2,
		UniqueOpts: river.UniqueOpts{
			ByArgs:   true,
			ByPeriod: 30 * time.Second,
		},
	}
}

// ScheduleDueCollectorsArgs periodically discovers due collectors via
// list_due_collectors() and enqueues RunCollectorArgs on `collectors`.
type ScheduleDueCollectorsArgs struct{}

// Kind implements river.JobArgs.
func (ScheduleDueCollectorsArgs) Kind() string { return "collectors.schedule_due" }

// InsertOpts pins scheduler discovery to `collectors` queue with 30s uniqueness.
func (ScheduleDueCollectorsArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueCollectors,
		MaxAttempts: 1,
		UniqueOpts: river.UniqueOpts{
			ByPeriod: 30 * time.Second,
		},
	}
}

// RiverEnqueuer adapts *river.Client[pgx.Tx] to JobEnqueuer.
type RiverEnqueuer struct {
	Client *river.Client[pgx.Tx]
}

// EnqueueCollectorRun inserts RunCollectorArgs into River.
func (e RiverEnqueuer) EnqueueCollectorRun(ctx context.Context, orgID, collectorID string) error {
	if e.Client == nil {
		return ErrServiceUnavailable
	}
	_, err := e.Client.Insert(ctx, RunCollectorArgs{
		OrganizationID: orgID,
		CollectorID:    collectorID,
	}, nil)
	return err
}

// busyRetryDelay is how long a run waits when its organization already has the
// maximum number of collectors running.
const busyRetryDelay = 10 * time.Second

// RunCollectorWorker executes pull collectors inside `vigia fetcher`.
type RunCollectorWorker struct {
	river.WorkerDefaults[RunCollectorArgs]
	svc *Service
}

// NewRunCollectorWorker constructs the River worker for collectors.run.
func NewRunCollectorWorker(svc *Service) *RunCollectorWorker {
	return &RunCollectorWorker{svc: svc}
}

// Work executes one pull cycle for job.Args.CollectorID.
func (w *RunCollectorWorker) Work(ctx context.Context, job *river.Job[RunCollectorArgs]) error {
	if w.svc == nil {
		return errors.New("collectors worker: service is nil")
	}
	tid, err := database.ParseTenantID(job.Args.OrganizationID)
	if err != nil {
		return err
	}
	err = w.svc.ExecuteCollector(ctx, tid, job.Args.CollectorID)
	if errors.Is(err, ErrBusy) {
		return river.JobSnooze(busyRetryDelay)
	}
	return err
}

// ScheduleDueCollectorsWorker discovers due collectors via SECURITY DEFINER
// list_due_collectors() and enqueues RunCollectorArgs jobs.
type ScheduleDueCollectorsWorker struct {
	river.WorkerDefaults[ScheduleDueCollectorsArgs]
	pool     *pgxpool.Pool
	enqueuer JobEnqueuer
	logger   *slog.Logger
}

// NewScheduleDueCollectorsWorker constructs the periodic collector dispatcher.
func NewScheduleDueCollectorsWorker(pool *pgxpool.Pool, enqueuer JobEnqueuer, logger *slog.Logger) *ScheduleDueCollectorsWorker {
	if logger == nil {
		logger = slog.Default()
	}
	return &ScheduleDueCollectorsWorker{pool: pool, enqueuer: enqueuer, logger: logger}
}

// Work queries list_due_collectors() and enqueues a job for each due collector.
func (w *ScheduleDueCollectorsWorker) Work(ctx context.Context, _ *river.Job[ScheduleDueCollectorsArgs]) error {
	if w.pool == nil || w.enqueuer == nil {
		return nil
	}
	rows, err := w.pool.Query(ctx, `SELECT organization_id, collector_id FROM list_due_collectors()`)
	if err != nil {
		return err
	}
	type dueRef struct {
		orgID uuid.UUID
		colID uuid.UUID
	}
	var due []dueRef
	for rows.Next() {
		var d dueRef
		if sErr := rows.Scan(&d.orgID, &d.colID); sErr != nil {
			rows.Close()
			return sErr
		}
		due = append(due, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range due {
		if eErr := w.enqueuer.EnqueueCollectorRun(ctx, d.orgID.String(), d.colID.String()); eErr != nil {
			w.logger.Warn("failed to enqueue due collector", "collector_id", d.colID.String(), "error", eErr)
		}
	}
	return nil
}
