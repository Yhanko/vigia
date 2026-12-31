package metrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// ProcessMetricBatchArgs is the durable River job payload enqueued by metric
// push ingestion or pull collectors and consumed by the worker (ADR-004, ADR-007).
// Tenant, project, and environment come strictly from the verified credential or collector.
type ProcessMetricBatchArgs struct {
	OrganizationID string `json:"organization_id" river:"unique"`
	ProjectID      string `json:"project_id" river:"unique"`
	EnvironmentID  string `json:"environment_id,omitempty"`
	Source         string `json:"source"`
	// IdempotencyKey, when set, makes the queue refuse a second batch with the
	// same key in the same project (CTO #104).
	IdempotencyKey string                  `json:"idempotency_key,omitempty" river:"unique"`
	Points         []NormalizedMetricPoint `json:"points"`
}

// Kind implements river.JobArgs.
func (ProcessMetricBatchArgs) Kind() string { return "metrics.process_batch" }

// InsertOpts pins metric batch processing to the ingest queue with 5 attempts.
func (ProcessMetricBatchArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueIngest,
		MaxAttempts: 5,
	}
}

// ProcessTelemetryEventBatchArgs is the durable River job payload for generic
// telemetry events (ADR-016).
type ProcessTelemetryEventBatchArgs struct {
	OrganizationID string `json:"organization_id" river:"unique"`
	ProjectID      string `json:"project_id" river:"unique"`
	EnvironmentID  string `json:"environment_id,omitempty"`
	Source         string `json:"source"`
	// IdempotencyKey, when set, makes the queue refuse a second batch with the
	// same key in the same project (CTO #104).
	IdempotencyKey string                     `json:"idempotency_key,omitempty" river:"unique"`
	Events         []NormalizedTelemetryEvent `json:"events"`
}

// Kind implements river.JobArgs.
func (ProcessTelemetryEventBatchArgs) Kind() string { return "metrics.process_event_batch" }

// InsertOpts pins generic event batch processing to the ingest queue with 5 attempts.
func (ProcessTelemetryEventBatchArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueIngest,
		MaxAttempts: 5,
	}
}

// TelemetryRetentionSweepArgs triggers daily drop_chunks (30d/90d/30d) and
// 7-day dedup ledger cleanup on the maintenance queue.
type TelemetryRetentionSweepArgs struct{}

// Kind implements river.JobArgs.
func (TelemetryRetentionSweepArgs) Kind() string { return "metrics.retention_sweep" }

// InsertOpts pins retention sweeps to the maintenance queue with uniqueness.
func (TelemetryRetentionSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueMaintenance,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByPeriod: 30 * time.Minute,
		},
	}
}

// Enqueuer abstracts durable job insertion for metrics and telemetry events.
type Enqueuer interface {
	EnqueueMetricBatch(ctx context.Context, args ProcessMetricBatchArgs) error
	EnqueueTelemetryEventBatch(ctx context.Context, args ProcessTelemetryEventBatchArgs) error
	EnqueueMetricBatchTx(ctx context.Context, tx pgx.Tx, args ProcessMetricBatchArgs) error
	EnqueueTelemetryEventBatchTx(ctx context.Context, tx pgx.Tx, args ProcessTelemetryEventBatchArgs) error
}

// RiverEnqueuer adapts *river.Client[pgx.Tx] to Enqueuer.
type RiverEnqueuer struct {
	Client *river.Client[pgx.Tx]
}

// insertBatch stores one batch. With an idempotency key the check and the
// insertion are one atomic step in PostgreSQL, so a key is used only if its
// batch is stored, and only one of several simultaneous requests stores it.
func (e RiverEnqueuer) insertBatch(ctx context.Context, args river.JobArgs, idempotencyKey string) error {
	if e.Client == nil {
		return ErrServiceUnavailable
	}
	if idempotencyKey == "" {
		_, err := e.Client.Insert(ctx, args, nil)
		return err
	}
	res, err := e.Client.Insert(ctx, args, &river.InsertOpts{UniqueOpts: river.UniqueOpts{ByArgs: true}})
	if err != nil {
		return err
	}
	if res.UniqueSkippedAsDuplicate {
		return ErrDuplicateBatch
	}
	return nil
}

// EnqueueMetricBatch inserts ProcessMetricBatchArgs into River.
func (e RiverEnqueuer) EnqueueMetricBatch(ctx context.Context, args ProcessMetricBatchArgs) error {
	return e.insertBatch(ctx, args, args.IdempotencyKey)
}

// EnqueueTelemetryEventBatch inserts ProcessTelemetryEventBatchArgs into River.
func (e RiverEnqueuer) EnqueueTelemetryEventBatch(ctx context.Context, args ProcessTelemetryEventBatchArgs) error {
	return e.insertBatch(ctx, args, args.IdempotencyKey)
}

// EnqueueMetricBatchTx inserts ProcessMetricBatchArgs inside an existing pgx.Tx
// (used by Phase 6 pull collectors to commit cursor + enqueue atomically).
func (e RiverEnqueuer) EnqueueMetricBatchTx(ctx context.Context, tx pgx.Tx, args ProcessMetricBatchArgs) error {
	if e.Client == nil {
		return ErrServiceUnavailable
	}
	_, err := e.Client.InsertTx(ctx, tx, args, nil)
	return err
}

// EnqueueTelemetryEventBatchTx inserts ProcessTelemetryEventBatchArgs inside an existing pgx.Tx.
func (e RiverEnqueuer) EnqueueTelemetryEventBatchTx(ctx context.Context, tx pgx.Tx, args ProcessTelemetryEventBatchArgs) error {
	if e.Client == nil {
		return ErrServiceUnavailable
	}
	_, err := e.Client.InsertTx(ctx, tx, args, nil)
	return err
}

// ProcessMetricBatchWorker consumes metrics.process_batch jobs from River.
type ProcessMetricBatchWorker struct {
	river.WorkerDefaults[ProcessMetricBatchArgs]
	svc *Service
}

// NewProcessMetricBatchWorker constructs the metric batch River worker.
func NewProcessMetricBatchWorker(svc *Service) *ProcessMetricBatchWorker {
	return &ProcessMetricBatchWorker{svc: svc}
}

// Work persists deduplicated metric points and updates metrics_1m atomically.
func (w *ProcessMetricBatchWorker) Work(ctx context.Context, job *river.Job[ProcessMetricBatchArgs]) error {
	if w.svc == nil {
		return errors.New("metrics worker: service is nil")
	}
	_, err := w.svc.ProcessMetricBatch(ctx, job.Args)
	return err
}

// ProcessTelemetryEventBatchWorker consumes metrics.process_event_batch jobs from River.
type ProcessTelemetryEventBatchWorker struct {
	river.WorkerDefaults[ProcessTelemetryEventBatchArgs]
	svc *Service
}

// NewProcessTelemetryEventBatchWorker constructs the telemetry event batch River worker.
func NewProcessTelemetryEventBatchWorker(svc *Service) *ProcessTelemetryEventBatchWorker {
	return &ProcessTelemetryEventBatchWorker{svc: svc}
}

// Work persists deduplicated generic telemetry events into telemetry_events.
func (w *ProcessTelemetryEventBatchWorker) Work(ctx context.Context, job *river.Job[ProcessTelemetryEventBatchArgs]) error {
	if w.svc == nil {
		return errors.New("metrics event worker: service is nil")
	}
	_, err := w.svc.ProcessTelemetryEventBatch(ctx, job.Args)
	return err
}

// TelemetryRetentionSweepWorker runs daily telemetry retention and dedup cleanup.
type TelemetryRetentionSweepWorker struct {
	river.WorkerDefaults[TelemetryRetentionSweepArgs]
	svc    *Service
	logger *slog.Logger
}

// NewTelemetryRetentionSweepWorker constructs the retention sweep River worker.
func NewTelemetryRetentionSweepWorker(svc *Service, logger *slog.Logger) *TelemetryRetentionSweepWorker {
	if logger == nil {
		logger = slog.Default()
	}
	return &TelemetryRetentionSweepWorker{svc: svc, logger: logger}
}

// Work drops expired telemetry chunks and purges old 7-day dedup rows.
func (w *TelemetryRetentionSweepWorker) Work(ctx context.Context, _ *river.Job[TelemetryRetentionSweepArgs]) error {
	if w.svc == nil {
		return errors.New("metrics retention worker: service is nil")
	}
	rep, err := w.svc.RunRetentionSweep(ctx)
	if err != nil {
		return fmt.Errorf("telemetry retention sweep: %w", err)
	}
	w.logger.Info("telemetry retention sweep completed",
		"dropped_metrics_chunks", rep.DroppedMetricChunks,
		"dropped_metrics_1m_chunks", rep.DroppedMetric1mChunks,
		"dropped_event_chunks", rep.DroppedEventChunks,
		"deleted_metric_dedup_ids", rep.DeletedMetricDedupIDs,
		"deleted_event_dedup_ids", rep.DeletedEventDedupIDs,
	)
	return nil
}
