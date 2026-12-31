// Package jobs provides the River durable job queue client, queue policies,
// observability counters, and ingest backpressure checks (ADR-004, TASKS 2.0).
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/Yhanko/vigia/internal/platform/metrics"
)

// Queue names and initial concurrency/attempt limits from ADR-004 §3.2 and ADR-012 §3.1.
const (
	QueueIngest        = "ingest"
	QueueAlerts        = "alerts"
	QueueNotifications = "notifications"
	QueueMaintenance   = "maintenance"
	QueueCollectors    = "collectors"
	QueueChecks        = "checks"
	// QueueTelemetry holds logs and spans, so a burst of them never delays
	// errors or metrics (ADR-006 §3.5).
	QueueTelemetry = "telemetry"

	// Ingest jobs mostly wait for their batch: this is how many events can be
	// in one, not how many connections are used.
	ConcurrencyIngest        = 64
	ConcurrencyAlerts        = 4
	ConcurrencyNotifications = 8
	ConcurrencyMaintenance   = 2
	ConcurrencyCollectors    = 10
	ConcurrencyChecks        = 16
	ConcurrencyTelemetry     = 4

	MaxAttemptsIngest        = 5
	MaxAttemptsAlerts        = 5
	MaxAttemptsNotifications = 8
	MaxAttemptsMaintenance   = 3
	MaxAttemptsCollectors    = 3
	MaxAttemptsChecks        = 3
	MaxAttemptsTelemetry     = 5

	// RescueAfter is how long a job of a killed process stays stuck before it
	// runs again. River never rescues a job that is still within its worker's
	// own Timeout, so longer jobs are safe.
	RescueAfter = 5 * time.Minute

	// Completed/cancelled/discarded job retention from ADR-004 §3.4.
	RetentionCompleted = 1 * time.Hour
	RetentionCancelled = 24 * time.Hour
	RetentionDiscarded = 7 * 24 * time.Hour

	// Backpressure thresholds from ADR-004 §3.5.
	BackpressureMaxAvailable = 50_000
	BackpressureMaxOldestAge = 5 * time.Minute
	backpressureCacheTTL     = 5 * time.Second
)

// Metrics tracks per-client job lifecycle counters (ADR-004 §3.6).
type Metrics struct {
	Inserted        atomic.Int64
	Completed       atomic.Int64
	Failed          atomic.Int64
	Discarded       atomic.Int64
	TotalDurationNS atomic.Int64
}

// Role selects which queues a River client processes.
type Role string

const (
	RoleInsertOnly Role = "insert_only"
	RoleWorker     Role = "worker"
	RoleDispatcher Role = "dispatcher"
	RoleFetcher    Role = "fetcher"
)

// ClientOptions configures a River client for API, worker, or dispatcher processes.
type ClientOptions struct {
	Pool         *pgxpool.Pool
	Role         Role
	Workers      *river.Workers
	PeriodicJobs []*river.PeriodicJob
	Logger       *slog.Logger
	Metrics      *Metrics
	// Middleware is installed on every client, insert-only ones included.
	Middleware []rivertype.Middleware
}

// NewClient constructs a River client with ADR-004 queue concurrency, retention,
// and structured logging.
func NewClient(opts ClientOptions) (*river.Client[pgx.Tx], error) {
	if opts.Pool == nil {
		return nil, errors.New("jobs: pgx pool is required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	cfg := &river.Config{
		Logger:                      logger,
		FetchCooldown:               10 * time.Millisecond,
		JobCleanerTimeout:           30 * time.Second,
		CompletedJobRetentionPeriod: RetentionCompleted,
		CancelledJobRetentionPeriod: RetentionCancelled,
		DiscardedJobRetentionPeriod: RetentionDiscarded,
		ReindexerSchedule:           nil,
		RescueStuckJobsAfter:        RescueAfter,
		Middleware:                  opts.Middleware,
	}

	// River elects one leader per database, whatever queues its clients work. The
	// leader enqueues only its own periodic jobs and discards stuck jobs of kinds
	// it does not know, so only the worker, which knows every kind, may lead.
	if opts.Role != RoleWorker {
		if len(opts.PeriodicJobs) > 0 {
			return nil, fmt.Errorf("jobs: periodic jobs must be registered in the worker, not in %q: only the worker can be River's leader", opts.Role)
		}
		cfg.LeaderElectionDisabled = true
	}

	switch opts.Role {
	case RoleInsertOnly:
		// Insert-only client (API process): no queues or workers.
	case RoleWorker:
		if opts.Workers == nil {
			opts.Workers = river.NewWorkers()
		}
		cfg.Workers = opts.Workers
		cfg.PeriodicJobs = opts.PeriodicJobs
		cfg.Queues = map[string]river.QueueConfig{
			QueueIngest:      {MaxWorkers: ConcurrencyIngest},
			QueueAlerts:      {MaxWorkers: ConcurrencyAlerts},
			QueueMaintenance: {MaxWorkers: ConcurrencyMaintenance},
			QueueTelemetry:   {MaxWorkers: ConcurrencyTelemetry},
		}
	case RoleDispatcher:
		if opts.Workers == nil {
			opts.Workers = river.NewWorkers()
		}
		cfg.Workers = opts.Workers
		cfg.Queues = map[string]river.QueueConfig{
			QueueNotifications: {MaxWorkers: ConcurrencyNotifications},
		}
	case RoleFetcher:
		if opts.Workers == nil {
			opts.Workers = river.NewWorkers()
		}
		cfg.Workers = opts.Workers
		cfg.Queues = map[string]river.QueueConfig{
			QueueCollectors: {MaxWorkers: ConcurrencyCollectors},
			QueueChecks:     {MaxWorkers: ConcurrencyChecks},
		}
	default:
		return nil, fmt.Errorf("jobs: unsupported role %q", opts.Role)
	}

	client, err := river.NewClient(riverpgxv5.New(opts.Pool), cfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: create river client: %w", err)
	}

	if opts.Metrics != nil && opts.Role != RoleInsertOnly {
		subCh, _ := client.Subscribe(
			river.EventKindJobCompleted,
			river.EventKindJobFailed,
			river.EventKindJobCancelled,
		)
		go observeEvents(subCh, opts.Metrics)
	}

	return client, nil
}

func observeEvents(ch <-chan *river.Event, m *Metrics) {
	for ev := range ch {
		if ev == nil || ev.Job == nil {
			continue
		}
		if ev.Job.AttemptedAt != nil && ev.Job.FinalizedAt != nil {
			if d := ev.Job.FinalizedAt.Sub(*ev.Job.AttemptedAt); d > 0 {
				m.TotalDurationNS.Add(d.Nanoseconds())
			}
		}
		switch ev.Kind {
		case river.EventKindJobCompleted:
			m.Completed.Add(1)
		case river.EventKindJobFailed:
			m.Failed.Add(1)
			if ev.Job.State == rivertype.JobStateDiscarded {
				m.Discarded.Add(1)
			}
		case river.EventKindJobCancelled:
			m.Discarded.Add(1)
		}
	}
}

// QueueStats holds depth and oldest available job age for a River queue.
type QueueStats struct {
	Available int64
	OldestAge time.Duration
}

// BackpressureChecker caches ingest queue depth/age for a few seconds so the
// ingestion hot path does not query PostgreSQL on every request (ADR-004 §3.5).
type BackpressureChecker struct {
	pool      *pgxpool.Pool
	queueName string
	maxAvail  int64
	maxAge    time.Duration
	cacheTTL  time.Duration

	mu        sync.Mutex
	checkedAt time.Time
	stats     QueueStats
}

// NewBackpressureChecker constructs a cached queue backpressure checker.
func NewBackpressureChecker(pool *pgxpool.Pool, queueName string) *BackpressureChecker {
	if queueName == "" {
		queueName = QueueIngest
	}
	return &BackpressureChecker{
		pool:      pool,
		queueName: queueName,
		maxAvail:  BackpressureMaxAvailable,
		maxAge:    BackpressureMaxOldestAge,
		cacheTTL:  backpressureCacheTTL,
	}
}

// IsOverloaded returns true when the queue exceeds ADR-004 §3.5 thresholds.
func (b *BackpressureChecker) IsOverloaded(ctx context.Context) (bool, QueueStats, error) {
	if b == nil || b.pool == nil {
		return false, QueueStats{}, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	if !b.checkedAt.IsZero() && now.Sub(b.checkedAt) < b.cacheTTL {
		return b.overloaded(b.stats), b.stats, nil
	}

	var avail int64
	var oldest *time.Time
	err := b.pool.QueryRow(ctx, `
		SELECT count(*), min(scheduled_at)
		FROM public.river_job
		WHERE queue = $1
		  AND state = 'available'
	`, b.queueName).Scan(&avail, &oldest)
	if err != nil {
		return false, QueueStats{}, fmt.Errorf("jobs: check backpressure: %w", err)
	}

	st := QueueStats{Available: avail}
	if oldest != nil {
		if age := now.Sub(*oldest); age > 0 {
			st.OldestAge = age
		}
	}
	b.stats = st
	b.checkedAt = now
	return b.overloaded(st), st, nil
}

func (b *BackpressureChecker) overloaded(st QueueStats) bool {
	return st.Available > b.maxAvail || st.OldestAge > b.maxAge
}

// QueueSnapshotter reads River queue depth for the platform's /metrics
// (README §14.1 "Fila"). river_job carries no tenant data in these columns,
// so the aggregate is safe to expose on the internal admin listener.
type QueueSnapshotter struct {
	Pool *pgxpool.Pool
}

// QueueSnapshot returns job counts per (queue, state) for the non-terminal
// states plus discarded (the DLQ), and the age of the oldest available job.
func (s QueueSnapshotter) QueueSnapshot(ctx context.Context) ([]metrics.QueueSample, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT queue,
		       state::text,
		       count(*),
		       COALESCE(EXTRACT(EPOCH FROM now() - min(scheduled_at)), 0)::float8
		FROM public.river_job
		WHERE state IN ('available', 'running', 'retryable', 'scheduled', 'discarded')
		GROUP BY queue, state
	`)
	if err != nil {
		return nil, fmt.Errorf("jobs: queue snapshot: %w", err)
	}
	defer rows.Close()

	var out []metrics.QueueSample
	for rows.Next() {
		var smp metrics.QueueSample
		var ageSeconds float64
		if err := rows.Scan(&smp.Queue, &smp.State, &smp.Count, &ageSeconds); err != nil {
			return nil, fmt.Errorf("jobs: scan queue snapshot: %w", err)
		}
		if ageSeconds > 0 {
			smp.OldestAge = time.Duration(ageSeconds * float64(time.Second))
		}
		out = append(out, smp)
	}
	return out, rows.Err()
}
