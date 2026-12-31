package monitors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// ScheduleInterval is how often due monitors are looked for.
const ScheduleInterval = 10 * time.Second

const claimBatch = 500

// CheckArgs is one check of one monitor, worked by the fetcher.
type CheckArgs struct {
	OrganizationID string    `json:"organization_id"`
	MonitorID      string    `json:"monitor_id"`
	ScheduledAt    time.Time `json:"scheduled_at"`
	Manual         bool      `json:"manual,omitempty"`
}

// Kind implements river.JobArgs.
func (CheckArgs) Kind() string { return "monitors.check" }

// InsertOpts sends checks to the fetcher's queue.
func (CheckArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue: jobs.QueueChecks, MaxAttempts: jobs.MaxAttemptsChecks,
		UniqueOpts: river.UniqueOpts{ByArgs: true},
	}
}

// ScheduleArgs looks for due monitors. It uses the alerts queue because a long
// export or retention job may hold the maintenance one for minutes.
type ScheduleArgs struct{}

// Kind implements river.JobArgs.
func (ScheduleArgs) Kind() string { return "monitors.schedule" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (ScheduleArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueAlerts, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: ScheduleInterval}}
}

// MonitorRetentionArgs drops results older than 31 days.
type MonitorRetentionArgs struct{}

// Kind implements river.JobArgs.
func (MonitorRetentionArgs) Kind() string { return "monitors.retention" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (MonitorRetentionArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueMaintenance, MaxAttempts: jobs.MaxAttemptsMaintenance}
}

// RiverEnqueuer adapts a River client to Enqueuer.
type RiverEnqueuer struct{ Client *river.Client[pgx.Tx] }

// EnqueueChecksTx implements Enqueuer.
func (e RiverEnqueuer) EnqueueChecksTx(ctx context.Context, tx pgx.Tx, checks []CheckArgs) error {
	params := make([]river.InsertManyParams, len(checks))
	for i, c := range checks {
		params[i] = river.InsertManyParams{Args: c}
	}
	_, err := e.Client.InsertManyTx(ctx, tx, params)
	return err
}

// Scheduler finds due monitors and enqueues their checks (worker process).
type Scheduler struct {
	Pool     *pgxpool.Pool
	Enqueuer Enqueuer
	Clock    clock.Clock
}

// Run enqueues every check that is due and returns how many.
func (s Scheduler) Run(ctx context.Context) (int, error) {
	total := 0
	for {
		n := 0
		err := database.WithTx(ctx, s.Pool, func(tx pgx.Tx) error {
			due, err := sqlcgen.New(tx).ClaimDueMonitors(ctx, claimBatch)
			if err != nil || len(due) == 0 {
				return err
			}
			n = len(due)
			now := s.Clock.Now().UTC().Truncate(time.Microsecond)
			checks := make([]CheckArgs, n)
			for i, d := range due {
				checks[i] = CheckArgs{OrganizationID: d.OrganizationID.String(), MonitorID: d.MonitorID.String(), ScheduledAt: now}
			}
			return s.Enqueuer.EnqueueChecksTx(ctx, tx, checks)
		})
		if err != nil {
			return total, fmt.Errorf("schedule monitor checks: %w", err)
		}
		total += n
		if n < claimBatch {
			return total, nil
		}
	}
}

// ScheduleWorker runs the Scheduler.
type ScheduleWorker struct {
	river.WorkerDefaults[ScheduleArgs]
	Scheduler Scheduler
}

// Work implements river.Worker.
func (w *ScheduleWorker) Work(ctx context.Context, _ *river.Job[ScheduleArgs]) error {
	_, err := w.Scheduler.Run(ctx)
	return err
}

// RetentionWorker drops old results.
type RetentionWorker struct {
	river.WorkerDefaults[MonitorRetentionArgs]
	Pool *pgxpool.Pool
}

// Work implements river.Worker.
func (w *RetentionWorker) Work(ctx context.Context, _ *river.Job[MonitorRetentionArgs]) error {
	_, err := sqlcgen.New(w.Pool).DropOldMonitorChunks(ctx)
	return err
}

// Checker works checks in the fetcher process.
type Checker struct {
	pool      *pgxpool.Pool
	probe     func(ctx context.Context, t Target) (Outcome, error)
	incidents Incidents
	clk       clock.Clock
	logger    *slog.Logger
}

// Probe makes the request of a check. Prober is the real one.
type Probe interface {
	Check(ctx context.Context, t Target) (Outcome, error)
}

// NewChecker returns a Checker. A nil incidents keeps monitor state without
// opening incidents.
func NewChecker(pool *pgxpool.Pool, prober Probe, incidents Incidents, clk clock.Clock, logger *slog.Logger) *Checker {
	if incidents == nil {
		incidents = noIncidents{}
	}
	return &Checker{pool: pool, probe: prober.Check, incidents: incidents, clk: clk, logger: logger}
}

// CheckWorker runs the Checker. It keeps River's default timeout, as every job
// worked outside the worker process must (jobs.AddRescueOnly); that is why
// (retries+1) x timeout is limited to maxCheckTime.
type CheckWorker struct {
	river.WorkerDefaults[CheckArgs]
	Checker *Checker
}

// Work implements river.Worker.
func (w *CheckWorker) Work(ctx context.Context, job *river.Job[CheckArgs]) error {
	return w.Checker.Run(ctx, job.Args)
}

// Run makes one check and records it. Running it again changes nothing.
func (c *Checker) Run(ctx context.Context, args CheckArgs) error {
	tenant, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return river.JobCancel(fmt.Errorf("monitor check: %w", err))
	}
	org, id, err := parseIDs(args.OrganizationID, args.MonitorID)
	if err != nil {
		return river.JobCancel(fmt.Errorf("monitor check: %w", err))
	}
	var m sqlcgen.Monitor
	err = database.WithTenantTx(ctx, c.pool, tenant, func(tx pgx.Tx) (err error) {
		m, err = sqlcgen.New(tx).GetMonitor(ctx, sqlcgen.GetMonitorParams{OrganizationID: org, ID: id})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return fmt.Errorf("load monitor: %w", err)
	}
	// After an outage of the fetcher, old checks say nothing about the present.
	stale := c.clk.Now().Sub(args.ScheduledAt) > time.Duration(m.IntervalSeconds)*time.Second
	if stale || (!m.Enabled && !args.Manual) {
		return nil
	}

	out, err := c.probe(ctx, targetOf(m))
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	var publish Publish
	if err := database.WithTenantTx(ctx, c.pool, tenant, func(tx pgx.Tx) (err error) {
		publish, err = c.record(ctx, tx, m.Url, args, out, org, id)
		return err
	}); err != nil {
		return err
	}
	if publish != nil {
		publish(ctx)
	}
	return nil
}

func (c *Checker) record(ctx context.Context, tx pgx.Tx, probedURL string, args CheckArgs, out Outcome, org, id pgtype.UUID) (Publish, error) {
	q := sqlcgen.New(tx)
	m, err := q.GetMonitorForUpdate(ctx, sqlcgen.GetMonitorForUpdateParams{OrganizationID: org, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Changed or disabled while the request was in flight: the result is about
	// something else.
	if m.Url != probedURL || (!m.Enabled && !args.Manual) {
		return nil, nil
	}
	scope := scopeOf(m)
	maintenance, err := c.incidents.InMaintenance(ctx, tx, scope, args.ScheduledAt)
	if err != nil {
		return nil, fmt.Errorf("maintenance window: %w", err)
	}
	status := StateUp
	if !out.Up {
		status = StateDown
	}
	at := pgtype.Timestamptz{Time: args.ScheduledAt, Valid: true}
	inserted, err := q.InsertMonitorCheckResult(ctx, sqlcgen.InsertMonitorCheckResultParams{
		CheckedAt: at, OrganizationID: org, ProjectID: m.ProjectID, MonitorID: id, Status: status,
		HttpStatus: optional(int32(out.HTTPStatus)),                        //nolint:gosec // an HTTP status fits
		LatencyMs:  int32(min(out.Latency.Milliseconds(), 600_000)),        //nolint:gosec // G115: limited to ten minutes
		ErrorCode:  optional(out.ErrorCode), Attempts: int32(out.Attempts), //nolint:gosec // at most 4
		Maintenance: maintenance, Manual: args.Manual,
	})
	if err != nil {
		return nil, fmt.Errorf("save result: %w", err)
	}
	outOfOrder := m.LastCheckedAt.Valid && !args.ScheduledAt.After(m.LastCheckedAt.Time)
	if inserted == 0 || args.Manual || maintenance || outOfOrder {
		return nil, nil
	}

	var publish Publish
	next, change := monitorState{m.State, m.ConsecutiveFailures, m.ConsecutiveSuccesses}.
		next(out.Up, m.FailureThreshold, m.RecoveryThreshold)
	changedAt := m.StateChangedAt
	if next.name != m.State {
		changedAt = at
	}
	if err := q.SetMonitorState(ctx, sqlcgen.SetMonitorStateParams{
		OrganizationID: org, ID: id, State: next.name, ConsecutiveFailures: next.failures,
		ConsecutiveSuccesses: next.successes, StateChangedAt: changedAt, LastCheckedAt: at,
	}); err != nil {
		return nil, fmt.Errorf("save state: %w", err)
	}
	switch key := dedupKey(m.ID); {
	case change == wentDown:
		publish, err = c.incidents.Open(ctx, tx, OpenInput{
			Scope: scope, SourceType: "monitor", SourceID: uuid.UUID(m.ID.Bytes), DedupKey: key,
			Title: m.Name + " is down", Severity: m.Severity, OccurredAt: args.ScheduledAt,
		})
	case change == recovered:
		publish, err = c.incidents.Recover(ctx, tx, scope.OrganizationID, key, args.ScheduledAt)
	case next.name == StateDown && !out.Up:
		publish, err = c.incidents.StillDown(ctx, tx, scope.OrganizationID, key, args.ScheduledAt)
	}
	if err != nil {
		return nil, fmt.Errorf("incident: %w", err)
	}
	if change != noTransition {
		c.logger.InfoContext(ctx, "monitor changed state",
			"organization_id", args.OrganizationID, "monitor_id", args.MonitorID, "state", next.name, "error_code", out.ErrorCode)
	}
	return publish, nil
}

func targetOf(m sqlcgen.Monitor) Target {
	t := Target{
		URL: m.Url, Method: m.Method, Timeout: time.Duration(m.TimeoutMs) * time.Millisecond,
		Retries: int(m.Retries), ExpectedStatuses: m.ExpectedStatuses, FollowRedirects: m.FollowRedirects,
	}
	if m.ExpectedContent != nil {
		t.ExpectedContent = *m.ExpectedContent
	}
	return t
}

func scopeOf(m sqlcgen.Monitor) Scope {
	s := Scope{OrganizationID: uuid.UUID(m.OrganizationID.Bytes), ProjectID: uuid.UUID(m.ProjectID.Bytes)}
	if m.EnvironmentID.Valid {
		env := uuid.UUID(m.EnvironmentID.Bytes)
		s.EnvironmentID = &env
	}
	return s
}

// optional returns nil for the zero value, which is stored as NULL.
func optional[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}
