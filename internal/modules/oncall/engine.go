package oncall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

const (
	// Interval is how often the engine looks for levels that are due.
	Interval = 15 * time.Second
	// heldRetry is how often it checks whether a silence or a window ended.
	heldRetry = time.Minute
	batch     = 500
)

// Publisher sends real-time events after the commit.
type Publisher interface {
	PublishStreamEvent(ctx context.Context, ev alerts.MetricAlertStreamEvent)
}

// Engine tells the next level of every incident that waited too long.
type Engine struct {
	pool      *pgxpool.Pool
	notifier  *alerts.IncidentNotifier
	publisher Publisher // may be nil
	clk       clock.Clock
	logger    *slog.Logger
}

// NewEngine constructs an Engine.
func NewEngine(pool *pgxpool.Pool, notifier *alerts.IncidentNotifier, publisher Publisher, clk clock.Clock, logger *slog.Logger) *Engine {
	return &Engine{pool: pool, notifier: notifier, publisher: publisher, clk: clk, logger: logger}
}

// Run takes every step that is due and returns how many. One incident that
// fails does not stop the others: it is tried again in the next run.
func (e *Engine) Run(ctx context.Context) (int, error) {
	rows, err := e.pool.Query(ctx, `SELECT organization_id, incident_id FROM list_due_escalations($1, $2)`, e.clk.Now(), batch)
	if err != nil {
		return 0, fmt.Errorf("list due escalations: %w", err)
	}
	type due struct{ Org, Incident uuid.UUID }
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return 0, fmt.Errorf("list due escalations: %w", err)
	}
	steps := 0
	var failed []error
	for _, d := range list {
		// A level without anybody passes at once to the next one.
		for {
			moved, err := e.step(ctx, d.Org, d.Incident)
			if err != nil {
				failed = append(failed, fmt.Errorf("incident %s: %w", d.Incident, err))
			}
			if err != nil || !moved {
				break
			}
			steps++
		}
	}
	return steps, errors.Join(failed...)
}

// step takes one step of one incident in one transaction. It returns false
// when nothing was due, which is also what a second worker finds.
func (e *Engine) step(ctx context.Context, org, incident uuid.UUID) (moved bool, err error) {
	tenant, err := database.ParseTenantID(org.String())
	if err != nil {
		return false, err
	}
	var events []alerts.MetricAlertStreamEvent
	err = database.WithTenantTx(ctx, e.pool, tenant, func(tx pgx.Tx) error {
		// The incident first, as acknowledging does: whoever comes second sees
		// what the first one decided.
		inc, err := incidents.LockTx(ctx, tx, org, incident)
		if errors.Is(err, incidents.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock incident: %w", err)
		}
		now := e.clk.Now().UTC()
		st := state{org: org, incident: incident}
		err = tx.QueryRow(ctx, `
			SELECT level, round, held FROM incident_escalations
			WHERE organization_id = $1 AND incident_id = $2 AND status = 'active' AND next_at <= $3
			FOR UPDATE`, org, incident, now).Scan(&st.level, &st.round, &st.held)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock escalation: %w", err)
		}
		moved = true
		events, err = e.advanceTx(ctx, tx, inc, st, now)
		return err
	})
	if err != nil {
		return false, err
	}
	if e.publisher != nil {
		for _, ev := range events {
			e.publisher.PublishStreamEvent(ctx, ev)
		}
	}
	return moved, nil
}

// state is where an escalation is. level counts from 0 and is the next one to
// be told; round is how many times the whole policy already ran.
type state struct {
	org, incident uuid.UUID
	level, round  int
	held          bool
}

func (st state) saveTx(ctx context.Context, tx pgx.Tx, next time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE incident_escalations SET level = $3, round = $4, held = $5, next_at = $6, updated_at = now()
		WHERE organization_id = $1 AND incident_id = $2`, st.org, st.incident, st.level, st.round, st.held, next)
	if err != nil {
		return fmt.Errorf("save escalation: %w", err)
	}
	return nil
}

func (st state) endTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `UPDATE incident_escalations SET status = 'ended', updated_at = now() WHERE organization_id = $1 AND incident_id = $2`,
		st.org, st.incident)
	if err != nil {
		return fmt.Errorf("end escalation: %w", err)
	}
	return nil
}

func (e *Engine) advanceTx(ctx context.Context, tx pgx.Tx, inc incidents.Incident, st state, now time.Time) ([]alerts.MetricAlertStreamEvent, error) {
	if inc.Status != incidents.StatusOpen {
		return nil, st.endTx(ctx, tx)
	}
	policy, err := policyTx(ctx, tx, st.org)
	if err != nil {
		return nil, err
	}
	record := func(kind, body string, meta map[string]any) error {
		return incidents.RecordEscalationTx(ctx, tx, st.org, st.incident, kind, body, meta)
	}
	if !policy.Enabled || len(policy.Levels) == 0 {
		if err := record(incidents.EventEscalationEnded, "The escalation policy was turned off.", map[string]any{"reason": "policy_disabled"}); err != nil {
			return nil, err
		}
		return nil, st.endTx(ctx, tx)
	}
	if st.level >= len(policy.Levels) {
		st.level, st.round = 0, st.round+1
	}
	if st.round > policy.RepeatCount {
		if err := record(incidents.EventEscalationEnded, "Every level was told and nobody acknowledged the incident.", map[string]any{"reason": "exhausted"}); err != nil {
			return nil, err
		}
		return nil, st.endTx(ctx, tx)
	}

	reason, err := alerts.IncidentSuppressionTx(ctx, tx, inc, now)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		if !st.held {
			if err := record(incidents.EventNotificationSuppressed, "The escalation waits for the end of a silence or a maintenance window.", map[string]any{"channel": "escalation", "reason": reason}); err != nil {
				return nil, err
			}
		}
		st.held = true
		return nil, st.saveTx(ctx, tx, now.Add(heldRetry))
	}
	st.held = false

	level := policy.Levels[st.level]
	who, err := resolveTx(ctx, tx, st.org, level.Targets, now)
	if err != nil {
		return nil, err
	}
	queued, limited, events, err := e.notifier.EscalateTx(ctx, tx, alerts.NoticeOf(inc, alerts.TriggerEscalation, now), who.people, who.integrations)
	if err != nil {
		return nil, err
	}
	meta := map[string]any{"level": st.level + 1, "round": st.round + 1, "user_ids": who.people, "deliveries": queued}
	if limited > 0 {
		who.missing = append(who.missing, "hourly_limit")
	}
	if len(who.missing) > 0 {
		meta["missing"] = who.missing
	}
	last := st.level == len(policy.Levels)-1
	st.level++
	next := now.Add(time.Duration(level.WaitMinutes) * time.Minute)
	if queued > 0 {
		if err := record(incidents.EventEscalated, fmt.Sprintf("Level %d: %d person(s) and %d integration(s) told.", st.level, len(who.people), len(who.integrations)), meta); err != nil {
			return nil, err
		}
		return events, st.saveTx(ctx, tx, next)
	}
	if err := record(incidents.EventEscalationSkipped, fmt.Sprintf("Level %d has nobody to tell.", st.level), meta); err != nil {
		return nil, err
	}
	if !last || st.round == policy.RepeatCount {
		next = now // the next level, or the end; only a new round waits
	}
	return events, st.saveTx(ctx, tx, next)
}

// audience is who a level reaches now, and why some targets reach nobody.
type audience struct {
	people       []uuid.UUID
	integrations []alerts.SharedDestination
	missing      []string
}

func resolveTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, targets []Target, now time.Time) (audience, error) {
	var out audience
	candidates := map[uuid.UUID]string{} // person → what to record when they left
	var order []uuid.UUID
	add := func(user uuid.UUID, missing string) {
		if _, ok := candidates[user]; !ok {
			candidates[user] = missing
			order = append(order, user)
		}
	}
	var integrations map[uuid.UUID]alerts.SharedDestination
	for _, t := range targets {
		id, err := uuid.Parse(t.ID)
		if err != nil {
			out.missing = append(out.missing, "unknown_target")
			continue
		}
		switch t.Type {
		case TargetUser:
			add(id, "person_left")
		case TargetSchedule:
			found, err := schedulesTx(ctx, tx, org, &id, now)
			if err != nil {
				return audience{}, err
			}
			if len(found) == 0 {
				out.missing = append(out.missing, "schedule_removed")
				continue
			}
			r, err := found[0].rotation()
			if err != nil {
				return audience{}, err
			}
			if user, ok := onCall(r, found[0].overrides, now); ok {
				add(user, "person_left")
			} else {
				out.missing = append(out.missing, "empty_shift")
			}
		case TargetDestination:
			if integrations == nil {
				if integrations, err = integrationsTx(ctx, tx, org); err != nil {
					return audience{}, err
				}
			}
			d, ok := integrations[id]
			if !ok {
				out.missing = append(out.missing, "destination_removed")
			} else if !slices.Contains(out.integrations, d) {
				out.integrations = append(out.integrations, d)
			}
		default:
			out.missing = append(out.missing, "unknown_target")
		}
	}
	active, err := activePeopleTx(ctx, tx, org, order)
	if err != nil {
		return audience{}, err
	}
	out.people = []uuid.UUID{}
	for _, user := range order {
		if active[user] {
			out.people = append(out.people, user)
		} else {
			out.missing = append(out.missing, candidates[user])
		}
	}
	return out, nil
}

// EscalateArgs is the periodic job that runs the Engine.
type EscalateArgs struct{}

// Kind implements river.JobArgs.
func (EscalateArgs) Kind() string { return "oncall.escalate" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (EscalateArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueAlerts, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: Interval}}
}

// EscalateWorker runs the Engine.
type EscalateWorker struct {
	river.WorkerDefaults[EscalateArgs]
	Engine *Engine
}

// Work implements river.Worker.
func (w *EscalateWorker) Work(ctx context.Context, _ *river.Job[EscalateArgs]) error {
	n, err := w.Engine.Run(ctx)
	if n > 0 {
		w.Engine.logger.InfoContext(ctx, "incidents escalated", "steps", n)
	}
	return err
}
