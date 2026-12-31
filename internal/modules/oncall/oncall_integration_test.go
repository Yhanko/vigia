//go:build integration

package oncall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
)

// queue is the notification queue. The dispatches in the database are what
// counts: they are written in the same transaction as the job.
type queue struct {
	mu     sync.Mutex
	during func(ctx context.Context, tx pgx.Tx) error // runs in the middle of a step
}

func (q *queue) InsertNotificationTx(ctx context.Context, tx pgx.Tx, _ alerts.AlertNotificationArgs) error {
	q.mu.Lock()
	f := q.during
	q.during = nil
	q.mu.Unlock()
	if f != nil {
		return f(ctx, tx)
	}
	return nil
}

type env struct {
	*dbtest.DB
	clk    *clock.Fake
	inc    *incidents.Service
	svc    *Service
	engine *Engine
	queue  *queue
	orgs   int

	org dbtest.Org // of the current subtest
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := dbtest.Start(t)
	e := &env{DB: db, clk: clock.NewFake(time.Date(2027, 1, 11, 12, 0, 0, 0, time.UTC)), queue: &queue{}}
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: db.App, Clock: e.clk})
	if err != nil {
		t.Fatal(err)
	}
	if e.inc, err = incidents.NewService(incidents.ServiceConfig{Pool: db.App, Authorizer: orgs, Clock: e.clk}); err != nil {
		t.Fatal(err)
	}
	if e.svc, err = NewService(db.App, orgs, e.clk); err != nil {
		t.Fatal(err)
	}
	notifier, err := alerts.NewIncidentNotifier(e.inc, e.queue, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	e.engine = NewEngine(db.App, notifier, nil, e.clk, slog.New(slog.DiscardHandler))
	return e
}

// fresh gives the subtest an organization of its own.
func (e *env) fresh(t *testing.T) {
	t.Helper()
	e.Exec(t, `DELETE FROM incident_escalations`)
	e.orgs++
	e.org = e.SeedOrg(t, fmt.Sprintf("oncall-%d", e.orgs))
}

func (e *env) actor(user uuid.UUID) organizations.Actor {
	return organizations.Actor{UserID: user.String(), MFAEnabled: true, LastAuthAt: e.clk.Now()}
}

func (e *env) member(t *testing.T, name string) uuid.UUID {
	t.Helper()
	return e.SeedMember(t, e.org, fmt.Sprintf("%s-%d@test.example", name, e.orgs), "member")
}

func person(id uuid.UUID) Target { return Target{Type: TargetUser, ID: id.String()} }

func level(wait int, targets ...Target) Level { return Level{WaitMinutes: wait, Targets: targets} }

func (e *env) policy(t *testing.T, repeat int, levels ...Level) {
	t.Helper()
	p := Policy{Enabled: true, MinSeverity: "warning", RepeatCount: repeat, Levels: levels}
	if _, err := e.svc.SavePolicy(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), p); err != nil {
		t.Fatal(err)
	}
}

func (e *env) open(t *testing.T, key, severity string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := database.WithTenantTx(t.Context(), e.App, e.org.Tenant(), func(tx pgx.Tx) (err error) {
		id, _, err = e.inc.Open(t.Context(), tx, incidents.OpenInput{
			OrganizationID: e.org.ID, ProjectID: e.org.Project, SourceType: incidents.SourceMonitor, SourceID: uuid.New(),
			DedupKey: key, Title: "Site down", Severity: severity, OccurredAt: e.clk.Now(),
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *env) run(t *testing.T) int {
	t.Helper()
	n, err := e.engine.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// after moves the clock and runs the engine.
func (e *env) after(t *testing.T, d time.Duration) int {
	t.Helper()
	e.clk.Advance(d)
	return e.run(t)
}

// told lists who the escalation told, in order, one entry for each email.
func (e *env) told(t *testing.T, incident uuid.UUID) []string {
	t.Helper()
	rows, err := e.Admin.Query(context.Background(), `SELECT destination_key FROM alert_dispatches
		WHERE incident_id = $1 AND trigger_type = 'escalation' AND status = 'queued' ORDER BY created_at, id`, incident)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func email(ids ...uuid.UUID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = "user:" + id.String() + ":email"
	}
	return out
}

func (e *env) wantTold(t *testing.T, incident uuid.UUID, want ...uuid.UUID) {
	t.Helper()
	if got := e.told(t, incident); !slices.Equal(got, email(want...)) {
		t.Errorf("told %v, want %v", got, email(want...))
	}
}

// timeline lists the steps of the escalation, with their reasons.
func (e *env) timeline(t *testing.T, incident uuid.UUID) string {
	t.Helper()
	var out string
	if err := e.Admin.QueryRow(context.Background(), `SELECT coalesce(string_agg(event_type || coalesce(':' || (metadata->>'reason'), '')
		|| coalesce(':' || (metadata->>'missing'), ''), ' ' ORDER BY created_at, id), '') FROM incident_events
		WHERE incident_id = $1 AND (event_type LIKE 'escalat%' OR event_type = 'notification_suppressed')`, incident).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) wantTimeline(t *testing.T, incident uuid.UUID, want string) {
	t.Helper()
	if got := e.timeline(t, incident); got != want {
		t.Errorf("timeline %q, want %q", got, want)
	}
}

func TestEscalation(t *testing.T) {
	e := newEnv(t)

	t.Run("levels, repetitions and the end", func(t *testing.T) {
		e.fresh(t)
		first, second := e.member(t, "first"), e.member(t, "second")
		e.policy(t, 1, level(5, person(first)), level(10, person(second)))
		id := e.open(t, "a", "critical")
		e.run(t)
		e.wantTold(t, id, first)
		if e.after(t, 5*time.Minute-time.Second) != 0 {
			t.Error("the second level was told too early")
		}
		e.after(t, time.Second)
		e.wantTold(t, id, first, second)
		e.after(t, 10*time.Minute)
		e.wantTold(t, id, first, second, first)
		e.after(t, 5*time.Minute)
		for range 20 { // it never goes on without end
			e.after(t, 24*time.Hour)
		}
		e.wantTold(t, id, first, second, first, second)
		e.wantTimeline(t, id, "escalated escalated escalated escalated escalation_ended:exhausted")
		var inApp int
		if err := e.Admin.QueryRow(t.Context(), `SELECT count(*) FROM in_app_notifications WHERE incident_id = $1 AND event_type = 'incident.escalated'`, id).Scan(&inApp); err != nil || inApp != 4 {
			t.Errorf("notifications inside the application: %d, %v", inApp, err)
		}
	})

	t.Run("acknowledged, resolved and reopened", func(t *testing.T) {
		e.fresh(t)
		first, second := e.member(t, "first"), e.member(t, "second")
		e.policy(t, 0, level(5, person(first)), level(5, person(second)))
		for name, stop := range map[string]func(context.Context, database.TenantID, organizations.Actor, string) (incidents.Incident, error){
			"acknowledged": e.inc.Acknowledge, "resolved": e.inc.Resolve,
		} {
			id := e.open(t, name, "critical")
			e.run(t)
			if _, err := stop(t.Context(), e.org.Tenant(), e.actor(first), id.String()); err != nil {
				t.Fatal(err)
			}
			e.after(t, time.Hour)
			e.wantTold(t, id, first)
		}
		id := e.open(t, "resolved", "critical") // the same incident opens again
		e.run(t)
		e.after(t, 5*time.Minute)
		e.wantTold(t, id, first, first, second)
	})

	t.Run("severity", func(t *testing.T) {
		e.fresh(t)
		first := e.member(t, "first")
		e.policy(t, 0, level(5, person(first)))
		id := e.open(t, "a", "info")
		e.run(t)
		e.wantTold(t, id)
		e.open(t, "a", "critical") // it got worse
		e.run(t)
		e.open(t, "a", "critical") // and goes on
		e.run(t)
		e.wantTold(t, id, first)
	})

	t.Run("a policy turned off stops what is going on", func(t *testing.T) {
		e.fresh(t)
		first := e.member(t, "first")
		e.policy(t, 5, level(5, person(first)))
		id := e.open(t, "a", "critical")
		e.run(t)
		e.Exec(t, `UPDATE escalation_policies SET enabled = false WHERE organization_id = $1`, e.org.ID)
		e.after(t, 5*time.Minute)
		e.after(t, 5*time.Minute)
		e.wantTold(t, id, first)
		e.wantTimeline(t, id, "escalated escalation_ended:policy_disabled")
		without := e.open(t, "b", "critical")
		e.run(t)
		e.wantTold(t, without)
	})

	t.Run("silences and maintenance", func(t *testing.T) {
		for _, kind := range []string{"silence", "maintenance"} {
			e.fresh(t)
			first, second := e.member(t, "first"), e.member(t, "second")
			e.policy(t, 0, level(5, person(first)), level(5, person(second)))
			id := e.open(t, "a", "critical")
			e.run(t)
			now := e.clk.Now()
			var err error
			if kind == "silence" {
				_, err = e.inc.CreateSilence(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), nil, nil, nil, nil, "Deploy", now, now.Add(30*time.Minute))
			} else {
				_, err = e.inc.CreateMaintenanceWindow(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), nil, nil, "Deploy", "", now, now.Add(30*time.Minute))
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 29 {
				e.after(t, time.Minute)
			}
			e.wantTold(t, id, first)
			e.after(t, 2*time.Minute)
			e.wantTold(t, id, first, second)
			reason := map[string]string{"silence": alerts.SuppressionSilenced, "maintenance": alerts.SuppressionMaintenance}[kind]
			e.wantTimeline(t, id, "escalated notification_suppressed:"+reason+" escalated")
		}
	})

	t.Run("a silence for the labels of a series", func(t *testing.T) {
		e.fresh(t)
		first := e.member(t, "first")
		e.policy(t, 0, level(5, person(first)))
		rule := uuid.New()
		e.Exec(t, `INSERT INTO metric_alert_rules (id, organization_id, project_id, name, query_definition, operator, threshold_value)
			VALUES ($1, $2, $3, 'CPU', '{}', '>', 1)`, rule, e.org.ID, e.org.Project)
		ids := map[string]uuid.UUID{}
		for _, host := range []string{"web-1", "web-2"} {
			e.Exec(t, `INSERT INTO metric_alert_states (organization_id, alert_rule_id, scope_key, labels) VALUES ($1, $2, $3, jsonb_build_object('host', $4::text))`,
				e.org.ID, rule, "host="+host, host)
			if err := database.WithTenantTx(t.Context(), e.App, e.org.Tenant(), func(tx pgx.Tx) error {
				id, _, err := e.inc.Open(t.Context(), tx, incidents.OpenInput{
					OrganizationID: e.org.ID, ProjectID: e.org.Project, SourceType: incidents.SourceAlertRule, SourceID: rule,
					DedupKey: "alert_rule:" + rule.String() + ":host=" + host, Title: "CPU", Severity: "critical", OccurredAt: e.clk.Now(),
				})
				ids[host] = id
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		now, ruleID := e.clk.Now(), rule.String()
		if _, err := e.inc.CreateSilence(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), nil, nil, &ruleID, map[string]string{"host": "web-1"}, "Known", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		e.run(t)
		e.wantTold(t, ids["web-1"])
		e.wantTold(t, ids["web-2"], first)
	})

	t.Run("nobody to tell", func(t *testing.T) {
		e.fresh(t)
		gone, second := e.member(t, "gone"), e.member(t, "second")
		schedule, err := e.svc.SaveSchedule(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), "", ScheduleInput{
			Name: "Later", Timezone: "UTC", Rotation: RotationDaily, HandoverTime: "09:00", StartDate: "2030-01-01", Participants: []string{second.String()},
		})
		if err != nil {
			t.Fatal(err)
		}
		if schedule.OnCallUserID != "" {
			t.Errorf("on call before the first shift: %s", schedule.OnCallUserID)
		}
		e.policy(t, 2, level(5, person(gone)), level(5, Target{TargetSchedule, schedule.ID}), level(5, person(second)))
		e.Exec(t, `UPDATE memberships SET status = 'suspended' WHERE user_id = $1`, gone)
		id := e.open(t, "a", "critical")
		e.run(t) // straight to the third level
		e.wantTold(t, id, second)
		e.wantTimeline(t, id, `escalation_skipped:["person_left"] escalation_skipped:["empty_shift"] escalated`)

		// When nobody is left, the repetitions still wait for each other.
		e.Exec(t, `UPDATE users SET status = 'disabled' WHERE id = $1`, second)
		if n := e.after(t, 5*time.Minute); n != 3 {
			t.Errorf("%d steps, want one round", n)
		}
		if n := e.run(t); n != 0 {
			t.Errorf("%d more steps without waiting", n)
		}
		e.after(t, 5*time.Minute)
		e.after(t, time.Hour)
		e.wantTold(t, id, second)
		if got := e.timeline(t, id); !strings.HasSuffix(got, "escalation_ended:exhausted") {
			t.Errorf("timeline %q", got)
		}
	})

	t.Run("integrations and the hourly limit", func(t *testing.T) {
		e.fresh(t)
		enc := dbtest.Encrypter(t)
		hook := e.SeedDestination(t, enc, e.org, e.org.Owner, "webhook", `{}`)
		private := e.SeedDestination(t, enc, e.org, e.org.Owner, "telegram", `{}`)
		bad := Policy{Enabled: true, MinSeverity: "info", Levels: []Level{level(5, Target{TargetDestination, private.String()})}}
		if _, err := e.svc.SavePolicy(t.Context(), e.org.Tenant(), e.actor(e.org.Owner), bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("the private destination of a person: %v", err)
		}
		second := e.member(t, "second")
		e.policy(t, 0, level(5, Target{TargetDestination, hook.String()}), level(5, person(second)))
		id := e.open(t, "a", "critical")
		e.run(t)
		if got := e.told(t, id); len(got) != 1 || got[0] != "dest:"+hook.String()+":webhook" {
			t.Errorf("told %v", got)
		}
		for n := range alerts.MaxNotificationsPerDestinationPerHour - 1 {
			e.open(t, fmt.Sprint("busy-", n), "critical")
		}
		e.run(t)
		limited := e.open(t, "limited", "critical")
		e.run(t)
		e.wantTold(t, limited, second)
		e.wantTimeline(t, limited, `escalation_skipped:["hourly_limit"] escalated`)
	})

	t.Run("two workers tell each level once", func(t *testing.T) {
		e.fresh(t)
		first := e.member(t, "first")
		e.policy(t, 0, level(5, person(first)))
		var ids []uuid.UUID
		for n := range 5 {
			ids = append(ids, e.open(t, fmt.Sprint("k", n), "critical"))
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if _, err := e.engine.Run(context.Background()); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		for _, id := range ids {
			e.wantTold(t, id, first)
			e.wantTimeline(t, id, "escalated")
		}
	})

	t.Run("a worker that dies in the middle of a step", func(t *testing.T) {
		e.fresh(t)
		first, second := e.member(t, "first"), e.member(t, "second")
		e.policy(t, 0, level(5, person(first)), level(5, person(second)))
		id := e.open(t, "a", "critical")
		e.run(t)
		e.queue.during = func(ctx context.Context, tx pgx.Tx) error {
			var pid int
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				return err
			}
			_, err := e.Admin.Exec(ctx, `SELECT pg_terminate_backend($1)`, pid)
			return err
		}
		e.clk.Advance(5 * time.Minute)
		if _, err := e.engine.Run(t.Context()); err == nil {
			t.Fatal("the connection was cut and the step says it worked")
		}
		e.wantTold(t, id, first) // nothing was left half done
		e.wantTimeline(t, id, "escalated")
		e.run(t)
		e.run(t)
		e.wantTold(t, id, first, second)
		e.wantTimeline(t, id, "escalated escalated")
	})

	t.Run("acknowledging at the moment of the handover", func(t *testing.T) {
		e.fresh(t)
		first, second, third := e.member(t, "first"), e.member(t, "second"), e.member(t, "third")
		e.policy(t, 0, level(5, person(first)), level(5, person(second)), level(5, person(third)))

		// The engine is telling level 2 when somebody acknowledges: that waits,
		// and then nobody else is told.
		id := e.open(t, "a", "critical")
		e.run(t)
		acknowledged := make(chan error, 1)
		e.queue.during = func(context.Context, pgx.Tx) error {
			go func() {
				_, err := e.inc.Acknowledge(context.Background(), e.org.Tenant(), e.actor(first), id.String())
				acknowledged <- err
			}()
			select {
			case err := <-acknowledged:
				acknowledged <- err
				return errors.New("acknowledged in the middle of a step")
			case <-time.After(300 * time.Millisecond):
				return nil
			}
		}
		e.after(t, 5*time.Minute)
		if err := <-acknowledged; err != nil {
			t.Fatal(err)
		}
		e.after(t, time.Hour)
		e.wantTold(t, id, first, second)

		// Somebody is acknowledging when the engine arrives: it waits for the
		// answer and tells nobody.
		id = e.open(t, "b", "critical")
		e.run(t)
		e.clk.Advance(5 * time.Minute)
		ran := make(chan error, 1)
		if err := database.WithTenantTx(t.Context(), e.App, e.org.Tenant(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `UPDATE incidents SET status = 'acknowledged' WHERE id = $1`, id); err != nil {
				return err
			}
			go func() { _, err := e.engine.Run(context.Background()); ran <- err }()
			select {
			case err := <-ran:
				return fmt.Errorf("the engine did not wait: %w", err)
			case <-time.After(300 * time.Millisecond):
				return nil
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := <-ran; err != nil {
			t.Fatal(err)
		}
		e.wantTold(t, id, first)
	})

	t.Run("deleted project and organization", func(t *testing.T) {
		for _, sql := range []string{
			`UPDATE projects SET status = 'deleting', deleted_at = now() WHERE organization_id = $1`,
			`UPDATE organizations SET status = 'pending_deletion', purge_after = now() + interval '14 days' WHERE id = $1`,
		} {
			e.fresh(t)
			e.policy(t, 0, level(5, person(e.member(t, "first"))))
			id := e.open(t, "a", "critical")
			e.Exec(t, sql, e.org.ID)
			e.run(t)
			e.wantTold(t, id)
		}
	})
}

func TestSchedulesAndPolicy(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.fresh(t)
	other := e.org
	stranger := e.member(t, "stranger")
	e.fresh(t)
	owner, tenant := e.actor(e.org.Owner), e.org.Tenant()
	ana, rui := e.member(t, "ana"), e.member(t, "rui")
	in := ScheduleInput{Name: "Primary", Timezone: "Africa/Luanda", Rotation: RotationDaily, HandoverTime: "09:00", StartDate: "2027-01-11", Participants: []string{ana.String(), rui.String()}}

	schedule, err := e.svc.SaveSchedule(ctx, tenant, owner, "", in)
	if err != nil {
		t.Fatal(err)
	}
	if schedule.OnCallUserID != ana.String() || !schedule.NextHandover.Equal(time.Date(2027, 1, 12, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("schedule %+v", schedule)
	}
	now := e.clk.Now()
	replacement, err := e.svc.AddOverride(ctx, tenant, owner, schedule.ID, OverrideInput{UserID: rui.String(), StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	onCallNow := func() string {
		t.Helper()
		list, err := e.svc.Schedules(ctx, tenant, e.actor(ana)) // every member sees it
		if err != nil || len(list) != 1 {
			t.Fatalf("schedules %v, %v", list, err)
		}
		return list[0].OnCallUserID
	}
	if onCallNow() != rui.String() {
		t.Error("the replacement is not on call")
	}
	if err := e.svc.DeleteOverride(ctx, tenant, owner, schedule.ID, replacement.ID); err != nil || onCallNow() != ana.String() {
		t.Errorf("after deleting the replacement: %v", err)
	}
	e.Exec(t, `UPDATE memberships SET status = 'suspended' WHERE user_id = $1`, ana)
	if got := onCallNowAs(t, e, e.org.Owner); got != "" {
		t.Errorf("somebody who left is on call: %s", got)
	}
	e.Exec(t, `UPDATE memberships SET status = 'active' WHERE user_id = $1`, ana)

	policy := Policy{Enabled: true, MinSeverity: "warning", Levels: []Level{level(5, Target{TargetSchedule, schedule.ID})}}
	if _, err := e.svc.SavePolicy(ctx, tenant, owner, policy); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteSchedule(ctx, tenant, owner, schedule.ID); !errors.Is(err, ErrInUse) {
		t.Errorf("deleting a schedule in use: %v", err)
	}
	if _, err := e.svc.SaveSchedule(ctx, tenant, owner, "", in); !errors.Is(err, ErrNameTaken) {
		t.Errorf("same name: %v", err)
	}

	t.Run("invalid", func(t *testing.T) {
		with := func(change func(*Policy)) Policy {
			raw, _ := json.Marshal(policy)
			var p Policy
			_ = json.Unmarshal(raw, &p)
			change(&p)
			return p
		}
		for name, p := range map[string]Policy{
			"severity":            with(func(p *Policy) { p.MinSeverity = "fatal" }),
			"repeats":             with(func(p *Policy) { p.RepeatCount = MaxRepeats + 1 }),
			"negative repeats":    with(func(p *Policy) { p.RepeatCount = -1 }),
			"no levels":           with(func(p *Policy) { p.Levels = nil }),
			"too many levels":     with(func(p *Policy) { p.Levels = slices.Repeat(p.Levels, MaxLevels+1) }),
			"no wait":             with(func(p *Policy) { p.Levels[0].WaitMinutes = 0 }),
			"long wait":           with(func(p *Policy) { p.Levels[0].WaitMinutes = MaxWaitMinutes + 1 }),
			"no targets":          with(func(p *Policy) { p.Levels[0].Targets = nil }),
			"unknown target":      with(func(p *Policy) { p.Levels[0].Targets[0].Type = "everybody" }),
			"person of another":   with(func(p *Policy) { p.Levels[0].Targets[0] = person(stranger) }),
			"unknown schedule":    with(func(p *Policy) { p.Levels[0].Targets[0].ID = uuid.NewString() }),
			"unknown destination": with(func(p *Policy) { p.Levels[0].Targets[0] = Target{TargetDestination, uuid.NewString()} }),
		} {
			if _, err := e.svc.SavePolicy(ctx, tenant, owner, p); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%s: %v", name, err)
			}
		}
		for name, change := range map[string]func(*ScheduleInput){
			"nobody":            func(s *ScheduleInput) { s.Participants = nil },
			"twice":             func(s *ScheduleInput) { s.Participants = []string{ana.String(), ana.String()} },
			"person of another": func(s *ScheduleInput) { s.Participants = []string{stranger.String()} },
			"name":              func(s *ScheduleInput) { s.Name = "  " },
		} {
			bad := in
			change(&bad)
			if _, err := e.svc.SaveSchedule(ctx, tenant, owner, schedule.ID, bad); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("schedule, %s: %v", name, err)
			}
		}
		for name, o := range map[string]OverrideInput{
			"ends before": {rui.String(), now.Add(time.Hour), now},
			"past":        {rui.String(), now.Add(-2 * time.Hour), now.Add(-time.Hour)},
			"too long":    {rui.String(), now, now.Add(maxOverrideTime + time.Hour)},
			"another":     {stranger.String(), now, now.Add(time.Hour)},
		} {
			if _, err := e.svc.AddOverride(ctx, tenant, owner, schedule.ID, o); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("replacement, %s: %v", name, err)
			}
		}
	})

	t.Run("who may", func(t *testing.T) {
		for name, c := range map[string]struct {
			tenant database.TenantID
			user   uuid.UUID
			want   error
		}{
			"a member":                         {tenant, ana, organizations.ErrForbidden},
			"the owner of another":             {tenant, other.Owner, organizations.ErrNotFound},
			"through another own organization": {other.Tenant(), other.Owner, ErrNotFound},
		} {
			a := e.actor(c.user)
			window := OverrideInput{UserID: other.Owner.String(), StartsAt: now, EndsAt: now.Add(time.Hour)}
			mine := in
			mine.Participants = []string{other.Owner.String()}
			_, update := e.svc.SaveSchedule(ctx, c.tenant, a, schedule.ID, mine)
			_, add := e.svc.AddOverride(ctx, c.tenant, a, schedule.ID, window)
			for op, err := range map[string]error{
				"delete schedule": e.svc.DeleteSchedule(ctx, c.tenant, a, schedule.ID), "add replacement": add,
				"delete replacement": e.svc.DeleteOverride(ctx, c.tenant, a, schedule.ID, uuid.NewString()),
			} {
				if !errors.Is(err, c.want) {
					t.Errorf("%s: %s: %v, want %v", name, op, err, c.want)
				}
			}
			if c.user != ana && !errors.Is(update, c.want) {
				t.Errorf("%s: update schedule: %v, want %v", name, update, c.want)
			}
			if _, err := e.svc.SavePolicy(ctx, c.tenant, a, policy); err == nil {
				t.Errorf("%s: saved a policy with the schedule", name)
			}
		}
		if list, err := e.svc.Schedules(ctx, other.Tenant(), e.actor(other.Owner)); err != nil || len(list) != 0 {
			t.Errorf("another organization sees %v, %v", list, err)
		}
	})

	var actions string
	if err := e.Admin.QueryRow(ctx, `SELECT string_agg(action, ' ' ORDER BY created_at, id) FROM audit_logs WHERE organization_id = $1`, e.org.ID).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if want := "oncall_schedule.created oncall_override.created oncall_override.deleted escalation_policy.updated"; actions != want {
		t.Errorf("audit %q, want %q", actions, want)
	}
}

func onCallNowAs(t *testing.T, e *env, user uuid.UUID) string {
	t.Helper()
	list, err := e.svc.Schedules(t.Context(), e.org.Tenant(), e.actor(user))
	if err != nil || len(list) != 1 {
		t.Fatalf("schedules %v, %v", list, err)
	}
	return list[0].OnCallUserID
}
