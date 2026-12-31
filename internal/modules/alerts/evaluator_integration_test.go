//go:build integration

package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

type streamRecorder struct {
	mu     sync.Mutex
	events []MetricAlertStreamEvent
}

func (s *streamRecorder) PublishStreamEvent(_ context.Context, ev MetricAlertStreamEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

// engine is an evaluator over a real database with a clock the test moves.
type engine struct {
	*dbtest.DB
	org     dbtest.Org
	clk     *clock.Fake
	eval    *MetricEvaluator
	inc     *incidents.Service
	enq     *recordingEnqueuer
	stream  *streamRecorder
	metrics *metrics.PostgresTelemetryStore
}

func newEngine(t *testing.T) *engine {
	t.Helper()
	db := dbtest.Start(t)
	e := &engine{DB: db, clk: clock.NewFake(time.Now().UTC().Truncate(time.Minute)), enq: &recordingEnqueuer{}, stream: &streamRecorder{}}
	e.metrics = metrics.NewPostgresTelemetryStore(db.App)
	var err error
	if e.inc, err = incidents.NewService(incidents.ServiceConfig{Pool: db.App, Clock: e.clk}); err != nil {
		t.Fatal(err)
	}
	if e.eval, err = NewMetricEvaluator(MetricEvaluatorConfig{Pool: db.App, Incidents: e.inc, Enqueuer: e.enq, Publisher: e.stream, Clock: e.clk}); err != nil {
		t.Fatal(err)
	}
	return e
}

var orgCount int

// fresh gives the subtest an organization of its own and nothing recorded.
func (e *engine) fresh(t *testing.T) {
	t.Helper()
	e.Exec(t, `DELETE FROM metric_alert_rules`)
	orgCount++
	e.org = e.SeedOrg(t, fmt.Sprintf("engine-%d", orgCount))
	e.enq.args, e.stream.events = nil, nil
}

type ruleOpts struct {
	interval, forSeconds, repeat int
	noData                       string
	groupBy                      []string
	env                          *uuid.UUID
	query                        string // raw definition, for broken rules
}

func (e *engine) rule(t *testing.T, name string, o ruleOpts) uuid.UUID {
	t.Helper()
	def, _ := json.Marshal(MetricQueryDefinition{Version: 1, Metric: "cpu", Aggregation: "max", Window: "2m", GroupBy: o.groupBy})
	if o.query != "" {
		def = []byte(o.query)
	}
	if o.interval == 0 {
		o.interval = 60
	}
	if o.repeat == 0 {
		o.repeat = 60
	}
	if o.noData == "" {
		o.noData = NoDataOK
	}
	id := uuid.Must(uuid.NewV7())
	e.Exec(t, `INSERT INTO metric_alert_rules (id, organization_id, project_id, environment_id, name, query_definition, operator, threshold_value, for_seconds,
		evaluation_interval_seconds, severity, no_data_behavior, repeat_interval_minutes) VALUES ($1, $2, $3, $4, $5, $6, '>', 90, $7, $8, 'critical', $9, $10)`,
		id, e.org.ID, e.org.Project, o.env, name, def, o.forSeconds, o.interval, o.noData, o.repeat)
	return id
}

// point stores a value of the metric "cpu" at the current time.
func (e *engine) point(t *testing.T, host string, value float64) {
	t.Helper()
	labels := map[string]string{"host": host}
	if _, err := e.metrics.WriteMetricBatch(context.Background(), e.org.Tenant(), e.org.Project.String(), "", []metrics.NormalizedMetricPoint{{
		EventID: uuid.NewString(), Name: "cpu", Type: metrics.TypeGauge, Value: value, Labels: labels,
		SeriesHash: metrics.ComputeSeriesHash("cpu", metrics.TypeGauge, labels), OccurredAt: e.clk.Now(), ReceivedAt: e.clk.Now(),
	}}); err != nil {
		t.Fatal(err)
	}
}

func (e *engine) cycle(t *testing.T) int {
	t.Helper()
	n, err := e.eval.RunCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *engine) count(t *testing.T, sql string, args ...any) (n int) {
	t.Helper()
	if err := e.Admin.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// sent counts the external notifications of a trigger.
func (e *engine) sent(trigger string) (n int) {
	for _, a := range e.enq.args {
		if a.TriggerType == trigger {
			n++
		}
	}
	return n
}

func (e *engine) state(t *testing.T, rule uuid.UUID, scope string) (state string) {
	t.Helper()
	_ = e.Admin.QueryRow(context.Background(), `SELECT state FROM metric_alert_states WHERE alert_rule_id = $1 AND scope_key = $2`, rule, scope).Scan(&state)
	return state
}

func (e *engine) silence(t *testing.T, env *uuid.UUID, until time.Duration) uuid.UUID {
	t.Helper()
	id := uuid.New()
	e.Exec(t, `INSERT INTO silences (id, organization_id, project_id, environment_id, reason, starts_at, ends_at) VALUES ($1, $2, $3, $4, 'test', $5, $6)`,
		id, e.org.ID, e.org.Project, env, e.clk.Now().Add(-time.Hour), e.clk.Now().Add(until))
	return id
}

const openIncidents = `SELECT count(*) FROM incidents WHERE organization_id = $1 AND status <> 'resolved'`

// TestMetricEvaluator covers CTO #105.
func TestMetricEvaluator(t *testing.T) {
	e := newEngine(t)
	ctx := context.Background()

	t.Run("each rule follows its own interval", func(t *testing.T) {
		e.fresh(t)
		e.rule(t, "fast", ruleOpts{interval: 15})
		e.rule(t, "slow", ruleOpts{interval: 60})
		var got []int
		for range 9 { // 0 s to 120 s, one cycle every 15 s
			got = append(got, e.cycle(t))
			e.clk.Advance(15 * time.Second)
		}
		if want := "[2 1 1 1 2 1 1 1 2]"; fmt.Sprint(got) != want {
			t.Errorf("rules evaluated per cycle: %v, want %s", got, want)
		}
		if n := e.eval.Metrics().MissedSchedules.Load(); n != 0 {
			t.Errorf("%d missed schedules, want 0", n)
		}
		e.clk.Advance(10 * time.Minute)
		e.cycle(t)
		if n := e.eval.Metrics().MissedSchedules.Load(); n != 2 {
			t.Errorf("%d missed schedules after 10 minutes without cycles, want 2", n)
		}
	})

	t.Run("a cycle that runs out of time does not starve the last rules", func(t *testing.T) {
		e.fresh(t)
		for i := range 40 {
			e.rule(t, fmt.Sprintf("rule %d", i), ruleOpts{interval: 15})
		}
		evaluated := func() int {
			return e.count(t, `SELECT count(DISTINCT alert_rule_id) FROM metric_alert_states WHERE organization_id = $1`, e.org.ID)
		}
		// Every cycle is cut short, and how far it goes depends on the machine.
		// All rules must have their turn; the last ones never would if each
		// cycle began with the same rules.
		cycles := 0
		for deadline := time.Now().Add(time.Minute); evaluated() < 40 && time.Now().Before(deadline); cycles++ {
			short, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
			_, _ = e.eval.RunCycle(short)
			cancel()
			e.clk.Advance(15 * time.Second)
		}
		if n := evaluated(); n != 40 {
			t.Errorf("%d of 40 rules were ever evaluated", n)
		}
		if cycles < 2 {
			t.Errorf("%d cycle: none was cut short, so this proves nothing", cycles)
		}
	})

	t.Run("a SQL error is recorded, alerts people and closes when it works again", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "broken by the database", ruleOpts{interval: 60})
		e.point(t, "a", 1)
		e.Exec(t, `REVOKE SELECT ON metrics_1m FROM vigia_app`)
		granted := false
		grant := func() { e.Exec(t, `GRANT SELECT ON metrics_1m TO vigia_app`); granted = true }
		defer func() {
			if !granted {
				grant()
			}
		}()
		for range 5 {
			e.cycle(t)
			e.clk.Advance(time.Minute)
		}
		if n := e.count(t, `SELECT coalesce(max(consecutive_errors), 0) FROM metric_alert_states WHERE alert_rule_id = $1`, id); n != 5 {
			t.Errorf("%d errors recorded, want 5", n)
		}
		if n := e.count(t, openIncidents+` AND source_type = 'platform'`, e.org.ID); n != 1 {
			t.Fatalf("%d open meta-alerts, want 1", n)
		}
		if n := e.sent(TriggerPlatform); n != 1 {
			t.Errorf("meta-alert sent %d times, want 1", n)
		}
		grant()
		e.point(t, "a", 1)
		e.cycle(t)
		if n := e.count(t, openIncidents, e.org.ID); n != 0 {
			t.Errorf("%d incidents still open after the rule worked again", n)
		}
		if n := e.sent(TriggerRecovered); n != 1 {
			t.Errorf("recovery sent %d times, want 1", n)
		}
	})

	t.Run("a series that disappears resolves while others go on", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "by host", ruleOpts{groupBy: []string{"host"}})
		e.point(t, "a", 99)
		e.point(t, "b", 99)
		e.cycle(t)
		if e.state(t, id, "host=a") != StateFiring || e.state(t, id, "host=b") != StateFiring {
			t.Fatal("both hosts must be firing")
		}
		for range 5 {
			e.clk.Advance(time.Minute)
			e.point(t, "b", 99)
			e.cycle(t)
		}
		if s := e.state(t, id, "host=a"); s == StateFiring {
			t.Error("host a stopped sending data and is still firing")
		}
		if s := e.state(t, id, "host=b"); s != StateFiring {
			t.Errorf("host b is %q, want firing", s)
		}
		if n := e.count(t, openIncidents, e.org.ID); n != 1 {
			t.Errorf("%d open incidents, want only the one of host b", n)
		}
	})

	t.Run("a series that disappears alerts when the rule asks for it", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "by host", ruleOpts{groupBy: []string{"host"}, noData: NoDataAlert})
		e.point(t, "a", 1)
		e.point(t, "b", 1)
		e.cycle(t)
		for range 4 {
			e.clk.Advance(time.Minute)
			e.point(t, "b", 1)
			e.cycle(t)
		}
		if s := e.state(t, id, "host=a"); s != StateFiring {
			t.Errorf("host a is silent and its state is %q, want firing", s)
		}
	})

	t.Run("the same groups are followed when there are too many", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "crowd", ruleOpts{groupBy: []string{"host"}})
		e.point(t, "zz-watched", 99)
		e.cycle(t)
		for i := range 60 {
			e.point(t, fmt.Sprintf("host-%02d", i), 1)
		}
		for range 3 {
			e.clk.Advance(time.Minute)
			e.point(t, "zz-watched", 99)
			for i := range 60 {
				e.point(t, fmt.Sprintf("host-%02d", i), 1)
			}
			e.cycle(t)
			if s := e.state(t, id, "host=zz-watched"); s != StateFiring {
				t.Fatalf("the firing host was left out by newer ones: %q", s)
			}
		}
	})

	t.Run("labels that look like separators do not mix two series", func(t *testing.T) {
		if canonicalScopeKey([]string{"a", "b"}, map[string]string{"a": "1,b=2", "b": "3"}) == canonicalScopeKey([]string{"a", "b"}, map[string]string{"a": "1", "b": "2,b=3"}) {
			t.Error("two different series share the same key")
		}
	})

	t.Run("a long group name does not break the rule", func(t *testing.T) {
		e.fresh(t)
		e.rule(t, "long", ruleOpts{groupBy: []string{"host"}})
		long := fmt.Sprintf("%0128d", 7)
		e.point(t, long, 99)
		e.Exec(t, `UPDATE metric_alert_rules SET query_definition = jsonb_set(query_definition, '{group_by}', '["host","zone","rack"]')`)
		e.Exec(t, `UPDATE metrics_1m SET labels = jsonb_build_object('host', $1::text, 'zone', $1::text, 'rack', $1::text) WHERE organization_id = $2`, long, e.org.ID)
		e.cycle(t)
		if n := e.count(t, openIncidents+` AND source_type = 'alert_rule'`, e.org.ID); n != 1 {
			t.Errorf("%d incidents, want 1", n)
		}
	})

	t.Run("a silenced alert is sent as soon as the silence ends", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "quiet", ruleOpts{repeat: 10080})
		e.silence(t, nil, 150*time.Second)
		tick := func() { e.point(t, "a", 99); e.cycle(t); e.clk.Advance(time.Minute) }
		tick()
		tick()
		tick()
		if n := len(e.enq.args); n != 0 {
			t.Fatalf("%d notifications during the silence", n)
		}
		if n := e.count(t, `SELECT count(*) FROM metric_alert_states WHERE alert_rule_id = $1 AND last_notified_at IS NOT NULL`, id); n != 0 {
			t.Error("a silenced alert counts as notified")
		}
		if n := e.count(t, `SELECT count(*) FROM incident_events WHERE organization_id = $1 AND event_type = 'notification_suppressed'`, e.org.ID); n != 1 {
			t.Errorf("%d suppression entries in the timeline, want 1", n)
		}
		tick()
		tick()
		if n := e.sent(TriggerMetric); n != 1 {
			t.Errorf("sent %d times after the silence, want 1", n)
		}
	})

	t.Run("recovery is notified and carries the incident", func(t *testing.T) {
		e.fresh(t)
		e.rule(t, "recovers", ruleOpts{})
		e.point(t, "a", 99)
		e.cycle(t)
		e.stream.events = nil
		e.clk.Advance(5 * time.Minute)
		e.point(t, "a", 1)
		e.cycle(t)
		if n := e.sent(TriggerRecovered); n != 1 {
			t.Errorf("recovery sent %d times, want 1", n)
		}
		var incident uuid.UUID
		if err := e.Admin.QueryRow(ctx, `SELECT id FROM incidents WHERE organization_id = $1`, e.org.ID).Scan(&incident); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, ev := range e.stream.events {
			if ev.Type == "incident.updated" {
				found = true
				if ev.ResourceID != incident.String() {
					t.Errorf("incident.updated carries %s, want the incident %s", ev.ResourceID, incident)
				}
			}
		}
		if !found {
			t.Error("no incident.updated event")
		}
		if n := e.count(t, `SELECT count(*) FROM in_app_notifications WHERE incident_id = $1 AND event_type = 'incident.resolved'`, incident); n != 1 {
			t.Errorf("%d in-application recoveries, want 1", n)
		}
	})

	t.Run("nobody hears of the recovery of something they never heard of", func(t *testing.T) {
		e.fresh(t)
		e.rule(t, "silent", ruleOpts{})
		e.silence(t, nil, 90*time.Second)
		e.point(t, "a", 99)
		e.cycle(t)
		e.clk.Advance(5 * time.Minute)
		e.point(t, "a", 1)
		e.cycle(t)
		if n := len(e.enq.args); n != 0 {
			t.Errorf("%d notifications, want 0", n)
		}
	})

	t.Run("a read failure is an error, not a disabled rule", func(t *testing.T) {
		e.fresh(t)
		id := e.rule(t, "unreadable", ruleOpts{})
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := e.eval.EvaluateRule(cancelled, e.org.Tenant(), id); err == nil {
			t.Error("a failed read was reported as success")
		}
	})

	t.Run("two evaluators do not evaluate the same rule twice", func(t *testing.T) {
		e.fresh(t)
		e.rule(t, "shared", ruleOpts{})
		e.point(t, "a", 99)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { _, _ = e.eval.RunCycle(ctx) })
		}
		wg.Wait()
		if n := e.sent(TriggerMetric); n != 1 {
			t.Errorf("sent %d times, want 1", n)
		}
	})
}

// TestEnvironmentScope covers CTO #106.
func TestEnvironmentScope(t *testing.T) {
	e := newEngine(t)
	ctx := context.Background()
	reason := func(t *testing.T, org dbtest.Org, environment string) (out string) {
		t.Helper()
		rule := uuid.New()
		if err := database.WithTenantTx(ctx, e.App, org.Tenant(), func(tx pgx.Tx) (err error) {
			out, err = errorAlertSuppressionTx(ctx, tx, sqlcgen.AlertRule{ID: pgUUID(&rule), OrganizationID: pgUUID(&org.ID), ProjectID: pgUUID(&org.Project)}, environment, e.clk.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	addEnv := func(t *testing.T, name string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		e.Exec(t, `INSERT INTO environments (id, organization_id, project_id, name) VALUES ($1, $2, $3, $4)`, id, e.org.ID, e.org.Project, name)
		return id
	}
	window := func(t *testing.T, env *uuid.UUID) {
		t.Helper()
		e.Exec(t, `INSERT INTO maintenance_windows (id, organization_id, project_id, environment_id, title, starts_at, ends_at) VALUES ($1, $2, $3, $4, 'w', $5, $6)`,
			uuid.New(), e.org.ID, e.org.Project, env, e.clk.Now().Add(-time.Hour), e.clk.Now().Add(time.Hour))
	}

	t.Run("a silence of staging does not mute production", func(t *testing.T) {
		e.fresh(t)
		staging := addEnv(t, "staging")
		e.silence(t, &staging, time.Hour)
		if r := reason(t, e.org, "production"); r != "" {
			t.Errorf("production is muted: %s", r)
		}
		if r := reason(t, e.org, "staging"); r != SuppressionSilenced {
			t.Errorf("staging: %q, want silenced", r)
		}
		if r := reason(t, e.org, "never-seen"); r != "" {
			t.Errorf("an unknown environment is muted: %s", r)
		}
	})

	t.Run("a maintenance window of staging does not mute production", func(t *testing.T) {
		e.fresh(t)
		staging := addEnv(t, "staging")
		window(t, &staging)
		if r := reason(t, e.org, "production"); r != "" {
			t.Errorf("production is muted: %s", r)
		}
		if r := reason(t, e.org, "staging"); r != SuppressionMaintenance {
			t.Errorf("staging: %q, want maintenance", r)
		}
	})

	t.Run("deleting the environment never widens what it covered", func(t *testing.T) {
		e.fresh(t)
		staging := addEnv(t, "staging")
		e.silence(t, &staging, time.Hour)
		window(t, &staging)
		e.rule(t, "staging only", ruleOpts{env: &staging})
		e.Exec(t, `DELETE FROM environments WHERE id = $1`, staging)
		if r := reason(t, e.org, "production"); r != "" {
			t.Errorf("production is muted after deleting staging: %s", r)
		}
		for _, table := range []string{"silences", "maintenance_windows", "metric_alert_rules"} {
			if n := e.count(t, `SELECT count(*) FROM `+table+` WHERE organization_id = $1 AND environment_id IS NULL`, e.org.ID); n != 0 {
				t.Errorf("%s: %d rows now cover the whole project", table, n)
			}
		}
	})

	t.Run("a silence only reaches its own organization", func(t *testing.T) {
		e.fresh(t)
		other := e.org
		e.fresh(t)
		e.silence(t, nil, time.Hour)
		window(t, nil)
		if r := reason(t, other, "production"); r != "" {
			t.Errorf("the other organization is muted: %s", r)
		}
		if r := reason(t, e.org, "production"); r == "" {
			t.Error("the own organization is not muted")
		}
	})
}
