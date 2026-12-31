//go:build integration

package resilience_test

import (
	"context"
	"testing"
	"time"

	"github.com/Yhanko/vigia/tests/internal/apptest"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// TestEscalationSurvivesAKilledWorker opens many incidents and kills, without
// warning, one of two workers while they escalate. Every level is told exactly
// once (ADR-044 §3.3).
func TestEscalationSurvivesAKilledWorker(t *testing.T) {
	app := apptest.Start(t)
	ctx := context.Background()
	app.Run(t, "api") // NewUser signs in
	org := app.NewOrg(t, "escalation")
	app.NewUser(t, org, "owner")
	const incidents = 400
	for _, sql := range []string{
		`INSERT INTO projects (id, organization_id, public_id, name, slug, platform) VALUES (uuidv7(), $1, 9001, 'P', 'p', 'go')`,
		`INSERT INTO escalation_policies (organization_id, enabled, levels) SELECT $1, true, jsonb_build_array(
			jsonb_build_object('wait_minutes', 60, 'targets', jsonb_build_array(jsonb_build_object('type', 'user', 'id', user_id))))
			FROM memberships WHERE organization_id = $1`,
	} {
		if _, err := app.Admin.Exec(ctx, sql, org); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	workers := []*apptest.Process{app.Run(t, "worker"), app.Run(t, "worker")}
	if _, err := app.Admin.Exec(ctx, `
		WITH i AS (
			INSERT INTO incidents (id, organization_id, project_id, source_type, source_id, dedup_key, title, severity, opened_at, last_occurred_at)
			SELECT uuidv7(), $1, p.id, 'monitor', uuidv7(), 'k' || n, 'Down', 'critical', now(), now()
			FROM projects p, generate_series(1, $2::int) n WHERE p.organization_id = $1
			RETURNING id)
		INSERT INTO incident_escalations (organization_id, incident_id, next_at) SELECT $1, id, now() FROM i`, org, incidents); err != nil {
		t.Fatal(err)
	}
	steps := func() (n, most int) {
		if err := app.Admin.QueryRow(ctx, `SELECT count(*), coalesce(max(c), 0) FROM (
			SELECT count(*) c FROM alert_dispatches WHERE organization_id = $1 AND trigger_type = 'escalation' GROUP BY incident_id) x`, org).Scan(&n, &most); err != nil {
			t.Fatal(err)
		}
		return n, most
	}
	platformtest.Eventually(t, 60*time.Second, "the escalation to start", func() bool { n, _ := steps(); return n > 0 })
	// Only one of them works the job; the job that dies is not resumed, the
	// next period takes what it left.
	workers[0].Kill()
	left, _ := steps()
	t.Logf("%d of %d told when the first worker died", left, incidents)
	platformtest.Eventually(t, 90*time.Second, "every incident told", func() bool { n, _ := steps(); return n == incidents })
	time.Sleep(20 * time.Second) // one more period
	if n, most := steps(); n != incidents || most != 1 {
		t.Errorf("%d incidents told, at most %d times", n, most)
	}
	var events, queued int
	if err := app.Admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM incident_escalations WHERE organization_id = $1 AND level = 1),
		(SELECT count(*) FROM alert_dispatches WHERE organization_id = $1 AND status = 'queued')
		- (SELECT count(*) FROM river_job WHERE kind = 'notifications.deliver_alert')`, org).Scan(&events, &queued); err != nil {
		t.Fatal(err)
	}
	if events != incidents || queued != 0 {
		t.Errorf("%d escalations moved, %d messages without a job", events, queued)
	}
}
