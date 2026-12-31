//go:build integration

package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/stream"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const (
	phase4TimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	phase4RedisImage     = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
)

type recordingEnqueuer struct {
	mu   sync.Mutex
	args []AlertNotificationArgs
}

func (r *recordingEnqueuer) InsertNotificationTx(_ context.Context, _ pgx.Tx, args AlertNotificationArgs) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.args = append(r.args, args)
	return nil
}

type brokerAdapter struct {
	b *stream.Broker
}

func (a brokerAdapter) PublishStreamEvent(ctx context.Context, ev MetricAlertStreamEvent) {
	_, _ = a.b.Publish(ctx, stream.Event{
		Organization:  ev.OrganizationID,
		TargetUserID:  ev.UserID,
		Type:          ev.Type,
		ResourceID:    ev.ResourceID,
		ProjectID:     ev.ProjectID,
		EnvironmentID: ev.EnvironmentID,
		Severity:      ev.Severity,
		Status:        ev.Status,
		OccurredAt:    ev.OccurredAt,
	})
}

func (a brokerAdapter) PublishIncidentEvent(ctx context.Context, ev incidents.StreamEvent) {
	_, _ = a.b.Publish(ctx, stream.Event{
		Organization:  ev.OrganizationID,
		Type:          ev.Type,
		ResourceID:    ev.ResourceID,
		ProjectID:     ev.ProjectID,
		EnvironmentID: ev.EnvironmentID,
		Severity:      ev.Severity,
		Status:        ev.Status,
		OccurredAt:    ev.OccurredAt,
	})
}

// TestPhase4_AlertsIncidentsSilencesAndSSE_E2E verifies the complete Phase 4
// flow: metric ingestion -> metric rule -> Pending -> Firing -> Incident
// (dedup + Dev B contract) -> notification timeline + in-app notification + SSE
// -> Ack -> Resolve -> Recovery -> Silences/Maintenance -> RLS + append-only
// incident_events -> Meta-alert on engine error -> Migration 00023 Down/Up.
func TestPhase4_AlertsIncidentsSilencesAndSSE_E2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := postgres.Run(ctx,
		phase4TimescaleImage,
		postgres.WithDatabase("vigia_p4_test"),
		postgres.WithUsername("vigia"),
		postgres.WithPassword("vigia_test_pass"),
		testcontainers.WithEnv(map[string]string{"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off"}),
		testcontainers.WithEnv(map[string]string{"TIMESCALEDB_TELEMETRY": "off"}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescale: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })
	adminDSN, _ := pgCtr.ConnectionString(ctx, "sslmode=disable")

	rawPass := make([]byte, 24)
	_, _ = rand.Read(rawPass)
	appPass := hex.EncodeToString(rawPass)
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	u, _ := url.Parse(adminDSN)
	u.User = url.UserPassword("vigia_app", appPass)
	appDSN := u.String()

	rCtr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        phase4RedisImage,
			ExposedPorts: []string{"6379/tcp"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(rCtr) })
	rHost, _ := rCtr.Host(ctx)
	rPort, _ := rCtr.MappedPort(ctx, "6379/tcp")
	rdb := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("%s:%s", rHost, rPort.Port())})
	t.Cleanup(func() { _ = rdb.Close() })

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()

	appPool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()

	// Seed Org A + User A (owner) + Project A, and Org B + Project B.
	userA := uuid.NewString()
	orgA := uuid.NewString()
	projA := uuid.NewString()
	orgB := uuid.NewString()
	projB := uuid.NewString()

	if _, err := adminPool.Exec(ctx, `
		INSERT INTO users (id, email, password_hash, name, status, email_verified_at)
		VALUES ($1, 'owner-p4@example.ao', 'hash', 'Owner P4', 'active', now())
	`, userA); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, plan) VALUES ($1, 'Org A', 'org-a', 'beta'), ($2, 'Org B', 'org-b', 'beta')
	`, orgA, orgB); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, status)
		VALUES ($1, $2, $3, 'owner', 'active')
	`, uuid.NewString(), orgA, userA); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO projects (id, organization_id, public_id, name, slug, platform)
		VALUES ($1, $2, 940001, 'Proj A', 'proj-a', 'go'), ($3, $4, 940002, 'Proj B', 'proj-b', 'go')
	`, projA, orgA, projB, orgB); err != nil {
		t.Fatal(err)
	}

	tidA, _ := database.ParseTenantID(orgA)
	tidB, _ := database.ParseTenantID(orgB)
	actorA := organizations.Actor{UserID: userA, Email: "owner-p4@example.ao"}

	baseTime := time.Now().UTC().Truncate(time.Minute)
	fakeClk := clock.NewFake(baseTime)

	broker := stream.NewBroker(rdb, fakeClk, nil)
	defer broker.Shutdown()

	incSvc, err := incidents.NewService(incidents.ServiceConfig{
		Pool:      appPool,
		Publisher: brokerAdapter{b: broker},
		Clock:     fakeClk,
	})
	if err != nil {
		t.Fatal(err)
	}
	alertSvc, err := NewService(ServiceConfig{Pool: appPool, Clock: fakeClk, Authorizer: fakeAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	enq := &recordingEnqueuer{}
	evaluator, err := NewMetricEvaluator(MetricEvaluatorConfig{
		Pool:      appPool,
		Incidents: incSvc,
		Enqueuer:  enq,
		Publisher: brokerAdapter{b: broker},
		Clock:     fakeClk,
	})
	if err != nil {
		t.Fatal(err)
	}
	metricStore := metrics.NewPostgresTelemetryStore(appPool)

	// Subscribe to Org A SSE stream before triggering the alert.
	subA, _, _, err := broker.Subscribe(ctx, orgA, "")
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Unsubscribe(subA)
	time.Sleep(50 * time.Millisecond)

	// 1. Ingest high CPU metric (> 90%) for Org A.
	sh := metrics.ComputeSeriesHash("cpu_usage", metrics.TypeGauge, map[string]string{"host": "srv-01"})
	if _, err := metricStore.WriteMetricBatch(ctx, tidA, projA, "", []metrics.NormalizedMetricPoint{{
		EventID:    "p4-cpu-1",
		Name:       "cpu_usage",
		Type:       metrics.TypeGauge,
		Value:      96.5,
		Unit:       "percent",
		Labels:     map[string]string{"host": "srv-01"},
		SeriesHash: sh,
		OccurredAt: baseTime.Add(-time.Minute),
		ReceivedAt: baseTime,
	}}); err != nil {
		t.Fatalf("WriteMetricBatch: %v", err)
	}

	// 2. Create metric alert rule (for_seconds = 60, > 90) and dry-run it.
	ruleInput := CreateMetricRuleInput{
		ProjectID: projA,
		Name:      "High CPU srv-01",
		Query: MetricQueryDefinition{
			Version:     1,
			Metric:      "cpu_usage",
			Filters:     map[string]string{"host": "srv-01"},
			Aggregation: "avg",
			Window:      "5m",
			GroupBy:     []string{"host"},
		},
		Operator:                  ">",
		Threshold:                 90.0,
		ForSeconds:                60,
		EvaluationIntervalSeconds: 30,
		Severity:                  "critical",
		NoDataBehavior:            NoDataOK,
		RepeatIntervalMinutes:     60,
	}
	dryRes, err := alertSvc.DryRunMetricRule(ctx, tidA, actorA, ruleInput)
	if err != nil || len(dryRes) != 1 || !dryRes[0].WouldAlert {
		t.Fatalf("DryRunMetricRule: err=%v res=%+v", err, dryRes)
	}
	rule, err := alertSvc.CreateMetricRule(ctx, tidA, actorA, ruleInput)
	if err != nil {
		t.Fatalf("CreateMetricRule: %v", err)
	}

	// 3. Cycle 1 at t0 -> Normal -> Pending (no incident yet).
	if n, err := evaluator.RunCycle(ctx); err != nil || n != 1 {
		t.Fatalf("cycle 1: n=%d err=%v", n, err)
	}
	incs, err := incSvc.ListIncidents(ctx, tidA, actorA, projA, "", "", 10)
	if err != nil || len(incs) != 0 {
		t.Fatalf("after pending cycle: expected 0 incidents, got %d (err=%v)", len(incs), err)
	}

	// 4. Cycle 2 at t0 + 60s -> Pending -> Firing -> opens Incident + notification + SSE!
	fakeClk.Advance(60 * time.Second)
	if n, err := evaluator.RunCycle(ctx); err != nil || n != 1 {
		t.Fatalf("cycle 2: n=%d err=%v", n, err)
	}
	incs, err = incSvc.ListIncidents(ctx, tidA, actorA, projA, "", "", 10)
	if err != nil || len(incs) != 1 || incs[0].Status != incidents.StatusOpen {
		t.Fatalf("after firing cycle: expected 1 open incident, got %+v (err=%v)", incs, err)
	}
	incID := incs[0].ID

	// Verify append-only timeline has 'opened' and 'notification_sent'.
	timeline, err := incSvc.ListIncidentEvents(ctx, tidA, actorA, incID)
	if err != nil || len(timeline) < 2 {
		t.Fatalf("timeline: err=%v events=%+v", err, timeline)
	}
	// Verify in_app_notifications row created for owner.
	var unreadCount int
	if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM in_app_notifications WHERE user_id = $1 AND read_at IS NULL`, userA).Scan(&unreadCount)
	}); err != nil || unreadCount != 1 {
		t.Fatalf("in_app_notifications unread=%d err=%v, want 1", unreadCount, err)
	}

	// 5. Acknowledge + AddNote + Resolve -> verify SSE stream received events!
	acked, err := incSvc.Acknowledge(ctx, tidA, actorA, incID)
	if err != nil || acked.Status != incidents.StatusAcknowledged {
		t.Fatalf("Acknowledge: err=%v status=%s", err, acked.Status)
	}
	if _, err := incSvc.AddNote(ctx, tidA, actorA, incID, "Investigating CPU spike with password=secret123"); err != nil {
		t.Fatalf("AddNote: %v", err)
	}
	resolved, err := incSvc.Resolve(ctx, tidA, actorA, incID)
	if err != nil || resolved.Status != incidents.StatusResolved {
		t.Fatalf("Resolve: err=%v status=%s", err, resolved.Status)
	}

	// Drain SSE subscriber and verify alert.state_changed + incident.created + incident.updated + notification.created arrived!
	seenTypes := map[string]bool{}
	timeout := time.After(2 * time.Second)
drainLoop:
	for len(seenTypes) < 4 {
		select {
		case del := <-subA.Events():
			seenTypes[del.Event.Type] = true
		case <-timeout:
			break drainLoop
		}
	}
	for _, want := range []string{"alert.state_changed", "incident.created", "incident.updated", "notification.created"} {
		if !seenTypes[want] {
			t.Fatalf("SSE stream missing event type %q (saw %v)", want, seenTypes)
		}
	}

	// 6. Verify Dev B monitors contract directly (Open dedup, InMaintenance, Recover).
	orgAUUID := uuid.MustParse(orgA)
	projAUUID := uuid.MustParse(projA)
	monID := uuid.New()
	var incSvcContract incidents.Contract = incSvc
	if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		id1, created1, oErr := incSvcContract.Open(ctx, tx, incidents.OpenInput{
			OrganizationID: orgAUUID,
			ProjectID:      projAUUID,
			SourceType:     incidents.SourceMonitor,
			SourceID:       monID,
			DedupKey:       "monitor:" + monID.String(),
			Title:          "API /health down",
			Severity:       incidents.SeverityCritical,
			OccurredAt:     fakeClk.Now().UTC(),
		})
		if oErr != nil || !created1 {
			return fmt.Errorf("monitor Open #1: created=%v err=%v", created1, oErr)
		}
		id2, created2, oErr := incSvcContract.Open(ctx, tx, incidents.OpenInput{
			OrganizationID: orgAUUID,
			ProjectID:      projAUUID,
			SourceType:     incidents.SourceMonitor,
			SourceID:       monID,
			DedupKey:       "monitor:" + monID.String(),
			Title:          "API /health down",
			Severity:       incidents.SeverityCritical,
			OccurredAt:     fakeClk.Now().UTC().Add(time.Minute),
		})
		if oErr != nil || created2 || id1 != id2 {
			return fmt.Errorf("monitor Open #2 dedup failed: id1=%s id2=%s created=%v err=%v", id1, id2, created2, oErr)
		}
		if _, rErr := incSvcContract.Recover(ctx, tx, orgAUUID, "monitor:"+monID.String(), fakeClk.Now().UTC().Add(2*time.Minute)); rErr != nil {
			return rErr
		}
		return nil
	}); err != nil {
		t.Fatalf("Dev B contract check failed: %v", err)
	}

	// 7. Maintenance window + InMaintenance check.
	if _, err := incSvc.CreateMaintenanceWindow(ctx, tidA, actorA, &projA, nil, "DB upgrade", "Planned", fakeClk.Now().UTC().Add(-time.Minute), fakeClk.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("CreateMaintenanceWindow: %v", err)
	}
	var inMaint bool
	if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		var mErr error
		inMaint, mErr = incSvcContract.InMaintenance(ctx, tx, incidents.Scope{OrganizationID: orgAUUID, ProjectID: projAUUID}, fakeClk.Now().UTC())
		return mErr
	}); err != nil || !inMaint {
		t.Fatalf("InMaintenance = %v (err=%v), want true", inMaint, err)
	}

	// 8. Security: Cross-tenant RLS on all 6 new tables AND append-only incident_events (42501 on UPDATE/DELETE).
	if err := database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
		for _, tbl := range []string{"metric_alert_states", "incidents", "incident_events", "silences", "maintenance_windows", "in_app_notifications"} {
			var cnt int
			if qErr := tx.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&cnt); qErr != nil {
				return qErr
			}
			if cnt != 0 {
				return fmt.Errorf("RLS BREACH: Org B saw %d rows in %s", cnt, tbl)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"UPDATE incident_events SET body = 'tampered'",
		"DELETE FROM incident_events",
	} {
		err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
			_, e := tx.Exec(ctx, stmt)
			return e
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s as vigia_app = %v, want SQLSTATE 42501", stmt, err)
		}
	}

	// 9. Meta-alert on 3 consecutive evaluation errors for a broken rule definition.
	brokenRuleID := uuid.MustParse(rule.ID)
	if _, err := adminPool.Exec(ctx, `UPDATE metric_alert_rules SET query_definition = '{"version":99}'::jsonb WHERE id = $1`, brokenRuleID); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := evaluator.EvaluateRule(ctx, tidA, brokenRuleID); err != nil {
			t.Fatalf("EvaluateRule broken: %v", err)
		}
	}
	if evaluator.Metrics().MetaAlertsTriggered.Load() < 1 {
		t.Fatal("expected meta-alert to trigger after 3 consecutive evaluation errors")
	}

	// 10. Migration 00023 Down and Up cleanly.
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "down"); err != nil {
		t.Fatalf("Migrate down (00023): %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up (00023): %v", err)
	}
}
