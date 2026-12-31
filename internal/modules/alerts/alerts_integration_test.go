//go:build integration

package alerts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/projects"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/migrations"
)

const timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

// TestErrorAlertsEndToEndWithFakeClock verifies TASKS 2.5 end-to-end with
// deterministic clock.Fake over real PostgreSQL + TimescaleDB + RLS + River:
//   - Default alert rule ("Novo issue em produção") created atomically with project
//   - Transactional new_issue & regression evaluation -> River notifications job in same tx
//   - Environment, min_level, and tag filters
//   - Regression cooldown (15m default) + suppression audit log ('cooldown')
//   - Ignored issues NEVER notify and are excluded from spike counts
//   - Project-level & issue-level (GROUP BY issue_id HAVING >= threshold) spike evaluation
//   - 15m suppression digest accumulation & flush
//   - Per-destination 10/h rate limit ('rate_limited')
//   - Dynamic owner recipient resolution & 'no_recipient' suppression when unverified
//   - CRUD, POST /test, audit logs, input validation, and cross-tenant 404 isolation.
func TestErrorAlertsEndToEndWithFakeClock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := testcontainers.Run(ctx, timescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":        "vigia_admin",
			"POSTGRES_PASSWORD":    "test_admin_password",
			"POSTGRES_DB":          "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off",
			"NO_TS_TUNE":           "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(
			2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	pgHost, _ := pgCtr.Host(ctx)
	pgPort, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia_admin:test_admin_password@%s:%s/vigia?sslmode=disable", pgHost, pgPort.Port())

	if err := database.EnsureRoles(ctx, adminDSN, "test_app_password"); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	appDSN := fmt.Sprintf("postgres://vigia_app:test_app_password@%s:%s/vigia?sslmode=disable", pgHost, pgPort.Port())
	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	t.Cleanup(pool.Close)

	// Seed Org A (verified active owner) and Org B (unverified owner -> tests no_recipient).
	userA, userB := uuid.New(), uuid.New()
	orgA, orgB := uuid.New(), uuid.New()
	_, err = adminPool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
		VALUES ($1, 'owner-a@vigia.ao', 'Owner A', 'h', 'active', now()),
		       ($2, 'owner-b@vigia.ao', 'Owner B', 'h', 'active', NULL)
	`, userA, userB)
	if err != nil {
		t.Fatalf("seed users: %v", err)
	}
	_, err = adminPool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, status)
		VALUES ($1, 'Org A', 'org-a', 'active'),
		       ($2, 'Org B', 'org-b', 'active')
	`, orgA, orgB)
	if err != nil {
		t.Fatalf("seed orgs: %v", err)
	}
	_, err = adminPool.Exec(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, status)
		VALUES ($1, $2, $3, 'owner', 'active'),
		       ($4, $5, $6, 'owner', 'active')
	`, uuid.New(), orgA, userA, uuid.New(), orgB, userB)
	if err != nil {
		t.Fatalf("seed memberships: %v", err)
	}

	startTime := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	fakeClock := clock.NewFake(startTime)

	insertClient, err := jobs.NewClient(jobs.ClientOptions{
		Pool: pool,
		Role: jobs.RoleInsertOnly,
	})
	if err != nil {
		t.Fatalf("jobs.NewClient: %v", err)
	}

	orgSvc, err := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: fakeClock})
	if err != nil {
		t.Fatalf("organizations.NewService: %v", err)
	}
	alertSvc, err := alerts.NewService(alerts.ServiceConfig{
		Pool:       pool,
		Authorizer: orgSvc,
		Enqueuer:   alerts.RiverTxEnqueuer{Client: insertClient},
		Clock:      fakeClock,
	})
	if err != nil {
		t.Fatalf("alerts.NewService: %v", err)
	}
	projSvc, err := projects.NewService(projects.ServiceConfig{
		Pool:              pool,
		DefaultAlertRules: alertSvc,
		Clock:             fakeClock,
	})
	if err != nil {
		t.Fatalf("projects.NewService: %v", err)
	}
	issueSvc, err := issues.NewService(issues.ServiceConfig{
		Pool:           pool,
		Authorizer:     orgSvc,
		AlertEvaluator: alerts.NewIssuesAdapter(alertSvc),
		Clock:          fakeClock,
	})
	if err != nil {
		t.Fatalf("issues.NewService: %v", err)
	}

	tidA, _ := database.ParseTenantID(orgA.String())
	tidB, _ := database.ParseTenantID(orgB.String())
	actorA := organizations.Actor{UserID: userA.String(), Email: "owner-a@vigia.ao", MFAEnabled: true, RequestID: "req-a"}
	actorB := organizations.Actor{UserID: userB.String(), Email: "owner-b@vigia.ao", MFAEnabled: true, RequestID: "req-b"}

	countRiverJobs := func() int64 {
		var n int64
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.river_job WHERE kind = 'notifications.deliver_alert'`).Scan(&n); err != nil {
			t.Fatalf("count river_job: %v", err)
		}
		return n
	}
	countDispatches := func(org uuid.UUID, status, reason string) int64 {
		var n int64
		if reason == "" {
			err = adminPool.QueryRow(ctx, `SELECT count(*) FROM alert_dispatches WHERE organization_id = $1 AND status = $2`, org, status).Scan(&n)
		} else {
			err = adminPool.QueryRow(ctx, `SELECT count(*) FROM alert_dispatches WHERE organization_id = $1 AND status = $2 AND suppression_reason = $3`, org, status, reason).Scan(&n)
		}
		if err != nil {
			t.Fatalf("count dispatches: %v", err)
		}
		return n
	}

	// 1. Default rule created atomically with project.
	projA, err := projSvc.CreateProject(ctx, tidA, actorA, "Payments", "payments", "go")
	if err != nil {
		t.Fatalf("CreateProject A: %v", err)
	}
	projB, err := projSvc.CreateProject(ctx, tidB, actorB, "Billing", "billing", "python")
	if err != nil {
		t.Fatalf("CreateProject B: %v", err)
	}

	rulesA, err := alertSvc.ListProjectRules(ctx, tidA, actorA, projA.ID)
	if err != nil || len(rulesA) != 1 {
		t.Fatalf("expected 1 default rule for projA, got len=%d err=%v", len(rulesA), err)
	}
	if rulesA[0].RuleType != alerts.RuleTypeNewIssue || rulesA[0].Environment == nil || *rulesA[0].Environment != "production" || rulesA[0].CooldownMinutes != 15 {
		t.Fatalf("unexpected default rule: %+v", rulesA[0])
	}

	// 2. New issue in staging does NOT match default production rule; production DOES enqueue 1 River job.
	t.Run("new_issue transactional outbox and environment filter", func(t *testing.T) {
		_, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "staging",
			EventID:        "a0000000000000000000000000000001",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"staging only error"}`),
		})
		if err != nil {
			t.Fatalf("staging event: %v", err)
		}
		if got := countRiverJobs(); got != 0 {
			t.Fatalf("staging event should not trigger production rule, got %d river jobs", got)
		}

		resProd, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "a0000000000000000000000000000002",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"prod boom"}`),
		})
		if err != nil || !resProd.IsNew {
			t.Fatalf("prod event: res=%+v err=%v", resProd, err)
		}
		if got := countRiverJobs(); got != 1 {
			t.Fatalf("expected 1 River notification job after new prod issue, got %d", got)
		}

		// Second event on same issue is NOT new -> still 1 River job.
		_, err = issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "a0000000000000000000000000000003",
			ReceivedAt:     fakeClock.Now().Add(10 * time.Second),
			Payload:        json.RawMessage(`{"level":"error","message":"prod boom"}`),
		})
		if err != nil {
			t.Fatalf("2nd prod event: %v", err)
		}
		if got := countRiverJobs(); got != 1 {
			t.Fatalf("2nd event on existing issue must not re-fire new_issue, got %d jobs", got)
		}
	})

	// 3. Regression + 15m cooldown with clock.Fake.
	t.Run("regression rule and 15m cooldown with clock.Fake", func(t *testing.T) {
		prodEnv := "production"
		regRule, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID:       projA.ID,
			Name:            "Regressões em produção",
			RuleType:        alerts.RuleTypeRegression,
			Environment:     &prodEnv,
			MinLevel:        "error",
			CooldownMinutes: 15,
		})
		if err != nil {
			t.Fatalf("CreateRule regression: %v", err)
		}

		issRes, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "b0000000000000000000000000000001",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"flapping db error"}`),
		})
		if err != nil {
			t.Fatalf("seed regression issue: %v", err)
		}
		jobsBefore := countRiverJobs() // includes 1 new_issue job

		// Resolve -> regress #1 -> MUST enqueue 1 regression job.
		if _, err := issueSvc.UpdateStatus(ctx, tidA, actorA, issRes.IssueID, "resolved"); err != nil {
			t.Fatalf("resolve #1: %v", err)
		}
		fakeClock.Advance(time.Minute)
		if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "b0000000000000000000000000000002",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"flapping db error"}`),
		}); err != nil {
			t.Fatalf("regress #1: %v", err)
		}
		if got := countRiverJobs(); got != jobsBefore+1 {
			t.Fatalf("regress #1: expected %d jobs, got %d", jobsBefore+1, got)
		}

		// Resolve -> regress #2 after 5 min (inside 15m cooldown) -> MUST be suppressed ('cooldown').
		if _, err := issueSvc.UpdateStatus(ctx, tidA, actorA, issRes.IssueID, "resolved"); err != nil {
			t.Fatalf("resolve #2: %v", err)
		}
		fakeClock.Advance(5 * time.Minute)
		if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "b0000000000000000000000000000003",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"flapping db error"}`),
		}); err != nil {
			t.Fatalf("regress #2: %v", err)
		}
		if got := countRiverJobs(); got != jobsBefore+1 {
			t.Fatalf("regress #2 inside cooldown: expected %d jobs, got %d", jobsBefore+1, got)
		}
		if got := countDispatches(orgA, "suppressed", alerts.SuppressionCooldown); got < 1 {
			t.Fatalf("expected >= 1 cooldown suppression dispatch, got %d", got)
		}

		// Advance 16 min (past cooldown) -> resolve -> regress #3 -> MUST enqueue again!
		fakeClock.Advance(16 * time.Minute)
		if _, err := issueSvc.UpdateStatus(ctx, tidA, actorA, issRes.IssueID, "resolved"); err != nil {
			t.Fatalf("resolve #3: %v", err)
		}
		fakeClock.Advance(time.Minute)
		if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "b0000000000000000000000000000004",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"flapping db error"}`),
		}); err != nil {
			t.Fatalf("regress #3: %v", err)
		}
		if got := countRiverJobs(); got != jobsBefore+2 {
			t.Fatalf("regress #3 after cooldown: expected %d jobs, got %d", jobsBefore+2, got)
		}

		// Disable regression rule after this subtest so its pending digest does not mix with spike subtest counts.
		disabled := false
		if _, err := alertSvc.UpdateRule(ctx, tidA, actorA, regRule.ID, alerts.UpdateRuleInput{Enabled: &disabled}); err != nil {
			t.Fatalf("disable regression rule: %v", err)
		}
	})

	// 4. Project & issue spike evaluation + ignored exclusion + 15m digest flush.
	t.Run("spike evaluation (project and issue scope) and 15m digest", func(t *testing.T) {
		prodEnv := "production"
		// Disable default new_issue rule temporarily so spike counts are isolated.
		disabled := false
		if _, err := alertSvc.UpdateRule(ctx, tidA, actorA, rulesA[0].ID, alerts.UpdateRuleInput{Enabled: &disabled}); err != nil {
			t.Fatalf("disable default rule: %v", err)
		}

		_, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID:       projA.ID,
			Name:            "Pico por issue (checkout)",
			RuleType:        alerts.RuleTypeSpike,
			SpikeScope:      alerts.SpikeScopeIssue,
			Environment:     &prodEnv,
			MinLevel:        "error",
			Tags:            map[string]string{"svc": "checkout"},
			Threshold:       3,
			WindowMinutes:   10,
			CooldownMinutes: 15,
			DigestMinutes:   15,
		})
		if err != nil {
			t.Fatalf("CreateRule issue spike: %v", err)
		}

		// Issue 1: 4 matching events -> triggers!
		for i := range 4 {
			if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projA.ID,
				Environment:    "production",
				EventID:        fmt.Sprintf("c10000000000000000000000000000%02d", i),
				ReceivedAt:     fakeClock.Now(),
				Payload:        json.RawMessage(`{"level":"error","tags":{"svc":"checkout"},"message":"checkout timeout"}`),
			}); err != nil {
				t.Fatalf("seed spike issue 1 ev %d: %v", i, err)
			}
		}
		// Issue 2: 2 matching events (< threshold 3) -> does NOT trigger.
		for i := range 2 {
			if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projA.ID,
				Environment:    "production",
				EventID:        fmt.Sprintf("c20000000000000000000000000000%02d", i),
				ReceivedAt:     fakeClock.Now(),
				Payload:        json.RawMessage(`{"level":"error","tags":{"svc":"checkout"},"message":"checkout minor"}`),
			}); err != nil {
				t.Fatalf("seed spike issue 2 ev %d: %v", i, err)
			}
		}
		// Issue 3: 5 matching events BUT marked ignored -> MUST NOT trigger!
		var ignoredIssueID string
		for i := range 5 {
			r, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projA.ID,
				Environment:    "production",
				EventID:        fmt.Sprintf("c30000000000000000000000000000%02d", i),
				ReceivedAt:     fakeClock.Now(),
				Payload:        json.RawMessage(`{"level":"error","tags":{"svc":"checkout"},"message":"ignored noise"}`),
			})
			if err != nil {
				t.Fatalf("seed ignored issue ev %d: %v", i, err)
			}
			ignoredIssueID = r.IssueID
		}
		if _, err := issueSvc.UpdateStatus(ctx, tidA, actorA, ignoredIssueID, "ignored"); err != nil {
			t.Fatalf("ignore issue 3: %v", err)
		}

		jobsBefore := countRiverJobs()
		rep1, err := alertSvc.EvaluateSpikesAndDigests(ctx)
		if err != nil {
			t.Fatalf("EvaluateSpikesAndDigests #1: %v", err)
		}
		if rep1.Queued != 1 || countRiverJobs() != jobsBefore+1 {
			t.Fatalf("spike eval #1: expected 1 queued (only Issue 1), got rep=%+v jobs=%d", rep1, countRiverJobs()-jobsBefore)
		}

		// Advance 2m (inside 15m cooldown) -> suppressed into digest!
		fakeClock.Advance(2 * time.Minute)
		rep2, err := alertSvc.EvaluateSpikesAndDigests(ctx)
		if err != nil {
			t.Fatalf("EvaluateSpikesAndDigests #2: %v", err)
		}
		if rep2.Queued != 0 || rep2.Suppressed < 1 {
			t.Fatalf("spike eval #2 inside cooldown: expected queued=0 suppressed>=1, got %+v", rep2)
		}

		// Advance 16m (past 15m digest window, and events are now >10m old so only digest fires) -> 1 digest job!
		fakeClock.Advance(16 * time.Minute)
		rep3, err := alertSvc.EvaluateSpikesAndDigests(ctx)
		if err != nil {
			t.Fatalf("EvaluateSpikesAndDigests #3 (digest flush): %v", err)
		}
		if rep3.Queued != 1 {
			t.Fatalf("digest flush: expected 1 queued digest job, got %+v", rep3)
		}
	})

	// 5. No verified owner in Org B -> suppressed ('no_recipient'), 0 River jobs.
	t.Run("no_recipient suppression for unverified owner", func(t *testing.T) {
		jobsBefore := countRiverJobs()
		if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgB.String(),
			ProjectID:      projB.ID,
			Environment:    "production",
			EventID:        "d0000000000000000000000000000001",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","message":"orgB unverified owner"}`),
		}); err != nil {
			t.Fatalf("orgB event: %v", err)
		}
		if countRiverJobs() != jobsBefore {
			t.Fatalf("orgB with unverified owner must not enqueue River jobs")
		}
		if got := countDispatches(orgB, "suppressed", alerts.SuppressionNoRecipient); got != 1 {
			t.Fatalf("expected 1 no_recipient suppression in orgB, got %d", got)
		}
	})

	// 6. Per-destination 10/h rate limit ('rate_limited') using clock.Fake.
	t.Run("per-destination 10 per hour rate limit", func(t *testing.T) {
		// Jump forward 2 hours so previous queued dispatches are outside the 1h window.
		fakeClock.Advance(2 * time.Hour)
		enabled := true
		if _, err := alertSvc.UpdateRule(ctx, tidA, actorA, rulesA[0].ID, alerts.UpdateRuleInput{Enabled: &enabled}); err != nil {
			t.Fatalf("re-enable default rule: %v", err)
		}

		jobsBefore := countRiverJobs()
		// Create 11 distinct new issues in production within 1 minute -> first 10 queue, 11th is rate_limited!
		for i := range 11 {
			if _, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projA.ID,
				Environment:    "production",
				EventID:        fmt.Sprintf("e00000000000000000000000000000%02d", i),
				ReceivedAt:     fakeClock.Now(),
				Payload:        json.RawMessage(fmt.Sprintf(`{"level":"error","fingerprint":["rate-limit-issue-%d"],"message":"rate limit test %d"}`, i, i)),
			}); err != nil {
				t.Fatalf("rate limit event %d: %v", i, err)
			}
		}
		if got := countRiverJobs() - jobsBefore; got != 10 {
			t.Fatalf("expected exactly 10 queued jobs (10/h limit), got %d", got)
		}
		if got := countDispatches(orgA, "suppressed", alerts.SuppressionRateLimited); got < 1 {
			t.Fatalf("expected >= 1 rate_limited suppression, got %d", got)
		}
	})

	// 7. CRUD, /test, audit logs, validation bounds, and cross-tenant 404.
	t.Run("CRUD, test endpoint, audit logs, validation, and cross-tenant 404", func(t *testing.T) {
		// Validation rejects cooldown < 5, window > 60, and > 5 tags.
		if _, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID: projA.ID, Name: "Bad cooldown", RuleType: alerts.RuleTypeNewIssue, CooldownMinutes: 4,
		}); !errors.Is(err, alerts.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for cooldown=4, got %v", err)
		}
		if _, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID: projA.ID, Name: "Bad window", RuleType: alerts.RuleTypeSpike, WindowMinutes: 61,
		}); !errors.Is(err, alerts.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for window=61, got %v", err)
		}

		// TestRule (CTO #59): sends ONLY to the requesting verified caller, counts toward
		// the 10/h destination limit, and enforces max 5 tests/hour per rule.
		// Advance 2h so caller's 10/h bucket is fresh.
		fakeClock.Advance(2 * time.Hour)
		for i := range 5 {
			testSum, err := alertSvc.TestRule(ctx, tidA, actorA, rulesA[0].ID)
			if err != nil || testSum.Queued != 1 {
				t.Fatalf("CTO #59 TestRule #%d: sum=%+v err=%v", i+1, testSum, err)
			}
		}
		if _, err := alertSvc.TestRule(ctx, tidA, actorA, rulesA[0].ID); !errors.Is(err, alerts.ErrRateLimited) {
			t.Fatalf("CTO #59: expected ErrRateLimited on 6th test within 1h, got %v", err)
		}

		// Cross-tenant negative: actorB cannot read or delete Org A's rule (404).
		if _, err := alertSvc.GetRule(ctx, tidB, actorB, rulesA[0].ID); !errors.Is(err, alerts.ErrNotFound) {
			t.Fatalf("cross-tenant GetRule: expected ErrNotFound, got %v", err)
		}
		if err := alertSvc.DeleteRule(ctx, tidB, actorB, rulesA[0].ID); !errors.Is(err, alerts.ErrNotFound) {
			t.Fatalf("cross-tenant DeleteRule: expected ErrNotFound, got %v", err)
		}

		// DeleteRule succeeds for Org A and writes alert_rule.deleted audit log.
		if err := alertSvc.DeleteRule(ctx, tidA, actorA, rulesA[0].ID); err != nil {
			t.Fatalf("DeleteRule: %v", err)
		}
		var auditActions int
		if err := adminPool.QueryRow(ctx, `
			SELECT count(DISTINCT action)
			FROM audit_logs
			WHERE organization_id = $1
			  AND resource_type = 'alert_rule'
			  AND action IN ('alert_rule.created', 'alert_rule.updated', 'alert_rule.tested', 'alert_rule.deleted')
		`, orgA).Scan(&auditActions); err != nil {
			t.Fatalf("query alert_rule audit logs: %v", err)
		}
		if auditActions != 4 {
			t.Fatalf("expected all 4 alert_rule audit actions, got %d", auditActions)
		}
	})

	// 8. CTO #57: deleting an issue with alert_dispatches AND 90d retention of issues with alert_dispatches MUST succeed.
	t.Run("CTO #57 delete issue and 90d retention with alert_dispatches", func(t *testing.T) {
		prodEnv := "production"
		delRule, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID: projA.ID, Name: "CTO57 Delete Rule", RuleType: alerts.RuleTypeNewIssue, Environment: &prodEnv, MinLevel: "error",
		})
		if err != nil {
			t.Fatalf("CreateRule CTO57: %v", err)
		}

		// Issue A: deleted directly via DeleteIssue after generating an alert_dispatches row.
		resDel, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "f1000000000000000000000000000001",
			ReceivedAt:     fakeClock.Now(),
			Payload:        json.RawMessage(`{"level":"error","fingerprint":["cto57-del-issue"],"message":"delete me with alert"}`),
		})
		if err != nil {
			t.Fatalf("seed cto57 delete issue: %v", err)
		}
		if err := issueSvc.DeleteIssue(ctx, tidA, actorA, resDel.IssueID); err != nil {
			t.Fatalf("CTO #57: DeleteIssue with alert_dispatches failed: %v", err)
		}
		var nullIssueDispatches int
		if err := adminPool.QueryRow(ctx, `
			SELECT count(*) FROM alert_dispatches
			WHERE organization_id = $1 AND alert_rule_id = $2 AND issue_id IS NULL
		`, orgA, delRule.ID).Scan(&nullIssueDispatches); err != nil || nullIssueDispatches < 1 {
			t.Fatalf("CTO #57: expected alert_dispatches.issue_id set to NULL on issue delete, got count=%d err=%v", nullIssueDispatches, err)
		}

		// Issue B: aged > 90d with an alert_dispatches row -> purge_retention_batch MUST succeed!
		agedTime := time.Now().UTC().Add(-100 * 24 * time.Hour)
		resAged, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.ID,
			Environment:    "production",
			EventID:        "f1000000000000000000000000000002",
			ReceivedAt:     agedTime,
			Payload:        json.RawMessage(`{"level":"error","fingerprint":["cto57-aged-issue"],"message":"aged issue with alert"}`),
		})
		if err != nil {
			t.Fatalf("seed cto57 aged issue: %v", err)
		}
		var delIss int64
		if err := pool.QueryRow(ctx, `SELECT deleted_issues FROM purge_retention_batch(now(), 5000)`).Scan(&delIss); err != nil {
			t.Fatalf("CTO #57: purge_retention_batch failed on aged issue with alert_dispatches: %v", err)
		}
		if delIss < 1 {
			t.Fatalf("CTO #57: expected >= 1 aged issue deleted by purge_retention_batch, got %d (issue=%s)", delIss, resAged.IssueID)
		}

		// CTO #60: alert_dispatches older than 90 days MUST be purged by RunRetentionSweep.
		agedDispatchID := uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO alert_dispatches (id, organization_id, project_id, alert_rule_id, trigger_type, destination_key, status, event_count, created_at)
			VALUES ($1, $2, $3, $4, 'new_issue', 'user:aged:email', 'queued', 1, $5)
		`, agedDispatchID, orgA, projA.ID, delRule.ID, fakeClock.Now().Add(-95*24*time.Hour)); err != nil {
			t.Fatalf("seed aged alert_dispatch: %v", err)
		}
		repRet, err := issueSvc.RunRetentionSweep(ctx)
		if err != nil {
			t.Fatalf("CTO #60 RunRetentionSweep: %v", err)
		}
		if repRet.DeletedAlertDispatches < 1 {
			t.Fatalf("CTO #60: expected >= 1 deleted alert_dispatches, got %+v", repRet)
		}
		var remAged int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM alert_dispatches WHERE id = $1`, agedDispatchID).Scan(&remAged); err != nil || remAged != 0 {
			t.Fatalf("CTO #60: aged alert_dispatch still present: rem=%d err=%v", remAged, err)
		}
	})
	// 9. CTO #72: team rules notify the team's active, verified members; a deleted team falls back to the owners.
	t.Run("CTO #72 team target and fallback to owners when the team is deleted", func(t *testing.T) {
		fakeClock.Set(fakeClock.Now().Add(3 * time.Hour)) // fresh 10/h window for every destination

		memberOK, memberUnverified := uuid.New(), uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
			VALUES ($1, 'oncall@vigia.ao', 'On-call', 'h', 'active', now()),
			       ($2, 'new@vigia.ao', 'New hire', 'h', 'active', NULL)`, memberOK, memberUnverified); err != nil {
			t.Fatalf("seed team users: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO memberships (id, organization_id, user_id, role, status)
			VALUES ($1, $2, $3, 'member', 'active'), ($4, $2, $5, 'member', 'active')`,
			uuid.New(), orgA, memberOK, uuid.New(), memberUnverified); err != nil {
			t.Fatalf("seed team memberships: %v", err)
		}
		teamID := uuid.New()
		if _, err := adminPool.Exec(ctx, `INSERT INTO teams (id, organization_id, name, slug) VALUES ($1, $2, 'On-call', 'on-call')`, teamID, orgA); err != nil {
			t.Fatalf("seed team: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `INSERT INTO team_members (organization_id, team_id, user_id) VALUES ($1, $2, $3), ($1, $2, $4)`,
			orgA, teamID, memberOK, memberUnverified); err != nil {
			t.Fatalf("seed team members: %v", err)
		}

		// A dedicated project, with its default owners rule disabled, so only the team rule fires.
		projT, err := projSvc.CreateProject(ctx, tidA, actorA, "Mobile API", "mobile-api", "go")
		if err != nil {
			t.Fatalf("CreateProject T: %v", err)
		}
		defaults, err := alertSvc.ListProjectRules(ctx, tidA, actorA, projT.ID)
		if err != nil || len(defaults) != 1 {
			t.Fatalf("expected the default rule on projT, got %d err=%v", len(defaults), err)
		}
		off := false
		if _, err := alertSvc.UpdateRule(ctx, tidA, actorA, defaults[0].ID, alerts.UpdateRuleInput{Enabled: &off}); err != nil {
			t.Fatalf("disable default rule: %v", err)
		}

		// A team of another organization is a 404, like a missing one.
		foreignTeam := uuid.New()
		if _, err := adminPool.Exec(ctx, `INSERT INTO teams (id, organization_id, name, slug) VALUES ($1, $2, 'Foreign', 'foreign')`, foreignTeam, orgB); err != nil {
			t.Fatalf("seed foreign team: %v", err)
		}
		foreign := foreignTeam.String()
		if _, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID: projT.ID, Name: "Foreign team", RuleType: alerts.RuleTypeNewIssue, TeamID: &foreign,
		}); !errors.Is(err, alerts.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for a team of another org, got %v", err)
		}

		team := teamID.String()
		rule, err := alertSvc.CreateRule(ctx, tidA, actorA, alerts.CreateRuleInput{
			ProjectID: projT.ID, Name: "Team on-call", RuleType: alerts.RuleTypeNewIssue, TeamID: &team,
		})
		if err != nil {
			t.Fatalf("CreateRule team: %v", err)
		}
		if rule.TargetKind != alerts.TargetKindTeam || rule.TeamID == nil || *rule.TeamID != team {
			t.Fatalf("unexpected team rule: %+v", rule)
		}

		destinationsFor := func(eventID, fingerprint string) []string {
			t.Helper()
			res, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projT.ID,
				Environment:    "production",
				EventID:        eventID,
				ReceivedAt:     fakeClock.Now(),
				Payload:        json.RawMessage(`{"level":"error","fingerprint":["` + fingerprint + `"],"message":"team alert"}`),
			})
			if err != nil || !res.IsNew {
				t.Fatalf("process event: res=%+v err=%v", res, err)
			}
			rows, err := adminPool.Query(ctx, `
				SELECT destination_key FROM alert_dispatches
				WHERE organization_id = $1 AND alert_rule_id = $2 AND status = 'queued' AND issue_id = $3
				ORDER BY destination_key`, orgA, uuid.MustParse(rule.ID), uuid.MustParse(res.IssueID))
			if err != nil {
				t.Fatalf("query dispatches: %v", err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var k string
				if err := rows.Scan(&k); err != nil {
					t.Fatalf("scan: %v", err)
				}
				out = append(out, k)
			}
			return out
		}

		got := destinationsFor("c7200000000000000000000000000001", "cto72-team")
		want := "user:" + memberOK.String() + ":email"
		if len(got) != 1 || got[0] != want {
			t.Fatalf("team rule must notify only the verified team member %s, got %v", want, got)
		}

		// Deleting the team keeps the rule and falls back to the organization owners.
		if _, err := adminPool.Exec(ctx, `DELETE FROM teams WHERE id = $1`, teamID); err != nil {
			t.Fatalf("delete team: %v", err)
		}
		after, err := alertSvc.GetRule(ctx, tidA, actorA, rule.ID)
		if err != nil || after.TeamID != nil || after.TargetKind != alerts.TargetKindTeam {
			t.Fatalf("expected the rule to survive with no team, got %+v err=%v", after, err)
		}
		got = destinationsFor("c7200000000000000000000000000002", "cto72-fallback")
		wantOwner := "user:" + userA.String() + ":email"
		if len(got) != 1 || got[0] != wantOwner {
			t.Fatalf("a rule whose team was deleted must fall back to the owner %s, got %v", wantOwner, got)
		}

		// Switching back to the owners clears the team.
		updated, err := alertSvc.UpdateRule(ctx, tidA, actorA, rule.ID, alerts.UpdateRuleInput{ClearTeam: true})
		if err != nil || updated.TargetKind != alerts.TargetKindOrgOwnersEmail || updated.TeamID != nil {
			t.Fatalf("ClearTeam: got %+v err=%v", updated, err)
		}
	})
}
