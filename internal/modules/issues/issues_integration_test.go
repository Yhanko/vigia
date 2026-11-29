//go:build integration

package issues_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

// TestIssuesProcessingLifecycleRetentionAndDisk_CTO43f verifies:
//   - ProcessErrorEvent durable dedup (double execution idempotency)
//   - Lifecycle & regression (resolved -> regressed; ignored stays ignored)
//   - Cross-tenant 404 on GetIssue and ListIssueEvents
//   - Retention sweep (ADR-009 §3.5): drops only >30d chunks, >7d event_ids, >90d issues, >400d audit_logs
//   - Disk usage measurement (ADR-003 §6.3, CTO #43f): bytes/event with TOAST LZ4 across SDK fixtures.
func TestIssuesProcessingLifecycleRetentionAndDisk_CTO43f(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	_, pgHost, pgPort := startTimescaleContainer(ctx, t)
	adminDSN := "postgres://vigia_admin:test_admin_password@" + pgHost + ":" + pgPort + "/vigia?sslmode=disable"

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
	defer adminPool.Close()

	appDSN := "postgres://vigia_app:test_app_password@" + pgHost + ":" + pgPort + "/vigia?sslmode=disable"
	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	defer pool.Close()

	// Seed two orgs, users, memberships, and projects.
	userA, userB := uuid.New(), uuid.New()
	orgA, orgB := uuid.New(), uuid.New()
	projA, projB := uuid.New(), uuid.New()

	_, err = adminPool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
		VALUES ($1, 'a@vigia.ao', 'Alice', 'h', 'active', now()),
		       ($2, 'b@vigia.ao', 'Bob', 'h', 'active', now())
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
	_, err = adminPool.Exec(ctx, `
		INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status)
		VALUES ($1, $2, 1001, 'API A', 'api-a', 'go', 'active'),
		       ($3, $4, 1002, 'API B', 'api-b', 'python', 'active')
	`, projA, orgA, projB, orgB)
	if err != nil {
		t.Fatalf("seed projects: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	fakeClock := clock.NewFake(now)
	orgSvc, err := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: fakeClock})
	if err != nil {
		t.Fatalf("orgSvc: %v", err)
	}
	svc, err := issues.NewService(issues.ServiceConfig{
		Pool:       pool,
		Authorizer: orgSvc,
		Clock:      fakeClock,
	})
	if err != nil {
		t.Fatalf("issues.NewService: %v", err)
	}

	tidA, _ := database.ParseTenantID(orgA.String())
	tidB, _ := database.ParseTenantID(orgB.String())
	actorA := organizations.Actor{UserID: userA.String(), Email: "a@vigia.ao", MFAEnabled: true}
	actorB := organizations.Actor{UserID: userB.String(), Email: "b@vigia.ao", MFAEnabled: true}

	t.Run("double execution idempotency + lifecycle regression + ignored stays ignored", func(t *testing.T) {
		payload := json.RawMessage(`{"level":"error","release":"1.0.0","exception":{"values":[{"type":"ZeroDivisionError","value":"division by zero","stacktrace":{"frames":[{"module":"pay.calc","function":"split","in_app":true}]}}]}}`)
		args1 := ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.String(),
			Environment:    "production",
			EventID:        "10000000000000000000000000000001",
			ReceivedAt:     now,
			Payload:        payload,
		}

		// Run #1: creates issue with event_count = 1, IsNew=true, Regressed=false (CTO #50).
		res1, err := svc.ProcessErrorEvent(ctx, args1)
		if err != nil || res1.Duplicate || res1.IssueID == "" || !res1.IsNew || res1.Regressed {
			t.Fatalf("run 1: expected IsNew=true Regressed=false, got res=%+v err=%v", res1, err)
		}
		// Run #2 (exact same event_id): durable dedup -> Duplicate=true, event_count stays 1!
		res2, err := svc.ProcessErrorEvent(ctx, args1)
		if err != nil || !res2.Duplicate {
			t.Fatalf("run 2 (idempotency): expected Duplicate=true, got res=%+v err=%v", res2, err)
		}
		iss, err := svc.GetIssue(ctx, tidA, actorA, res1.IssueID)
		if err != nil || iss.EventCount != 1 || iss.Status != "unresolved" {
			t.Fatalf("after double run: issue=%+v err=%v", iss, err)
		}

		// Cross-tenant negative: actorB cannot read Org A's issue or events (404).
		if _, err := svc.GetIssue(ctx, tidA, actorB, res1.IssueID); !errors.Is(err, issues.ErrNotFound) {
			t.Fatalf("cross-tenant GetIssue: expected ErrNotFound, got %v", err)
		}
		if _, err := svc.ListIssueEvents(ctx, tidA, actorB, res1.IssueID, nil, "", 10); !errors.Is(err, issues.ErrNotFound) {
			t.Fatalf("cross-tenant ListIssueEvents: expected ErrNotFound, got %v", err)
		}
		if _, err := svc.GetIssue(ctx, tidB, actorB, res1.IssueID); !errors.Is(err, issues.ErrNotFound) {
			t.Fatalf("orgB GetIssue with orgA issueID: expected ErrNotFound, got %v", err)
		}

		// Resolve issue, then send TWO newer events (CTO #50):
		// ONLY the first event MUST have Regressed=true (and IsNew=false);
		// the second event MUST have Regressed=false (and IsNew=false).
		if _, err := svc.UpdateStatus(ctx, tidA, actorA, res1.IssueID, "resolved"); err != nil {
			t.Fatalf("resolve issue: %v", err)
		}
		args2 := args1
		args2.EventID = "10000000000000000000000000000002"
		args2.ReceivedAt = now.Add(5 * time.Minute)
		res3, err := svc.ProcessErrorEvent(ctx, args2)
		if err != nil || !res3.Regressed || res3.IsNew || res3.IssueID != res1.IssueID {
			t.Fatalf("CTO #50: expected Regressed=true IsNew=false on transition, got res=%+v err=%v", res3, err)
		}
		args2b := args1
		args2b.EventID = "1000000000000000000000000000002b"
		args2b.ReceivedAt = now.Add(6 * time.Minute)
		res3b, err := svc.ProcessErrorEvent(ctx, args2b)
		if err != nil || res3b.Regressed || res3b.IsNew || res3b.IssueID != res1.IssueID {
			t.Fatalf("CTO #50: expected Regressed=false IsNew=false on 2nd event after regression, got res=%+v err=%v", res3b, err)
		}
		iss, _ = svc.GetIssue(ctx, tidA, actorA, res1.IssueID)
		if iss.Status != "regressed" || iss.EventCount != 3 {
			t.Fatalf("expected regressed with count=3, got %+v", iss)
		}

		// Ignore issue, then send a newer event -> MUST stay "ignored"!
		if _, err := svc.UpdateStatus(ctx, tidA, actorA, res1.IssueID, "ignored"); err != nil {
			t.Fatalf("ignore issue: %v", err)
		}
		args3 := args1
		args3.EventID = "10000000000000000000000000000003"
		args3.ReceivedAt = now.Add(10 * time.Minute)
		res4, err := svc.ProcessErrorEvent(ctx, args3)
		if err != nil || res4.Regressed || res4.IsNew {
			t.Fatalf("event on ignored issue: expected Regressed=false IsNew=false, got res=%+v err=%v", res4, err)
		}
		iss, _ = svc.GetIssue(ctx, tidA, actorA, res1.IssueID)
		if iss.Status != "ignored" || iss.EventCount != 4 {
			t.Fatalf("ignored issue must stay ignored with count=4, got %+v", iss)
		}

		// CTO #48: Assign MUST validate active membership inside WithTenantTx.
		// Assigning to a user from Org B or a non-existent user MUST return the exact same ErrInvalidAssignee.
		if _, err := svc.Assign(ctx, tidA, actorA, res1.IssueID, userB.String()); !errors.Is(err, issues.ErrInvalidAssignee) {
			t.Fatalf("CTO #48: assign to Org B user: expected ErrInvalidAssignee, got %v", err)
		}
		if _, err := svc.Assign(ctx, tidA, actorA, res1.IssueID, uuid.NewString()); !errors.Is(err, issues.ErrInvalidAssignee) {
			t.Fatalf("CTO #48: assign to non-existent user: expected ErrInvalidAssignee, got %v", err)
		}
		// Assigning to an active Org A member succeeds, and unassigning ("") succeeds.
		assigned, err := svc.Assign(ctx, tidA, actorA, res1.IssueID, userA.String())
		if err != nil || assigned.AssignedTo == nil || *assigned.AssignedTo != userA.String() {
			t.Fatalf("CTO #48: assign to active Org A member: got %+v err=%v", assigned, err)
		}
		unassigned, err := svc.Assign(ctx, tidA, actorA, res1.IssueID, "")
		if err != nil || unassigned.AssignedTo != nil {
			t.Fatalf("CTO #48: unassign issue: got %+v err=%v", unassigned, err)
		}

		// CTO #49: composite FKs on issues and issue_event_ids MUST reject cross-org project_id (SQLSTATE 23503).
		_, fkErr1 := adminPool.Exec(ctx, `
			INSERT INTO issues (id, organization_id, project_id, fingerprint, title, first_seen, last_seen)
			VALUES ($1, $2, $3, decode(repeat('aa', 32), 'hex'), 'Cross-org FK test', now(), now())
		`, uuid.New(), orgA, projB)
		var pgErr1 *pgconn.PgError
		if !errors.As(fkErr1, &pgErr1) || pgErr1.Code != "23503" {
			t.Fatalf("CTO #49: expected FK violation 23503 inserting issue with (orgA, projB), got %v", fkErr1)
		}
		_, fkErr2 := adminPool.Exec(ctx, `
			INSERT INTO issue_event_ids (organization_id, project_id, event_id, received_at)
			VALUES ($1, $2, repeat('a', 32), now())
		`, orgA, projB)
		var pgErr2 *pgconn.PgError
		if !errors.As(fkErr2, &pgErr2) || pgErr2.Code != "23503" {
			t.Fatalf("CTO #49: expected FK violation 23503 inserting issue_event_ids with (orgA, projB), got %v", fkErr2)
		}

		// CTO #51: verify audit_logs recorded resolve, ignore, assign, and delete (in the same tx).
		// Create a disposable issue to test DeleteIssue audit log without disturbing the retention subtest.
		delRes, err := svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgA.String(),
			ProjectID:      projA.String(),
			Environment:    "production",
			EventID:        "10000000000000000000000000000099",
			ReceivedAt:     now,
			Payload:        json.RawMessage(`{"message":"disposable issue for delete audit test"}`),
		})
		if err != nil {
			t.Fatalf("seed disposable issue: %v", err)
		}
		if err := svc.DeleteIssue(ctx, tidA, actorA, delRes.IssueID); err != nil {
			t.Fatalf("DeleteIssue: %v", err)
		}
		var delAuditCount int
		if err := adminPool.QueryRow(ctx, `
			SELECT count(*)
			FROM audit_logs
			WHERE organization_id = $1
			  AND actor_id = $2
			  AND action = 'issue.deleted'
			  AND resource_type = 'issue'
			  AND resource_id = $3
		`, orgA, userA, delRes.IssueID).Scan(&delAuditCount); err != nil {
			t.Fatalf("query delete audit log: %v", err)
		}
		if delAuditCount != 1 {
			t.Fatalf("CTO #51: expected 1 issue.deleted audit_log entry, got %d", delAuditCount)
		}
		var lifecycleAuditCount int
		if err := adminPool.QueryRow(ctx, `
			SELECT count(DISTINCT action)
			FROM audit_logs
			WHERE organization_id = $1
			  AND actor_id = $2
			  AND resource_type = 'issue'
			  AND resource_id = $3
			  AND action IN ('issue.resolved', 'issue.ignored', 'issue.assigned')
		`, orgA, userA, res1.IssueID).Scan(&lifecycleAuditCount); err != nil {
			t.Fatalf("query lifecycle audit logs: %v", err)
		}
		if lifecycleAuditCount != 3 {
			t.Fatalf("CTO #51: expected 3 distinct lifecycle audit actions (resolved, ignored, assigned), got %d", lifecycleAuditCount)
		}
	})

	t.Run("retention sweep removes only data outside window", func(t *testing.T) {
		oldEventTime := now.Add(-45 * 24 * time.Hour)  // > 30d chunk + > 7d dedup
		oldIssueTime := now.Add(-100 * 24 * time.Hour) // > 90d issue
		oldAuditTime := now.Add(-420 * 24 * time.Hour) // > 400d audit_log

		// Seed old event (>30d) + old issue (>90d) + old audit_log (>400d) + fresh audit_log.
		_, err := svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgB.String(),
			ProjectID:      projB.String(),
			Environment:    "production",
			EventID:        "20000000000000000000000000000001",
			ReceivedAt:     oldEventTime,
			Payload:        json.RawMessage(`{"message":"aged 45d event"}`),
		})
		if err != nil {
			t.Fatalf("seed 45d event: %v", err)
		}
		_, err = svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
			OrganizationID: orgB.String(),
			ProjectID:      projB.String(),
			Environment:    "production",
			EventID:        "20000000000000000000000000000002",
			ReceivedAt:     oldIssueTime,
			Payload:        json.RawMessage(`{"message":"aged 100d issue"}`),
		})
		if err != nil {
			t.Fatalf("seed 100d issue: %v", err)
		}
		_, err = adminPool.Exec(ctx, `
			INSERT INTO audit_logs (id, organization_id, actor_type, actor_id, action, resource_type, result, request_id, created_at)
			VALUES ($1, $2, 'user', $3, 'test.old', 'org', 'success', 'req-1', $4),
			       ($5, $2, 'user', $3, 'test.new', 'org', 'success', 'req-2', $6)
		`, uuid.New(), orgB, userB, oldAuditTime, uuid.New(), now)
		if err != nil {
			t.Fatalf("seed audit_logs: %v", err)
		}

		rep, err := svc.RunRetentionSweep(ctx)
		if err != nil {
			t.Fatalf("RunRetentionSweep: %v", err)
		}
		if rep.DroppedEventChunks < 2 {
			t.Fatalf("expected >= 2 dropped chunks (45d + 100d), got %+v", rep)
		}
		if rep.DeletedEventIDs < 2 || rep.DeletedIssues < 1 || rep.DeletedAuditLogs != 1 {
			t.Fatalf("unexpected retention counts: %+v", rep)
		}

		// CTO #46: calling purge_retention_batch with a future date (now() + 10 years)
		// MUST be clamped to now() so recent rows are NEVER deleted.
		var futEIDs, futIss, futUsg, futSess, futTok int64
		if err := pool.QueryRow(ctx, `
			SELECT deleted_event_ids, deleted_issues, deleted_usage, deleted_sessions, deleted_user_tokens
			FROM purge_retention_batch(now() + INTERVAL '10 years', 5000)
		`).Scan(&futEIDs, &futIss, &futUsg, &futSess, &futTok); err != nil {
			t.Fatalf("future purge_retention_batch: %v", err)
		}
		if futEIDs != 0 || futIss != 0 || futUsg != 0 || futSess != 0 || futTok != 0 {
			t.Fatalf("SECURITY FAILURE (CTO #46): future p_now deleted recent data: eids=%d iss=%d usg=%d sess=%d tok=%d",
				futEIDs, futIss, futUsg, futSess, futTok)
		}

		// Verify fresh Org A issue & events (<30d) were NOT touched!
		listA, err := svc.ListIssues(ctx, tidA, actorA, issues.ListIssuesFilter{ProjectID: projA.String()})
		if err != nil || len(listA) != 1 {
			t.Fatalf("fresh Org A issue was unexpectedly removed: len=%d err=%v", len(listA), err)
		}

		// CTO #47: insert 12,000 expired issue_event_ids (10d old) and verify a single
		// RunRetentionSweep loops batches of 5,000 and deletes all 12,000 rows.
		_, err = adminPool.Exec(ctx, `
			INSERT INTO issue_event_ids (organization_id, project_id, event_id, received_at)
			SELECT $1, $2, 'b' || lpad(to_hex(g), 31, '0'), now() - INTERVAL '10 days'
			FROM generate_series(1, 12000) AS g
		`, orgB, projB)
		if err != nil {
			t.Fatalf("seed 12000 expired issue_event_ids: %v", err)
		}
		rep12k, err := svc.RunRetentionSweep(ctx)
		if err != nil {
			t.Fatalf("RunRetentionSweep (12k): %v", err)
		}
		if rep12k.DeletedEventIDs < 12000 {
			t.Fatalf("CTO #47: expected >= 12000 deleted_event_ids in single sweep, got %d", rep12k.DeletedEventIDs)
		}
		var remExpired int64
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM issue_event_ids WHERE received_at < now() - INTERVAL '7 days'`).Scan(&remExpired); err != nil {
			t.Fatalf("count remaining expired event_ids: %v", err)
		}
		if remExpired != 0 {
			t.Fatalf("CTO #47: expected 0 remaining expired issue_event_ids, got %d", remExpired)
		}
	})

	t.Run("CTO #58 poison-pill isolation in ProcessErrorEventWorker batch (7 valid + 1 invalid)", func(t *testing.T) {
		w := issues.NewProcessErrorEventWorker(svc)
		errs := make([]error, 8)
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				evID := fmt.Sprintf("f80000000000000000000000000000%02d", idx)
				if idx == 3 {
					evID = "invalid-short-id" // triggers ErrInvalidInput -> river.JobCancel
				}
				errs[idx] = w.Work(ctx, &river.Job[ingestion.ProcessErrorEventArgs]{
					Args: ingestion.ProcessErrorEventArgs{
						OrganizationID: orgA.String(),
						ProjectID:      projA.String(),
						Environment:    "production",
						EventID:        evID,
						ReceivedAt:     now,
						Payload:        json.RawMessage(fmt.Sprintf(`{"level":"error","message":"cto58 batch item %d"}`, idx)),
					},
				})
			}(i)
		}
		wg.Wait()

		for i, err := range errs {
			if i == 3 {
				var cancelErr *river.JobCancelError
				if !errors.As(err, &cancelErr) {
					t.Fatalf("CTO #58: invalid event (idx=3) expected river.JobCancelError, got %v", err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("CTO #58: valid event (idx=%d) failed because of poison pill in batch: %v", i, err)
			}
		}

		var savedCount int
		if err := adminPool.QueryRow(ctx, `
			SELECT count(*) FROM issue_events
			WHERE organization_id = $1 AND event_id LIKE 'f80000000000000000000000000000%'
		`, orgA).Scan(&savedCount); err != nil {
			t.Fatalf("count cto58 saved events: %v", err)
		}
		if savedCount != 7 {
			t.Fatalf("CTO #58: expected 7 valid events saved, got %d", savedCount)
		}
	})

	t.Run("disk bytes per event measurement with realistic SDK fixtures (ADR-003 §6.3, CTO #43f)", func(t *testing.T) {
		sdkFixtures := []string{
			// Node.js @sentry/node
			`{"platform":"node","level":"error","release":"api@2.1.0","tags":{"runtime":"node","route":"/v1/pay"},"exception":{"values":[{"type":"TypeError","value":"Cannot read properties of undefined (reading 'amount')","stacktrace":{"frames":[{"filename":"/app/dist/payments.js","function":"chargeCard","lineno":88,"in_app":true,"context_line":"const total = req.body.amount * 100;"}]}}]},"breadcrumbs":{"values":[{"category":"http","message":"POST /v1/pay","level":"info"}]}}`,
			// Browser @sentry/browser
			`{"platform":"javascript","level":"error","release":"web@2.1.0","tags":{"browser":"Chrome 131"},"exception":{"values":[{"type":"ChunkLoadError","value":"Loading chunk 14 failed","stacktrace":{"frames":[{"filename":"https://app.vigia.ao/assets/main.a1b2c3d4.js","function":"loadRoute","lineno":1,"colno":4421,"in_app":true}]}}]},"contexts":{"browser":{"name":"Chrome","version":"131.0"},"os":{"name":"Android","version":"14"}}}`,
			// Python sentry-sdk
			`{"platform":"python","level":"error","release":"billing@1.4.2","tags":{"framework":"fastapi"},"exception":{"values":[{"type":"IntegrityError","value":"duplicate key value violates unique constraint","stacktrace":{"frames":[{"module":"billing.repo","function":"create_invoice","lineno":142,"in_app":true,"context_line":"await session.commit()"}]}}]}}`,
			// Go sentry-go
			`{"platform":"go","level":"error","release":"worker@2.0.0","tags":{"go_version":"1.27.4"},"exception":{"values":[{"type":"*net.OpError","value":"dial tcp 10.0.1.5:5432: i/o timeout","stacktrace":{"frames":[{"module":"github.com/acme/worker/db","function":"Connect","lineno":51,"in_app":true}]}}]}}`,
			// Java io.sentry
			`{"platform":"java","level":"error","release":"ledger@3.0.1","tags":{"jvm":"21"},"exception":{"values":[{"type":"java.lang.NullPointerException","value":"Cannot invoke String.trim()","stacktrace":{"frames":[{"module":"ao.vigia.ledger.AccountService","function":"normalize","lineno":77,"in_app":true}]}}]}}`,
			// PHP sentry-laravel
			`{"platform":"php","level":"error","release":"shop@1.9.0","tags":{"php":"8.3"},"exception":{"values":[{"type":"Illuminate\\Database\\QueryException","value":"SQLSTATE[40001]: Serialization failure","stacktrace":{"frames":[{"filename":"/var/www/app/Services/OrderService.php","function":"placeOrder","lineno":210,"in_app":true}]}}]}}`,
			// .NET Sentry.AspNetCore
			`{"platform":"csharp","level":"error","release":"erp@4.2.0","tags":{"dotnet":"9.0"},"exception":{"values":[{"type":"System.InvalidOperationException","value":"Sequence contains no elements","stacktrace":{"frames":[{"module":"Erp.Controllers.InvoiceController","function":"GetLatest","lineno":64,"in_app":true}]}}]}}`,
		}

		// Insert 140 realistic events (20 rounds x 7 SDKs) into today's chunk.
		const rounds = 20
		totalInserted := 0
		for r := range rounds {
			for idx, fx := range sdkFixtures {
				totalInserted++
				evID := fmt.Sprintf("3%031x", r*100+idx+1)
				_, err := svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
					OrganizationID: orgA.String(),
					ProjectID:      projA.String(),
					Environment:    "production",
					EventID:        evID,
					ReceivedAt:     now.Add(time.Duration(totalInserted) * time.Millisecond),
					Payload:        json.RawMessage(fx),
				})
				if err != nil {
					t.Fatalf("insert fixture %d: %v", totalInserted, err)
				}
			}
		}

		var totalBytes, rowCount int64
		err := adminPool.QueryRow(ctx, `
			SELECT pg_total_relation_size('public.issue_events') +
			       COALESCE((SELECT sum(pg_total_relation_size((chunk_schema || '.' || chunk_name)::regclass))
			                 FROM timescaledb_information.chunks
			                 WHERE hypertable_name = 'issue_events'), 0),
			       (SELECT count(*) FROM public.issue_events)
		`).Scan(&totalBytes, &rowCount)
		if err != nil {
			t.Fatalf("measure disk size: %v", err)
		}
		bytesPerEvent := float64(totalBytes) / float64(rowCount)
		proj5MGB := (bytesPerEvent * 5_000_000) / (1024 * 1024 * 1024)
		t.Logf("ADR-003 §6.3 Disk Measurement (TOAST LZ4, 7 SDK fixtures): rows=%d total_bytes=%d bytes_per_event=%.1f projected_5M_events_GB=%.2f",
			rowCount, totalBytes, bytesPerEvent, proj5MGB)
	})
	t.Run("CTO #73 resolve in release, releases list, and batch path records releases and de-minifies", func(t *testing.T) {
		projR := uuid.New()
		if _, err := adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status)
			VALUES ($1, $2, 1073, 'Releases', 'releases', 'javascript', 'active')`, projR, orgA); err != nil {
			t.Fatalf("seed releases project: %v", err)
		}
		base := now.Add(2 * time.Hour)
		n := 0
		send := func(release string, at time.Time) issues.ProcessResult {
			t.Helper()
			n++
			rel := ""
			if release != "" {
				rel = fmt.Sprintf(`"release":%q,`, release)
			}
			res, err := svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projR.String(),
				Environment:    "production",
				EventID:        fmt.Sprintf("73%030d", n),
				ReceivedAt:     at,
				Payload:        json.RawMessage(`{"level":"error",` + rel + `"fingerprint":["cto73-release"],"message":"checkout failed"}`),
			})
			if err != nil {
				t.Fatalf("process event %d: %v", n, err)
			}
			return res
		}
		status := func(issueID string) string {
			t.Helper()
			iss, err := svc.GetIssue(ctx, tidA, actorA, issueID)
			if err != nil {
				t.Fatalf("GetIssue: %v", err)
			}
			return iss.Status
		}

		// Releases 0.9.0 then 1.0.0 are seen; the issue is resolved in 1.0.0.
		first := send("0.9.0", base)
		send("1.0.0", base.Add(time.Minute))
		if _, err := svc.ResolveInRelease(ctx, tidA, actorA, first.IssueID, "9.9.9"); !errors.Is(err, issues.ErrInvalidInput) {
			t.Fatalf("resolving in an unknown release must be rejected, got %v", err)
		}
		resolved, err := svc.ResolveInRelease(ctx, tidA, actorA, first.IssueID, "1.0.0")
		if err != nil || resolved.Status != "resolved" || resolved.ResolvedInRelease == nil || *resolved.ResolvedInRelease != "1.0.0" {
			t.Fatalf("ResolveInRelease: got %+v err=%v", resolved, err)
		}

		// Events from 1.0.0 itself, from the older 0.9.0 and without a release do not regress it.
		for _, rel := range []string{"1.0.0", "0.9.0", ""} {
			if res := send(rel, base.Add(10*time.Minute)); res.Regressed {
				t.Fatalf("event from release %q must not regress an issue resolved in 1.0.0", rel)
			}
			if got := status(first.IssueID); got != "resolved" {
				t.Fatalf("after an event from %q the issue must stay resolved, got %q", rel, got)
			}
		}

		// A newer release regresses it, exactly once.
		if res := send("1.1.0", base.Add(20*time.Minute)); !res.Regressed {
			t.Fatalf("an event from the newer release 1.1.0 must regress the issue")
		}
		if got := status(first.IssueID); got != "regressed" {
			t.Fatalf("expected regressed, got %q", got)
		}

		// A plain resolve clears the release, and any later event regresses again (time-based).
		plain, err := svc.UpdateStatus(ctx, tidA, actorA, first.IssueID, "resolved")
		if err != nil || plain.ResolvedInRelease != nil {
			t.Fatalf("plain resolve must clear resolved_in_release, got %+v err=%v", plain, err)
		}
		fakeClock.Set(base.Add(30 * time.Minute))
		if res := send("", base.Add(40*time.Minute)); !res.Regressed {
			t.Fatalf("after a plain resolve a new event must regress the issue")
		}

		// The batch path records releases (with the event count) and de-minifies before grouping.
		batchSvc, err := issues.NewService(issues.ServiceConfig{
			Pool:       pool,
			Authorizer: orgSvc,
			Deminifier: markingDeminifier{},
			Clock:      fakeClock,
		})
		if err != nil {
			t.Fatalf("batch issues.NewService: %v", err)
		}
		batch := make([]ingestion.ProcessErrorEventArgs, 0, 3)
		for i := range 3 {
			batch = append(batch, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projR.String(),
				Environment:    "production",
				EventID:        fmt.Sprintf("b73%029d", i),
				ReceivedAt:     base.Add(50 * time.Minute),
				Payload:        json.RawMessage(`{"level":"error","release":"2.0.0","fingerprint":["cto73-batch"],"message":"minified"}`),
			})
		}
		if _, err := batchSvc.ProcessErrorEventBatch(ctx, batch); err != nil {
			t.Fatalf("ProcessErrorEventBatch: %v", err)
		}
		var marked int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM issue_events WHERE organization_id = $1 AND project_id = $2 AND payload->>'deminified' = 'yes'`, orgA, projR).Scan(&marked); err != nil || marked != 3 {
			t.Fatalf("batch path must de-minify every event before storing it, got %d err=%v", marked, err)
		}

		rels, err := svc.ListReleases(ctx, tidA, actorA, projR.String(), nil, "", 10)
		if err != nil {
			t.Fatalf("ListReleases: %v", err)
		}
		got := map[string]int64{}
		for _, r := range rels {
			got[r.Version] = r.EventCount
		}
		if len(rels) != 4 || rels[0].Version != "2.0.0" || got["2.0.0"] != 3 || got["1.0.0"] != 2 {
			t.Fatalf("unexpected releases (most recent first, with event counts): %+v", rels)
		}
		page, err := svc.ListReleases(ctx, tidA, actorA, projR.String(), &rels[1].LastSeen, rels[1].Version, 10)
		if err != nil || len(page) != 2 {
			t.Fatalf("keyset page after the 2nd release: got %d err=%v", len(page), err)
		}

		// Another organization gets a 404 for this project's releases.
		if _, err := svc.ListReleases(ctx, tidB, actorB, projR.String(), nil, "", 10); !errors.Is(err, issues.ErrNotFound) {
			t.Fatalf("cross-tenant ListReleases must be 404, got %v", err)
		}
	})
	t.Run("CTO #74 occurrences per hour and per day with zero-filled buckets", func(t *testing.T) {
		clockNow := time.Date(2027, 3, 10, 15, 30, 0, 0, time.UTC)
		fakeClock.Set(clockNow)
		at := []time.Time{
			clockNow.Add(-10 * time.Minute),    // this hour
			clockNow.Add(-20 * time.Minute),    // this hour
			clockNow.Add(-3 * time.Hour),       // 3 hours ago
			clockNow.Add(-5 * 24 * time.Hour),  // 5 days ago (outside 24h, inside 14d)
			clockNow.Add(-30 * 24 * time.Hour), // outside both windows
		}
		var issueID string
		for i, ts := range at {
			res, err := svc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
				OrganizationID: orgA.String(),
				ProjectID:      projA.String(),
				Environment:    "production",
				EventID:        fmt.Sprintf("74%030d", i),
				ReceivedAt:     ts,
				Payload:        json.RawMessage(`{"level":"error","fingerprint":["cto74-chart"],"message":"chart"}`),
			})
			if err != nil {
				t.Fatalf("process event %d: %v", i, err)
			}
			issueID = res.IssueID
		}

		hours, err := svc.GetOccurrences(ctx, tidA, actorA, issueID, "24h")
		if err != nil || len(hours) != 24 {
			t.Fatalf("24h: got %d buckets err=%v", len(hours), err)
		}
		if !hours[23].Start.Equal(clockNow.Truncate(time.Hour)) || hours[23].Count != 2 || hours[20].Count != 1 {
			t.Fatalf("unexpected hourly buckets: last=%+v three-hours-ago=%+v", hours[23], hours[20])
		}
		var total int64
		for _, b := range hours {
			total += b.Count
		}
		if total != 3 {
			t.Fatalf("24h window must count 3 events, got %d", total)
		}

		days, err := svc.GetOccurrences(ctx, tidA, actorA, issueID, "14d")
		if err != nil || len(days) != 14 {
			t.Fatalf("14d: got %d buckets err=%v", len(days), err)
		}
		if days[13].Count != 3 || days[8].Count != 1 {
			t.Fatalf("unexpected daily buckets: today=%+v five-days-ago=%+v", days[13], days[8])
		}

		if _, err := svc.GetOccurrences(ctx, tidA, actorA, issueID, "1y"); !errors.Is(err, issues.ErrInvalidInput) {
			t.Fatalf("invalid range must be rejected, got %v", err)
		}
		if _, err := svc.GetOccurrences(ctx, tidB, actorB, issueID, "24h"); !errors.Is(err, issues.ErrNotFound) {
			t.Fatalf("cross-tenant occurrences must be 404, got %v", err)
		}
	})
}

// markingDeminifier stands in for the source maps service in CTO #73: it marks
// the payload so the test can prove the batch path calls it.
type markingDeminifier struct{}

func (markingDeminifier) DeminifyPayload(_ context.Context, _, _ string, payload json.RawMessage) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(payload, &m) != nil {
		return payload
	}
	m["deminified"] = "yes"
	out, err := json.Marshal(m)
	if err != nil {
		return payload
	}
	return out
}
