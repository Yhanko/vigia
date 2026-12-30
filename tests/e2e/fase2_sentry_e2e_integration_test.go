//go:build integration

package e2e_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/projects"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

func waitForIssues(t *testing.T, ctx context.Context, svc *issues.Service, tid database.TenantID, actor organizations.Actor, projID string, wantCount int, timeout time.Duration) []issues.Issue {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		list, err := svc.ListIssues(ctx, tid, actor, issues.ListIssuesFilter{ProjectID: projID})
		if err == nil && len(list) >= wantCount {
			return list
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d grouped issues in project %s", wantCount, projID)
	return nil
}

// TestFase2SentrySDKEndToEnd exercises the COMPLETE Phase 2 backend path over
// real TimescaleDB 2.32.1 + PostgreSQL 18 (vigia_app + RLS + vigia_event_chunks),
// Redis 8.12.0, HTTP server, and real River ProcessErrorEventWorker:
//
//	Official Sentry Go SDK -> HTTP /api/{public_id}/envelope/ -> DSN auth ->
//	decompression -> normalization -> PII redaction -> Redis dedup -> Redis quota ->
//	River ingest queue -> ProcessErrorEventWorker -> grouped issue in `issues` ->
//	stored event in `issue_events` -> cross-tenant 404 -> quota 429 headers.
func TestFase2SentrySDKEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	adminPass := randomHex(t, 16)
	appPass := randomHex(t, 16)
	pepper := []byte(randomHex(t, 32))

	pgCtr, err := testcontainers.Run(ctx, timescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":        "vigia_admin",
			"POSTGRES_PASSWORD":    adminPass,
			"POSTGRES_DB":          "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off",
			"NO_TS_TUNE":           "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	pgHost, _ := pgCtr.Host(ctx)
	pgPort, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia_admin:%s@%s:%s/vigia?sslmode=disable", adminPass, pgHost, pgPort.Port())
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	appDSN := fmt.Sprintf("postgres://vigia_app:%s@%s:%s/vigia?sslmode=disable", appPass, pgHost, pgPort.Port())
	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 16, StatementTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	t.Cleanup(pool.Close)

	redisCtr, err := testcontainers.Run(ctx, redisImage,
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithWaitStrategy(wait.ForLog("Ready to accept connections").WithStartupTimeout(30*time.Second)),
	)
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(redisCtr) })

	rHost, _ := redisCtr.Host(ctx)
	rPort, _ := redisCtr.MappedPort(ctx, "6379/tcp")
	rdb := redis.NewClient(&redis.Options{Addr: rHost + ":" + rPort.Port()})
	t.Cleanup(func() { _ = rdb.Close() })

	// Seed tiny test plan (max_events_per_day = 3) for real 429 quota verification.
	_, err = adminPool.Exec(ctx, `
		INSERT INTO plans (
			id, name, max_events_per_month, max_events_per_day,
			rate_limit_org_per_min, rate_limit_key_per_min, max_whatsapp_per_month,
			max_projects, max_members, max_alert_rules_per_project,
			max_notification_targets, max_artifact_bytes, event_retention_days
		) VALUES ('e2e_tiny', 'E2E Tiny', 10, 3, 1000, 600, 10, 10, 15, 50, 50, 1048576, 30)
	`)
	if err != nil {
		t.Fatalf("seed e2e_tiny plan: %v", err)
	}

	// Seed owner + outsider + org.
	userID := uuid.New()
	outsiderID := uuid.New()
	orgID := uuid.New()
	_, err = adminPool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
		VALUES ($1, 'e2e-owner@vigia.ao', 'E2E Owner', 'hash', 'active', now()),
		       ($2, 'outsider@vigia.ao', 'Outsider', 'hash', 'active', now())
	`, userID, outsiderID)
	if err != nil {
		t.Fatalf("seed users: %v", err)
	}
	_, err = adminPool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, status, plan)
		VALUES ($1, 'E2E Org', 'e2e-org', 'active', 'e2e_tiny')
	`, orgID)
	if err != nil {
		t.Fatalf("seed org: %v", err)
	}
	_, err = adminPool.Exec(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, status)
		VALUES ($1, $2, $3, 'owner', 'active')
	`, uuid.New(), orgID, userID)
	if err != nil {
		t.Fatalf("seed membership: %v", err)
	}

	clk := clock.System{}
	tid, _ := database.ParseTenantID(orgID.String())
	actor := organizations.Actor{UserID: userID.String(), Email: "e2e-owner@vigia.ao", MFAEnabled: true, LastAuthAt: clk.Now()}
	outsider := organizations.Actor{UserID: outsiderID.String(), Email: "outsider@vigia.ao", MFAEnabled: true}

	orgSvc, err := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: clk})
	if err != nil {
		t.Fatalf("organizations.NewService: %v", err)
	}
	credSvc, err := credentials.NewService(credentials.ServiceConfig{
		Pool:       pool,
		Cache:      credentials.NewRedisCache(rdb),
		Pepper:     pepper,
		IngestHost: "127.0.0.1",
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("credentials.NewService: %v", err)
	}
	t.Cleanup(func() { credSvc.Close(context.Background()) })

	projSvc, err := projects.NewService(projects.ServiceConfig{
		Pool:                  pool,
		CredentialInvalidator: credSvc,
		Clock:                 clk,
	})
	if err != nil {
		t.Fatalf("projects.NewService: %v", err)
	}

	proj, err := projSvc.CreateProject(ctx, tid, actor, "Payments API", "payments-api", "go")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	dsnCred, err := credSvc.Create(ctx, tid, actor, credentials.CreateInput{
		ProjectID:      proj.ID,
		Kind:           credentials.KindDSN,
		Name:           "SDK DSN",
		AllowedOrigins: []string{"https://checkout.vigia.ao"},
	})
	if err != nil {
		t.Fatalf("Create DSN: %v", err)
	}

	limiter, err := ratelimit.NewRedisLimiter(rdb, clk)
	if err != nil {
		t.Fatalf("NewRedisLimiter: %v", err)
	}
	quotaSvc, err := quotas.NewService(quotas.ServiceConfig{
		Pool:  pool,
		Redis: rdb,
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("quotas.NewService: %v", err)
	}

	// Real issues.Service + real ProcessErrorEventWorker on River ingest queue!
	issueSvc, err := issues.NewService(issues.ServiceConfig{
		Pool:       pool,
		Authorizer: orgSvc,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("issues.NewService: %v", err)
	}

	workers := river.NewWorkers()
	river.AddWorker(workers, issues.NewProcessErrorEventWorker(issueSvc))
	workerClient, err := jobs.NewClient(jobs.ClientOptions{
		Pool:    pool,
		Role:    jobs.RoleWorker,
		Workers: workers,
	})
	if err != nil {
		t.Fatalf("jobs.NewClient worker: %v", err)
	}
	if err := workerClient.Start(ctx); err != nil {
		t.Fatalf("workerClient.Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = workerClient.Stop(stopCtx)
	})

	insertClient, err := jobs.NewClient(jobs.ClientOptions{
		Pool: pool,
		Role: jobs.RoleInsertOnly,
	})
	if err != nil {
		t.Fatalf("jobs.NewClient insert-only: %v", err)
	}

	ingestHandler, err := ingestion.NewHandler(ingestion.HandlerOptions{
		DSNAuth:              credSvc,
		Quotas:               quotaSvc,
		Limiter:              limiter,
		Redis:                rdb,
		Enqueuer:             ingestion.RiverEnqueuer{Client: insertClient},
		Backpressure:         jobs.NewBackpressureChecker(pool, jobs.QueueIngest),
		AdvertiseUnsupported: true,
		Clock:                clk,
	})
	if err != nil {
		t.Fatalf("ingestion.NewHandler: %v", err)
	}

	httpHandler := httpserver.NewHandler(httpserver.Options{
		CORSOrigins:    []string{"https://app.vigia.ao"},
		MaxBodyBytes:   1 << 20,
		MountIngestion: ingestHandler.Mount,
	})
	ts := httptest.NewServer(httpHandler)
	t.Cleanup(ts.Close)

	hostPort := strings.TrimPrefix(ts.URL, "http://")
	sentryDSN := fmt.Sprintf("http://%s@%s/%d", dsnCred.PublicKey, hostPort, proj.PublicID)

	// 1. Official Sentry Go SDK (v0.50.0): transaction dropped, error grouped into `issues` + stored in `issue_events`.
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:              sentryDSN,
		Environment:      "staging",
		Release:          "payments-api@2.0.0",
		EnableTracing:    true,
		TracesSampleRate: 1.0,
	})
	if err != nil {
		t.Fatalf("sentry.NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	hub.Scope().SetContext("debug", sentry.Context{"password": "super-secret-password-123"})
	hub.Scope().SetTag("service", "payments")

	txSpan := sentry.StartTransaction(sentry.SetHubOnContext(ctx, hub), "GET /checkout")
	txSpan.Finish()
	if !client.Flush(5 * time.Second) {
		t.Fatal("sentry-go client.Flush (transaction) timed out")
	}
	if ingestHandler.Metrics().DroppedCount("transaction") < 1 {
		t.Fatalf("expected transaction dropped count >= 1, got %d", ingestHandler.Metrics().DroppedCount("transaction"))
	}

	hub.CaptureException(errors.New("database connection timeout on checkout"))
	if !client.Flush(5 * time.Second) {
		t.Fatal("sentry-go client.Flush (error) timed out")
	}

	// Verify real grouped issue in `issues` and stored event in `issue_events`.
	groupedIssues := waitForIssues(t, ctx, issueSvc, tid, actor, proj.ID, 1, 10*time.Second)
	iss1 := groupedIssues[0]
	if iss1.GroupingVersion != "v1" || iss1.Status != "unresolved" || iss1.EventCount != 1 {
		t.Fatalf("unexpected grouped issue: %+v", iss1)
	}
	if iss1.LastEnvironment != "staging" || iss1.LastRelease != "payments-api@2.0.0" {
		t.Fatalf("unexpected env/release on issue: env=%q release=%q", iss1.LastEnvironment, iss1.LastRelease)
	}

	storedEvents, err := issueSvc.ListIssueEvents(ctx, tid, actor, iss1.ID, nil, "", 10)
	if err != nil || len(storedEvents) != 1 {
		t.Fatalf("ListIssueEvents: len=%d err=%v", len(storedEvents), err)
	}
	payloadStr := string(storedEvents[0].Payload)
	if !strings.Contains(payloadStr, "database connection timeout on checkout") {
		t.Fatalf("expected error message in stored event payload: %s", payloadStr)
	}
	if strings.Contains(payloadStr, "super-secret-password-123") {
		t.Fatalf("PII secret leaked into stored issue_events payload: %s", payloadStr)
	}

	// Cross-tenant negative: outsider gets 404 (ErrNotFound) on both issue and events.
	if _, err := issueSvc.GetIssue(ctx, tid, outsider, iss1.ID); !errors.Is(err, issues.ErrNotFound) {
		t.Fatalf("outsider GetIssue: expected ErrNotFound, got %v", err)
	}
	if _, err := issueSvc.ListIssueEvents(ctx, tid, outsider, iss1.ID, nil, "", 10); !errors.Is(err, issues.ErrNotFound) {
		t.Fatalf("outsider ListIssueEvents: expected ErrNotFound, got %v", err)
	}

	// 2. Browser-SDK wire flow: ?sentry_key= + Origin CORS + gzip + resend dedup.
	dupEventID := "11112222333344445555666677778888"
	browserEnv := fmt.Sprintf("{\"event_id\":\"%s\"}\n{\"type\":\"event\"}\n{\"event_id\":\"%s\",\"message\":\"TypeError: Cannot read property 'id' of undefined\",\"release\":\"web@2.0.0\"}\n", dupEventID, dupEventID)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(browserEnv))
	_ = gz.Close()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	sendBrowser := func() *http.Response {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
			fmt.Sprintf("%s/api/%d/envelope/?sentry_key=%s&sentry_version=7", ts.URL, proj.PublicID, dsnCred.PublicKey),
			bytes.NewReader(gzBuf.Bytes()),
		)
		req.Header.Set("Origin", "https://checkout.vigia.ao")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("browser envelope POST: %v", err)
		}
		return resp
	}

	resp1 := sendBrowser()
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("browser event #1: status=%d", resp1.StatusCode)
	}
	if resp1.Header.Get("Access-Control-Allow-Origin") != "https://checkout.vigia.ao" {
		t.Fatalf("expected ACAO=https://checkout.vigia.ao, got %q", resp1.Header.Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(resp1.Header.Get("Access-Control-Expose-Headers"), "X-Sentry-Rate-Limits") {
		t.Fatalf("expected Access-Control-Expose-Headers to include X-Sentry-Rate-Limits")
	}

	// Resend same event_id -> 200 OK, deduplicated in Redis (does NOT consume quota or create 2nd event).
	resp2 := sendBrowser()
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("browser duplicate event: status=%d", resp2.StatusCode)
	}
	if ingestHandler.Metrics().EventsDeduped.Load() < 1 {
		t.Fatalf("expected duplicate event_id to be deduplicated")
	}

	// Event #3 (fills daily quota of 3 on e2e_tiny plan -> creates 3rd distinct issue).
	hub.CaptureMessage("third unique event filling daily quota")
	client.Flush(5 * time.Second)
	waitForIssues(t, ctx, issueSvc, tid, actor, proj.ID, 3, 10*time.Second)

	// 3. Event #4 exceeds daily quota -> MUST return 429 with Retry-After and X-Sentry-Rate-Limits.
	overQuotaEnv := "{\"event_id\":\"99998888777766665555444433332222\"}\n{\"type\":\"event\"}\n{\"message\":\"over quota\"}\n"
	req4, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/api/%d/envelope/", ts.URL, proj.PublicID),
		strings.NewReader(overQuotaEnv),
	)
	req4.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key="+dsnCred.PublicKey)
	resp4, err := httpClient.Do(req4)
	if err != nil {
		t.Fatalf("over-quota POST: %v", err)
	}
	defer resp4.Body.Close()
	if resp4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on over-quota event, got %d", resp4.StatusCode)
	}
	rlHdr := resp4.Header.Get("X-Sentry-Rate-Limits")
	if !strings.Contains(rlHdr, ":error;default:organization:quota_exceeded") || resp4.Header.Get("Retry-After") == "" {
		t.Fatalf("unexpected 429 headers: X-Sentry-Rate-Limits=%q Retry-After=%q", rlHdr, resp4.Header.Get("Retry-After"))
	}
	var errBody map[string]string
	_ = json.NewDecoder(resp4.Body).Decode(&errBody)
	if errBody["detail"] == "" {
		t.Fatalf("expected Sentry-format {\"detail\": ...} error body")
	}
}
