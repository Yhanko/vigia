//go:build integration

package collectors_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/collectors"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/migrations"
)

type roleAuthz struct {
	allow map[string]bool
}

func (a roleAuthz) Authorize(_ context.Context, _ database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error) {
	if perm == organizations.PermProjectRead {
		return "viewer", nil
	}
	if a.allow[actor.UserID] {
		return "owner", nil
	}
	return "", organizations.ErrForbidden
}

type countLimiter struct {
	counts map[string]int
}

func (l *countLimiter) Allow(_ context.Context, key string, limit int, _ time.Duration) (ratelimit.Result, error) {
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[key]++
	if l.counts[key] > limit {
		return ratelimit.Result{Allowed: false, Limit: limit, Remaining: 0, RetryAfter: 30 * time.Second}, nil
	}
	return ratelimit.Result{Allowed: true, Limit: limit, Remaining: limit - l.counts[key]}, nil
}
func (l *countLimiter) Peek(ctx context.Context, key string, limit int, w time.Duration) (ratelimit.Result, error) {
	return l.Allow(ctx, key, limit, w)
}
func (l *countLimiter) Reset(_ context.Context, _ string) error { return nil }

// directStoreIngester persists pulled telemetry events straight into
// metrics.PostgresTelemetryStore (same dedup + storage path as worker), and
// supports injecting a transient failure to test ADR-012 §6.4 crash recovery.
type directStoreIngester struct {
	store     *metrics.PostgresTelemetryStore
	failNext  atomic.Bool
	ingestedN atomic.Int64
}

func (d *directStoreIngester) IngestNormalizedMetricsTx(_ context.Context, _ pgx.Tx, _, _, _, _ string, pts []metrics.NormalizedMetricPoint) (int, error) {
	if d.failNext.Swap(false) {
		return 0, errors.New("simulated crash before commit")
	}
	d.ingestedN.Add(int64(len(pts)))
	return len(pts), nil
}

func (d *directStoreIngester) IngestNormalizedEventsTx(ctx context.Context, _ pgx.Tx, orgID, projectID, envID, source string, events []metrics.NormalizedTelemetryEvent) (int, error) {
	if d.failNext.Swap(false) {
		return 0, errors.New("simulated crash before commit")
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		return 0, err
	}
	n, err := d.store.WriteEventBatch(ctx, tid, projectID, envID, events)
	if err != nil {
		return 0, err
	}
	d.ingestedN.Add(int64(n))
	return n, nil
}

type noopEnqueuer struct {
	enqueued atomic.Int64
}

func (e *noopEnqueuer) EnqueueCollectorRun(_ context.Context, _, _ string) error {
	e.enqueued.Add(1)
	return nil
}

func TestPhase6_PullCollectors_ADR012_Integration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	pgCtr, err := postgres.Run(ctx,
		"timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		postgres.WithDatabase("vigia_p6_test"),
		postgres.WithUsername("vigia"),
		postgres.WithPassword("vigia_test_pass"),
		testcontainers.WithEnv(map[string]string{"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off"}),
		testcontainers.WithEnv(map[string]string{"TIMESCALEDB_TELEMETRY": "off"}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(90*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	adminDSN, err := pgCtr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("conn string: %v", err)
	}
	if err := database.EnsureRoles(ctx, adminDSN, "vigia_app_p6_pass"); err != nil {
		t.Fatalf("ensure roles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 6})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()

	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	// Testcontainers inside --network host may report the Docker bridge IP
	// (172.17.0.1), which ssrf MUST block even in loopback test mode; target
	// 127.0.0.1 directly since the mapped port is bound on loopback.
	pgHost := "127.0.0.1"
	pgPortNum, _ := strconv.Atoi(u.Port())
	pgPort := uint16(pgPortNum)
	pgDB := strings.TrimPrefix(u.Path, "/")

	uApp := *u
	uApp.User = url.UserPassword("vigia_app", "vigia_app_p6_pass")
	appPool, err := database.NewPool(ctx, uApp.String(), database.PoolOptions{MaxConns: 10})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	defer appPool.Close()

	// Seed two tenants (Org A & Org B), projects, owner & member users.
	orgA, orgB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	projA, projB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	ownerID, memberID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	tidA, _ := database.ParseTenantID(orgA.String())
	tidB, _ := database.ParseTenantID(orgB.String())

	for _, st := range []string{
		fmt.Sprintf(`INSERT INTO users (id, email, name, password_hash) VALUES ('%s','owner@a.ao','Owner','x'), ('%s','member@a.ao','Member','x')`, ownerID, memberID),
		fmt.Sprintf(`INSERT INTO organizations (id, name, slug, plan) VALUES ('%s','Org A','org-a','beta'), ('%s','Org B','org-b','beta')`, orgA, orgB),
		fmt.Sprintf(`INSERT INTO projects (id, organization_id, name, slug, platform, public_id) VALUES ('%s','%s','Proj A','proj-a','go',1001), ('%s','%s','Proj B','proj-b','go',1002)`, projA, orgA, projB, orgB),
	} {
		if _, err := adminPool.Exec(ctx, st); err != nil {
			t.Fatalf("seed %q: %v", st, err)
		}
	}

	// Setup simulated external customer schema, view, and 4 PostgreSQL roles (ADR-012 §6.2):
	// 1. superuser (`vigia`) -> MUST be rejected
	// 2. bypassrls role (`ext_bypassrls`) -> MUST be rejected
	// 3. write-privileged role (`ext_writer`) -> MUST be rejected
	// 4. dedicated SELECT-only role (`ext_readonly`) -> MUST succeed
	extSetup := []string{
		`CREATE SCHEMA customer_ext`,
		`CREATE TABLE customer_ext.orders (
			id BIGINT PRIMARY KEY,
			updated_at TIMESTAMPTZ NOT NULL,
			title TEXT NOT NULL,
			secret_note TEXT NOT NULL
		)`,
		`CREATE VIEW customer_ext.v_orders AS SELECT id, updated_at, title, secret_note FROM customer_ext.orders`,
		`CREATE VIEW customer_ext.v_slow AS SELECT id, updated_at, (CASE WHEN pg_sleep(1.5) IS NULL THEN title ELSE title END) AS title FROM customer_ext.orders`,
		`CREATE ROLE ext_bypassrls LOGIN PASSWORD 'ext_pass_1' BYPASSRLS`,
		`GRANT USAGE ON SCHEMA customer_ext TO ext_bypassrls`,
		`GRANT SELECT ON customer_ext.v_orders TO ext_bypassrls`,
		`CREATE ROLE ext_writer LOGIN PASSWORD 'ext_pass_2'`,
		`GRANT USAGE ON SCHEMA customer_ext TO ext_writer`,
		`GRANT SELECT, INSERT, UPDATE ON customer_ext.v_orders TO ext_writer`,
		`CREATE ROLE ext_readonly LOGIN PASSWORD 'ext_pass_3'`,
		`GRANT USAGE ON SCHEMA customer_ext TO ext_readonly`,
		`GRANT SELECT ON customer_ext.v_orders, customer_ext.v_slow TO ext_readonly`,
		// Insert 5 rows where 3 share the EXACT SAME updated_at across page boundary (limit=2)!
		`INSERT INTO customer_ext.orders (id, updated_at, title, secret_note) VALUES
			(1, '2026-12-30T10:00:00Z', 'Order 1 ok', 'password=topsecret1'),
			(2, '2026-12-30T10:01:00Z', 'Order 2 tie A', 'postgres://u:hunter2@db:5432/x'),
			(3, '2026-12-30T10:01:00Z', 'Order 3 tie B', 'Bearer sk_live_secret_token_999'),
			(4, '2026-12-30T10:01:00Z', 'Order 4 tie C', 'normal note'),
			(5, '2026-12-30T10:02:00Z', 'Order 5 final', 'clean')`,
	}
	for _, st := range extSetup {
		if _, err := adminPool.Exec(ctx, st); err != nil {
			t.Fatalf("external customer db setup %q: %v", st, err)
		}
	}

	// Build encrypter, metrics store, incidents contract, and collectors service/handler.
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	kr, err := crypto.ParseKeyring([]byte("v1:" + hex.EncodeToString(rawKey)))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(kr)
	if err != nil {
		t.Fatal(err)
	}
	telStore := metrics.NewPostgresTelemetryStore(appPool)
	ingester := &directStoreIngester{store: telStore}
	incSvc, err := incidents.NewService(incidents.ServiceConfig{Pool: appPool, Clock: clock.System{}})
	if err != nil {
		t.Fatal(err)
	}
	// Start mock HTTP feed early so we know its ephemeral port for SSRF test allowlist.
	var httpFail atomic.Bool
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpFail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		since := r.URL.Query().Get("since")
		w.Header().Set("Content-Type", "application/json")
		if since == "" {
			_, _ = w.Write([]byte(`{"items":[{"id":"h1","ts":"2026-12-30T11:00:00Z","title":"HTTP event 1","severity":"warning"}]}`))
		} else {
			_, _ = w.Write([]byte(`{"items":[{"id":"h2","ts":"2026-12-30T11:05:00Z","title":"HTTP event 2","severity":"error"}]}`))
		}
	}))
	defer httpSrv.Close()
	httpSrvURL, _ := url.Parse(httpSrv.URL)
	httpSrvPort, _ := strconv.Atoi(httpSrvURL.Port())

	enq := &noopEnqueuer{}
	testHTTPClient, err := ssrf.NewClientForTests(ssrf.Options{
		Timeout:          5 * time.Second,
		MaxResponseBytes: collectors.MaxHTTPResponseBytes,
		AllowedPorts:     map[uint16]struct{}{uint16(httpSrvPort): {}},
	}, ssrf.TestOptions{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	testPGXDialer := ssrf.NewPGXDialerForTests(ssrf.PGXDialerOptions{
		MaxReadBytes: collectors.MaxDBReadBytes,
	}, true)

	authz := roleAuthz{allow: map[string]bool{ownerID.String(): true}}
	svc, err := collectors.NewService(collectors.ServiceConfig{
		Pool:               appPool,
		Authorizer:         authz,
		Cipher:             enc,
		Ingester:           ingester,
		Incidents:          incSvc,
		Enqueuer:           enq,
		HTTPClient:         testHTTPClient,
		PGXDialer:          testPGXDialer,
		RequireHTTPS:       false,
		DisableDBTLSForTst: true,
		Clock:              clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	lim := &countLimiter{}
	h, err := collectors.NewHandler(svc, lim, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	var curUser atomic.Value
	curUser.Store(ownerID.String())
	var curLastAuth atomic.Value
	curLastAuth.Store(time.Now().UTC())

	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid := curUser.Load().(string)
			la := curLastAuth.Load().(time.Time)
			ctxWithUser := identity.WithActiveSession(r.Context(), identity.ActiveSession{
				UserID:     uid,
				UserEmail:  "owner@a.ao",
				LastAuthAt: la,
			})
			next.ServeHTTP(w, r.WithContext(ctxWithUser))
		})
	})
	h.Mount(router)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// ── 1. Hostile PG* env vars MUST be ignored by db_readonly (ADR-012 §6.2) ─
	t.Setenv("PGHOST", "192.0.2.1")
	t.Setenv("PGPORT", "1")
	t.Setenv("PGUSER", "vigia")
	t.Setenv("PGPASSWORD", "wrong_env_password")
	t.Setenv("PGDATABASE", "nonexistent_env_db")
	t.Setenv("PGPASSFILE", "/nonexistent/.pgpass")

	// ── 2. Production SSRF PGX dialer rejects loopback DB host ──────────────
	prodPGX := ssrf.NewPGXDialer(ssrf.PGXDialerOptions{MaxReadBytes: collectors.MaxDBReadBytes})
	_, ssrfCode, ssrfErr := collectors.PullDBReadOnly(ctx, "col-ssrf-db", collectors.DBReadOnlyConfig{
		Engine:           "postgres",
		Host:             "127.0.0.1",
		Port:             pgPort,
		Database:         pgDB,
		Username:         "ext_readonly",
		Schema:           "customer_ext",
		View:             "v_orders",
		Columns:          []string{"title"},
		CursorColumn:     "updated_at",
		TiebreakerColumn: "id",
	}, "ext_pass_3", prodPGX, 5*time.Second, "", "", true)
	if ssrfErr == nil || ssrfCode != "BLOCKED_ADDRESS" {
		t.Fatalf("prod PGX dialer must block 127.0.0.1 with BLOCKED_ADDRESS, got code=%q err=%v", ssrfCode, ssrfErr)
	}

	// ── 3. db_readonly privilege checks (ADR-012 §6.2): superuser, BYPASSRLS, write ─
	dbBaseCfg := func(user string) map[string]any {
		return map[string]any{
			"engine":            "postgres",
			"host":              pgHost,
			"port":              pgPort,
			"database":          pgDB,
			"username":          user,
			"schema":            "customer_ext",
			"view":              "v_orders",
			"columns":           []string{"title", "secret_note"},
			"cursor_column":     "updated_at",
			"tiebreaker_column": "id",
			"limit":             2,
			"column_mapping":    map[string]string{"title": "title"},
		}
	}

	rejectedRoles := []struct {
		name string
		user string
		pass string
	}{
		{"superuser", "vigia", "vigia_test_pass"},
		{"bypassrls", "ext_bypassrls", "ext_pass_1"},
		{"writer", "ext_writer", "ext_pass_2"},
	}
	for _, rr := range rejectedRoles {
		rec := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/projects/"+projA.String()+"/collectors", map[string]any{
			"name":        "Bad Role " + rr.name,
			"kind":        "db_readonly",
			"output_kind": "events",
			"config":      dbBaseCfg(rr.user),
			"credentials": map[string]string{"db_pass": rr.pass},
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s collector: %d %s", rr.name, rec.Code, rec.Body.String())
		}
		var created collectors.Collector
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		// /test MUST reject with 422 DB_PRIVILEGE_VIOLATION!
		testRec := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/collectors/"+created.ID+"/test", nil)
		if testRec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("role %s: expected 422 DB_PRIVILEGE_VIOLATION, got %d %s", rr.name, testRec.Code, testRec.Body.String())
		}
		// Clean up so quota doesn't get filled.
		delRec := doReq(http.MethodDelete, "/organizations/"+orgA.String()+"/collectors/"+created.ID, nil)
		if delRec.Code != http.StatusNoContent {
			t.Fatalf("delete %s: %d", rr.name, delRec.Code)
		}
	}

	// ── 4. Dedicated SELECT-only role succeeds, /test returns <=3 redacted items ─
	createRO := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/projects/"+projA.String()+"/collectors", map[string]any{
		"name":        "Orders RO",
		"kind":        "db_readonly",
		"output_kind": "events",
		"config":      dbBaseCfg("ext_readonly"),
		"credentials": map[string]string{"db_pass": "ext_pass_3"},
	})
	if createRO.Code != http.StatusCreated {
		t.Fatalf("create RO collector: %d %s", createRO.Code, createRO.Body.String())
	}
	var roCol collectors.Collector
	_ = json.Unmarshal(createRO.Body.Bytes(), &roCol)
	if !roCol.HasCredentials {
		t.Fatal("expected has_credentials=true")
	}
	// Verify plaintext password is NEVER stored in DB or returned by API.
	if strings.Contains(createRO.Body.String(), "ext_pass_3") {
		t.Fatal("credential leaked in API response")
	}
	var rawEnc []byte
	if err := adminPool.QueryRow(ctx, `SELECT credentials_encrypted FROM collectors WHERE id = $1`, roCol.ID).Scan(&rawEnc); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawEnc, []byte("ext_pass_3")) {
		t.Fatal("plaintext credential stored in database")
	}

	testRO := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID+"/test", nil)
	if testRO.Code != http.StatusOK {
		t.Fatalf("SELECT-only /test failed: %d %s", testRO.Code, testRO.Body.String())
	}
	if strings.Contains(testRO.Body.String(), "topsecret1") || strings.Contains(testRO.Body.String(), "hunter2") {
		t.Fatalf("secret leaked in /test preview: %s", testRO.Body.String())
	}
	var previewResp struct {
		Preview []map[string]any `json:"preview"`
	}
	_ = json.Unmarshal(testRO.Body.Bytes(), &previewResp)
	if len(previewResp.Preview) == 0 || len(previewResp.Preview) > collectors.MaxTestPreviewItems {
		t.Fatalf("expected 1..3 preview items, got %d", len(previewResp.Preview))
	}

	// ── 5. Tied timestamps across page boundaries (limit=2, 5 rows) + crash recovery (ADR-012 §6.4) ─
	// Run 1: inject crash before commit -> cursor MUST NOT advance!
	ingester.failNext.Store(true)
	if err := svc.ExecuteCollector(ctx, tidA, roCol.ID); err == nil {
		t.Fatal("expected simulated crash error on run 1")
	}
	afterCrash, err := svc.Get(ctx, tidA, organizations.Actor{UserID: ownerID.String()}, roCol.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterCrash.CursorValue != "" || afterCrash.CursorTiebreaker != "" {
		t.Fatalf("cursor advanced despite crash before commit: %q / %q", afterCrash.CursorValue, afterCrash.CursorTiebreaker)
	}

	// Now run 4 paginated cycles (limit=2 -> pages: [1,2], [3,4], [5], []).
	for i := 0; i < 4; i++ {
		if err := svc.ExecuteCollector(ctx, tidA, roCol.ID); err != nil {
			t.Fatalf("ExecuteCollector page %d failed: %v", i+1, err)
		}
	}
	var persistedCount int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM telemetry_events WHERE organization_id = $1 AND project_id = $2`, orgA, projA).Scan(&persistedCount); err != nil {
		t.Fatal(err)
	}
	if persistedCount != 5 {
		t.Fatalf("tied-timestamp pagination + replay expected exactly 5 unique events, got %d", persistedCount)
	}

	// Verify redacted content persisted in telemetry_events (no secret leakage).
	var leakCount int
	if err := adminPool.QueryRow(ctx, `
		SELECT count(*) FROM telemetry_events
		WHERE organization_id = $1
		  AND (attributes::text LIKE '%hunter2%' OR attributes::text LIKE '%topsecret1%' OR attributes::text LIKE '%sk_live_secret_token_999%')
	`, orgA).Scan(&leakCount); err != nil {
		t.Fatal(err)
	}
	if leakCount != 0 {
		t.Fatalf("secrets leaked into telemetry_events: %d rows", leakCount)
	}

	// ── 6. statement_timeout & MaxReadBytes wire cap (ADR-012 §6.2) ─────────
	_, slowCode, slowErr := collectors.PullDBReadOnly(ctx, "col-slow", collectors.DBReadOnlyConfig{
		Engine:           "postgres",
		Host:             pgHost,
		Port:             pgPort,
		Database:         pgDB,
		Username:         "ext_readonly",
		Schema:           "customer_ext",
		View:             "v_slow",
		Columns:          []string{"title"},
		CursorColumn:     "updated_at",
		TiebreakerColumn: "id",
	}, "ext_pass_3", testPGXDialer, 200*time.Millisecond, "", "", true)
	if slowErr == nil || slowCode != "TIMEOUT" {
		t.Fatalf("expected TIMEOUT on slow view, got code=%q err=%v", slowCode, slowErr)
	}

	tinyWireDialer := ssrf.NewPGXDialerForTests(ssrf.PGXDialerOptions{MaxReadBytes: 128}, true)
	_, wireCode, wireErr := collectors.PullDBReadOnly(ctx, "col-wire", collectors.DBReadOnlyConfig{
		Engine:           "postgres",
		Host:             pgHost,
		Port:             pgPort,
		Database:         pgDB,
		Username:         "ext_readonly",
		Schema:           "customer_ext",
		View:             "v_orders",
		Columns:          []string{"title", "secret_note"},
		CursorColumn:     "updated_at",
		TiebreakerColumn: "id",
	}, "ext_pass_3", tinyWireDialer, 5*time.Second, "", "", true)
	if wireErr == nil || wireCode != "TOO_LARGE" {
		t.Fatalf("expected TOO_LARGE on tiny wire-read cap, got code=%q err=%v", wireCode, wireErr)
	}

	// ── 7. E2E http_get_json incremental pull + auto-disable after 20 failures ─
	createHTTP := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/projects/"+projA.String()+"/collectors", map[string]any{
		"name":        "HTTP Feed",
		"kind":        "http_get_json",
		"output_kind": "events",
		"config": map[string]any{
			"url":                httpSrv.URL + "/feed",
			"items_path":         "$.items[*]",
			"cursor_field":       "$.ts",
			"tiebreaker_field":   "$.id",
			"cursor_query_param": "since",
			"mapping":            map[string]string{"title": "$.title", "severity": "$.severity"},
		},
	})
	if createHTTP.Code != http.StatusCreated {
		t.Fatalf("create HTTP collector: %d %s", createHTTP.Code, createHTTP.Body.String())
	}
	var httpCol collectors.Collector
	_ = json.Unmarshal(createHTTP.Body.Bytes(), &httpCol)

	if err := svc.ExecuteCollector(ctx, tidA, httpCol.ID); err != nil {
		t.Fatalf("HTTP pull 1 failed: %v", err)
	}
	if err := svc.ExecuteCollector(ctx, tidA, httpCol.ID); err != nil {
		t.Fatalf("HTTP pull 2 failed: %v", err)
	}
	var totalAfterHTTP int
	_ = adminPool.QueryRow(ctx, `SELECT count(*) FROM telemetry_events WHERE organization_id = $1`, orgA).Scan(&totalAfterHTTP)
	if totalAfterHTTP != 7 {
		t.Fatalf("expected 5 DB + 2 HTTP = 7 events, got %d", totalAfterHTTP)
	}

	// Trigger 20 consecutive failures -> auto-disable + platform incident!
	httpFail.Store(true)
	for i := 0; i < collectors.MaxConsecutiveFailures; i++ {
		if err := svc.ExecuteCollector(ctx, tidA, httpCol.ID); err != nil {
			t.Fatalf("ExecuteCollector failure %d returned unexpected err: %v", i+1, err)
		}
	}
	disabledCol, err := svc.Get(ctx, tidA, organizations.Actor{UserID: ownerID.String()}, httpCol.ID)
	if err != nil {
		t.Fatal(err)
	}
	if disabledCol.Enabled || disabledCol.ConsecutiveFailures != collectors.MaxConsecutiveFailures {
		t.Fatalf("expected auto-disabled after 20 failures, got enabled=%v failures=%d", disabledCol.Enabled, disabledCol.ConsecutiveFailures)
	}
	var incCount int
	_ = adminPool.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE organization_id = $1 AND source_type = 'platform'`, orgA).Scan(&incCount)
	if incCount < 1 {
		t.Fatalf("expected platform incident opened on auto-disable, got %d", incCount)
	}

	// ── 8. Host/port change requires re-entering credentials (ADR-012 §3.6) ─
	badPatchCfg := dbBaseCfg("ext_readonly")
	badPatchCfg["host"] = "evil.attacker.example.com"
	patchRec := doReq(http.MethodPatch, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID, map[string]any{
		"config": badPatchCfg,
	})
	if patchRec.Code != http.StatusBadRequest || !strings.Contains(patchRec.Body.String(), "REENTER_CREDENTIALS_REQUIRED") {
		t.Fatalf("expected 400 REENTER_CREDENTIALS_REQUIRED on host change, got %d %s", patchRec.Code, patchRec.Body.String())
	}

	// ── 9. RBAC (member=403), stale auth (401 REAUTH_REQUIRED), cross-tenant RLS ─
	curUser.Store(memberID.String())
	forbidRec := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID+"/run", nil)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("member must get 403 on /run, got %d", forbidRec.Code)
	}
	curUser.Store(ownerID.String())
	curLastAuth.Store(time.Now().UTC().Add(-20 * time.Minute))
	reauthRec := doReq(http.MethodPatch, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID, map[string]any{
		"credentials": map[string]string{"db_pass": "ext_pass_3"},
	})
	if reauthRec.Code != http.StatusUnauthorized || !strings.Contains(reauthRec.Body.String(), "REAUTH_REQUIRED") {
		t.Fatalf("stale auth must get 401 REAUTH_REQUIRED, got %d %s", reauthRec.Code, reauthRec.Body.String())
	}
	curLastAuth.Store(time.Now().UTC())

	// Cross-tenant RLS isolation: Org B sees 0 collectors!
	var orgBCount int
	if err := database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM collectors`).Scan(&orgBCount)
	}); err != nil {
		t.Fatal(err)
	}
	if orgBCount != 0 {
		t.Fatalf("RLS breach: Org B saw %d collectors belonging to Org A", orgBCount)
	}

	// ── 10. Combined /test + /run rate limit (10/min/org) & 10-collector org quota ─
	lim.counts = map[string]int{} // reset counter
	for i := 0; i < collectors.TestAndRunRateLimitPerMin; i++ {
		r := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID+"/run", nil)
		if r.Code != http.StatusAccepted {
			t.Fatalf("run %d expected 202, got %d %s", i+1, r.Code, r.Body.String())
		}
	}
	r11 := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/collectors/"+roCol.ID+"/run", nil)
	if r11.Code != http.StatusTooManyRequests {
		t.Fatalf("11th /run in 1 min must return 429, got %d", r11.Code)
	}

	// Already have 2 collectors in Org A (roCol + httpCol); create 7 more, then 12 at the same time: only one fits.
	for i := 0; i < collectors.MaxCollectorsPerOrg-3; i++ {
		rec := doReq(http.MethodPost, "/organizations/"+orgA.String()+"/projects/"+projA.String()+"/collectors", map[string]any{
			"name":        fmt.Sprintf("Quota Col %d", i+3),
			"kind":        "http_get_json",
			"output_kind": "events",
			"config": map[string]any{
				"url":              httpSrv.URL + "/feed",
				"tiebreaker_field": "$.id",
				"mapping":          map[string]string{"title": "$.title"},
			},
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("quota create %d expected 201, got %d %s", i+3, rec.Code, rec.Body.String())
		}
	}
	codes := make(chan int, 12)
	for range cap(codes) {
		go func() {
			codes <- doReq(http.MethodPost, "/organizations/"+orgA.String()+"/projects/"+projA.String()+"/collectors", map[string]any{
				"name":        "Last one",
				"kind":        "http_get_json",
				"output_kind": "events",
				"config": map[string]any{
					"url":              httpSrv.URL + "/feed",
					"tiebreaker_field": "$.id",
					"mapping":          map[string]string{"title": "$.title"},
				},
			}).Code
		}()
	}
	got := map[int]int{}
	for range cap(codes) {
		got[<-codes]++
	}
	if got[http.StatusCreated] != 1 || got[http.StatusTooManyRequests] != cap(codes)-1 {
		t.Fatalf("one free place and 12 requests: got %v", got)
	}

	// ── 11. list_due_collectors() SECURITY DEFINER helper ───────────────────
	var dueCount int
	if err := appPool.QueryRow(ctx, `SELECT count(*) FROM list_due_collectors()`).Scan(&dueCount); err != nil {
		t.Fatalf("list_due_collectors failed: %v", err)
	}
	if dueCount == 0 {
		t.Fatal("expected due collectors from list_due_collectors()")
	}
}
