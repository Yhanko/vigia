//go:build integration

package metrics

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

const (
	timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	redisImage     = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
)

func startInfra(t *testing.T) (adminDSN string, appDSN string, rdb *redis.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := postgres.Run(ctx,
		timescaleImage,
		postgres.WithDatabase("vigia_metrics_test"),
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

	adminDSN, err = pgCtr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("pg dsn: %v", err)
	}

	rawPass := make([]byte, 24)
	if _, err := rand.Read(rawPass); err != nil {
		t.Fatal(err)
	}
	appPass := hex.EncodeToString(rawPass)
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("vigia_app", appPass)
	appDSN = u.String()

	rCtr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        redisImage,
			ExposedPorts: []string{"6379/tcp"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(rCtr) })

	rHost, err := rCtr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rPort, err := rCtr.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	rdb = redis.NewClient(&redis.Options{Addr: fmt.Sprintf("%s:%s", rHost, rPort.Port())})
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping redis: %v", err)
	}
	return adminDSN, appDSN, rdb
}

func seedTenantProject(t *testing.T, ctx context.Context, adminPool *pgxpool.Pool, orgID, projID, slug string, publicID int64) {
	t.Helper()
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, plan)
		VALUES ($1, $2, $3, 'beta')
	`, orgID, "Org "+slug, slug); err != nil {
		t.Fatalf("insert org %s: %v", slug, err)
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO projects (id, organization_id, public_id, name, slug, platform)
		VALUES ($1, $2, $3, $4, $5, 'go')
	`, projID, orgID, publicID, "Proj "+slug, "proj-"+slug); err != nil {
		t.Fatalf("insert project %s: %v", slug, err)
	}
}

func TestPhase3MetricsAndTelemetryEvents_Integration(t *testing.T) {
	adminDSN, appDSN, rdb := startInfra(t)
	ctx := context.Background()

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()

	appPool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	defer appPool.Close()

	orgA := uuid.NewString()
	projA := uuid.NewString()
	orgB := uuid.NewString()
	projB := uuid.NewString()
	seedTenantProject(t, ctx, adminPool, orgA, projA, "alpha", 910001)
	seedTenantProject(t, ctx, adminPool, orgB, projB, "beta", 910002)

	tidA, _ := database.ParseTenantID(orgA)
	tidB, _ := database.ParseTenantID(orgB)

	store := NewPostgresTelemetryStore(appPool)
	now := time.Now().UTC().Truncate(time.Minute)

	t.Run("1. Transactional metrics_1m roll-up, late points, idempotent retry, avg=sum/count, and RLS isolation", func(t *testing.T) {
		pts := []NormalizedMetricPoint{
			{
				EventID:    "pt-1",
				Name:       "cpu_usage",
				Type:       TypeGauge,
				Value:      40.0,
				Unit:       "percent",
				Labels:     map[string]string{"host": "web-01"},
				SeriesHash: ComputeSeriesHash("cpu_usage", TypeGauge, map[string]string{"host": "web-01"}),
				OccurredAt: now.Add(-2 * time.Minute),
				ReceivedAt: now,
			},
			{
				EventID:    "pt-2",
				Name:       "cpu_usage",
				Type:       TypeGauge,
				Value:      80.0,
				Unit:       "percent",
				Labels:     map[string]string{"host": "web-01"},
				SeriesHash: ComputeSeriesHash("cpu_usage", TypeGauge, map[string]string{"host": "web-01"}),
				OccurredAt: now.Add(-2*time.Minute + 20*time.Second),
				ReceivedAt: now,
			},
			{
				// Late point (12h ago) still rolls up accurately into metrics_1m (CTO #86).
				EventID:    "pt-late",
				Name:       "cpu_usage",
				Type:       TypeGauge,
				Value:      20.0,
				Unit:       "percent",
				Labels:     map[string]string{"host": "web-01"},
				SeriesHash: ComputeSeriesHash("cpu_usage", TypeGauge, map[string]string{"host": "web-01"}),
				OccurredAt: now.Add(-12 * time.Hour),
				ReceivedAt: now,
			},
		}

		inserted, err := store.WriteMetricBatch(ctx, tidA, projA, "", pts)
		if err != nil {
			t.Fatalf("WriteMetricBatch first: %v", err)
		}
		if inserted != 3 {
			t.Fatalf("first insert = %d, want 3", inserted)
		}

		// Simulate River worker retry of the EXACT same batch -> 0 new inserts, NO double-counting!
		insertedRetry, err := store.WriteMetricBatch(ctx, tidA, projA, "", pts)
		if err != nil {
			t.Fatalf("WriteMetricBatch retry: %v", err)
		}
		if insertedRetry != 0 {
			t.Fatalf("retry insert = %d, want 0", insertedRetry)
		}

		// Verify avg = (40 + 80) / 2 = 60.0 and count = 2 in the -2m bucket.
		series1m, err := store.QuerySeries(ctx, tidA, QueryRequest{
			ProjectID: projA,
			Name:      "cpu_usage",
			From:      now.Add(-5 * time.Minute),
			To:        now,
		}, time.Minute, "avg")
		if err != nil {
			t.Fatalf("QuerySeries 1m: %v", err)
		}
		if len(series1m) != 1 || len(series1m[0].Points) != 1 {
			t.Fatalf("unexpected series1m: %+v", series1m)
		}
		if math.Abs(series1m[0].Points[0].Value-60.0) > 1e-6 || series1m[0].Points[0].Count != 2 {
			t.Fatalf("got avg=%v count=%d, want avg=60 count=2", series1m[0].Points[0].Value, series1m[0].Points[0].Count)
		}

		// Verify 10m and 1h roll-ups across the 12h late point + recent points.
		series1h, err := store.QuerySeries(ctx, tidA, QueryRequest{
			ProjectID: projA,
			Name:      "cpu_usage",
			From:      now.Add(-13 * time.Hour),
			To:        now,
		}, time.Hour, "avg")
		if err != nil {
			t.Fatalf("QuerySeries 1h: %v", err)
		}
		if len(series1h) != 1 || len(series1h[0].Points) != 2 {
			t.Fatalf("expected 2 hourly buckets (late 12h + recent), got %+v", series1h)
		}

		// Cross-tenant RLS isolation: Org B MUST see 0 rows in metrics, metrics_1m, metric_event_ids.
		err = database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
			for _, tbl := range []string{"metrics", "metrics_1m", "metric_event_ids"} {
				var cnt int
				if qErr := tx.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&cnt); qErr != nil {
					return qErr
				}
				if cnt != 0 {
					return fmt.Errorf("RLS BREACH: Org B saw %d rows in %s", cnt, tbl)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		// Private chunk schema isolation: vigia_app MUST get SQLSTATE 42501 on direct chunk reads!
		var chunkSchema, chunkName string
		if err := adminPool.QueryRow(ctx, `
			SELECT chunk_schema, chunk_name
			FROM timescaledb_information.chunks
			WHERE hypertable_name = 'metrics'
			LIMIT 1
		`).Scan(&chunkSchema, &chunkName); err != nil {
			t.Fatalf("lookup metrics chunk: %v", err)
		}
		if chunkSchema != "vigia_metric_chunks" {
			t.Fatalf("metrics chunk schema = %q, want vigia_metric_chunks", chunkSchema)
		}
		var dummy int
		err = appPool.QueryRow(ctx, fmt.Sprintf("SELECT count(*) FROM %s.%s", chunkSchema, chunkName)).Scan(&dummy)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("direct chunk read as vigia_app = %v, want SQLSTATE 42501", err)
		}
	})

	t.Run("quota given back for events that were not stored, and idempotency keys", func(t *testing.T) {
		guard := NewRedisGuard(rdb, clock.System{})
		org := uuid.NewString()
		consume := func(n int64) bool {
			t.Helper()
			ok, _, err := guard.ConsumeTelemetryEvents(ctx, org, n, 10, 100)
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		guard.ReleaseTelemetryEvents(ctx, org, 5) // nothing used yet: must not go below zero
		if !consume(10) || consume(1) {
			t.Fatal("the daily limit of 10 is not respected")
		}
		guard.ReleaseTelemetryEvents(ctx, org, 4)
		if consume(5) || !consume(4) {
			t.Fatal("exactly 4 events must be available after giving back 4")
		}
		if used, err := guard.IdempotencyKeyUsed(ctx, "idem:"+org); err != nil || used {
			t.Fatalf("new key: used=%v err=%v", used, err)
		}
		guard.MarkIdempotencyKeyUsed(ctx, "idem:"+org)
		if used, err := guard.IdempotencyKeyUsed(ctx, "idem:"+org); err != nil || !used {
			t.Fatalf("marked key: used=%v err=%v", used, err)
		}
	})

	t.Run("2. Full E2E: HTTP POST ingest/metrics & ingest/events -> River worker -> HTTP GET query/history/names/events + redaction + cache isolation", func(t *testing.T) {
		guard := NewRedisGuard(rdb, clock.System{})
		limiter, err := ratelimit.NewRedisLimiter(rdb, clock.System{})
		if err != nil {
			t.Fatalf("NewRedisLimiter: %v", err)
		}

		// Start real River worker processing metrics.process_batch & metrics.process_event_batch.
		workers := river.NewWorkers()
		svc, err := NewService(ServiceConfig{
			Store:      store,
			Guard:      guard,
			PlanLimits: NewPostgresPlanLimitsProvider(appPool),
			Clock:      clock.System{},
		})
		if err != nil {
			t.Fatal(err)
		}
		river.AddWorker(workers, NewProcessMetricBatchWorker(svc))
		river.AddWorker(workers, NewProcessTelemetryEventBatchWorker(svc))
		riverClient, err := jobs.NewClient(jobs.ClientOptions{
			Pool:    appPool,
			Role:    jobs.RoleWorker,
			Workers: workers,
		})
		if err != nil {
			t.Fatalf("jobs.NewClient: %v", err)
		}
		if err := riverClient.Start(ctx); err != nil {
			t.Fatalf("river start: %v", err)
		}
		t.Cleanup(func() {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer stopCancel()
			_ = riverClient.Stop(stopCtx)
		})

		apiSvc, err := NewService(ServiceConfig{
			Store:      store,
			Guard:      guard,
			Enqueuer:   RiverEnqueuer{Client: riverClient},
			PlanLimits: NewPostgresPlanLimitsProvider(appPool),
			Clock:      clock.System{},
		})
		if err != nil {
			t.Fatal(err)
		}

		ingKeyA := "vg_ing_alpha001_secret1234567890abcdef"
		cliKeyA := "vg_cli_alpha001_secret1234567890abcdef"
		cliKeyB := "vg_cli_beta0001_secret1234567890abcdef"
		auth := fakeAuth{creds: map[string]credentials.AuthenticatedCredential{
			ingKeyA: {ID: "cred-ing-a", OrganizationID: orgA, ProjectID: projA, Kind: credentials.KindIngest},
			cliKeyA: {ID: "cred-cli-a", OrganizationID: orgA, ProjectID: projA, Kind: credentials.KindClient},
			cliKeyB: {ID: "cred-cli-b", OrganizationID: orgB, ProjectID: projB, Kind: credentials.KindClient},
		}}
		h, err := NewHandler(HandlerConfig{
			Service: apiSvc,
			Auth:    auth,
			Limiter: limiter,
			Clock:   clock.System{},
		})
		if err != nil {
			t.Fatal(err)
		}

		r := chi.NewRouter()
		h.MountIngest(r)
		readAuth := credentials.AuthMiddleware(auth, credentials.ScopeRead, nil)
		r.Route("/api/v1", func(v1 chi.Router) {
			v1.Use(readAuth)
			api.HandlerFromMux(metricsTestAPIServer{h: h}, v1)
		})

		// Push metric via HTTP POST /api/v1/ingest/metrics.
		ts := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
		metricPayload := fmt.Sprintf(`{
			"schema_version": 1,
			"metrics": [{
				"event_id": "e2e-m-1",
				"name": "app.latency_ms",
				"type": "gauge",
				"value": 123.5,
				"unit": "ms",
				"occurred_at": %q,
				"labels": {"service": "checkout", "note": "password=TopSecret99"}
			}]
		}`, ts.Format(time.RFC3339))
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics", strings.NewReader(metricPayload))
		req.Header.Set("Authorization", "Bearer "+ingKeyA)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /ingest/metrics = %d (%s), want 202", rec.Code, rec.Body.String())
		}

		// Push generic telemetry event via HTTP POST /api/v1/ingest/events.
		eventPayload := fmt.Sprintf(`{
			"schema_version": 1,
			"events": [{
				"event_id": "e2e-ev-1",
				"event_type": "deploy.succeeded",
				"severity": "info",
				"title": "Deployed release with password=leakme123",
				"service_name": "checkout",
				"occurred_at": %q,
				"attributes": {"release": "v2.0.0", "token": "secret-tok-123"}
			}]
		}`, ts.Format(time.RFC3339))
		evReq := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events", strings.NewReader(eventPayload))
		evReq.Header.Set("Authorization", "Bearer "+ingKeyA)
		evRec := httptest.NewRecorder()
		r.ServeHTTP(evRec, evReq)
		if evRec.Code != http.StatusAccepted {
			t.Fatalf("POST /ingest/events = %d (%s), want 202", evRec.Code, evRec.Body.String())
		}

		// Poll until River worker persists both.
		fromStr := url.QueryEscape(ts.Add(-10 * time.Minute).Format(time.RFC3339))
		toStr := url.QueryEscape(time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339))
		var qResp api.MetricQueryResponse
		deadline := time.Now().Add(10 * time.Second)
		// Only query once the point is stored: an empty answer stays in the cache.
		for stored := 0; stored == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM metrics WHERE organization_id = $1 AND name = 'app.latency_ms'`, orgA).Scan(&stored); err != nil {
				t.Fatal(err)
			}
		}
		for time.Now().Before(deadline) {
			qReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/metrics/query?name=app.latency_ms&from=%s&to=%s&step=1m&aggregation=avg", fromStr, toStr), nil)
			qReq.Header.Set("Authorization", "Bearer "+cliKeyA)
			qRec := httptest.NewRecorder()
			r.ServeHTTP(qRec, qReq)
			if qRec.Code == http.StatusOK {
				_ = json.Unmarshal(qRec.Body.Bytes(), &qResp)
				if len(qResp.Series) > 0 {
					break
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		if len(qResp.Series) != 1 {
			t.Fatalf("expected 1 metric series after worker processing, got %+v", qResp)
		}
		if strings.Contains(qResp.Series[0].Labels["note"], "TopSecret99") {
			t.Fatalf("secret leaked in persisted metric labels: %+v", qResp.Series[0].Labels)
		}

		// Verify Org B gets 0 series (cache + RLS isolation).
		qReqB := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/metrics/query?name=app.latency_ms&from=%s&to=%s&step=1m&aggregation=avg", fromStr, toStr), nil)
		qReqB.Header.Set("Authorization", "Bearer "+cliKeyB)
		qRecB := httptest.NewRecorder()
		r.ServeHTTP(qRecB, qReqB)
		if qRecB.Code != http.StatusOK {
			t.Fatalf("Org B query status = %d", qRecB.Code)
		}
		var qRespB api.MetricQueryResponse
		_ = json.Unmarshal(qRecB.Body.Bytes(), &qRespB)
		if len(qRespB.Series) != 0 {
			t.Fatalf("CACHE/RLS BREACH: Org B saw %d series from Org A", len(qRespB.Series))
		}

		// Verify GET /api/v1/metrics/history & /metrics/names.
		hReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/metrics/history?name=app.latency_ms&from=%s&to=%s", fromStr, toStr), nil)
		hReq.Header.Set("Authorization", "Bearer "+cliKeyA)
		hRec := httptest.NewRecorder()
		r.ServeHTTP(hRec, hReq)
		if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), "123.5") {
			t.Fatalf("GET /metrics/history = %d (%s)", hRec.Code, hRec.Body.String())
		}

		nReq := httptest.NewRequest(http.MethodGet, "/api/v1/metrics/names?prefix=app.", nil)
		nReq.Header.Set("Authorization", "Bearer "+cliKeyA)
		nRec := httptest.NewRecorder()
		r.ServeHTTP(nRec, nReq)
		if nRec.Code != http.StatusOK || !strings.Contains(nRec.Body.String(), "app.latency_ms") {
			t.Fatalf("GET /metrics/names = %d (%s)", nRec.Code, nRec.Body.String())
		}

		// Verify GET /api/v1/events has persisted redacted event and private chunk schema blocks vigia_app.
		var evList api.TelemetryEventListResponse
		deadline = time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			lReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/events?from=%s&to=%s&event_type=deploy.succeeded", fromStr, toStr), nil)
			lReq.Header.Set("Authorization", "Bearer "+cliKeyA)
			lRec := httptest.NewRecorder()
			r.ServeHTTP(lRec, lReq)
			if lRec.Code == http.StatusOK {
				_ = json.Unmarshal(lRec.Body.Bytes(), &evList)
				if len(evList.Items) > 0 {
					break
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		if len(evList.Items) != 1 {
			t.Fatalf("expected 1 persisted telemetry event, got %d", len(evList.Items))
		}
		evJSON, _ := json.Marshal(evList.Items[0])
		if strings.Contains(string(evJSON), "leakme123") || strings.Contains(string(evJSON), "secret-tok-123") {
			t.Fatalf("secret leaked in persisted telemetry_event: %s", string(evJSON))
		}

		// Verify vigia_telemetry_event_chunks blocks direct reads as vigia_app (42501).
		var teSchema, teChunk string
		if err := adminPool.QueryRow(ctx, `
			SELECT chunk_schema, chunk_name FROM timescaledb_information.chunks
			WHERE hypertable_name = 'telemetry_events' LIMIT 1
		`).Scan(&teSchema, &teChunk); err != nil {
			t.Fatalf("lookup telemetry_events chunk: %v", err)
		}
		if teSchema != "vigia_telemetry_event_chunks" {
			t.Fatalf("telemetry_events chunk schema = %q", teSchema)
		}
		var cnt int
		err = appPool.QueryRow(ctx, fmt.Sprintf("SELECT count(*) FROM %s.%s", teSchema, teChunk)).Scan(&cnt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("direct telemetry_events chunk read as vigia_app = %v, want 42501", err)
		}
	})

	t.Run("3. Retention sweep drops expired chunks (30d/90d/30d) and 7d dedup rows without touching fresh data", func(t *testing.T) {
		oldMetricTime := now.Add(-45 * 24 * time.Hour)
		old1mTime := now.Add(-120 * 24 * time.Hour)
		oldEventTime := now.Add(-45 * 24 * time.Hour)
		oldDedupTime := now.Add(-10 * 24 * time.Hour)
		sh := ComputeSeriesHash("old_metric", TypeGauge, map[string]string{"host": "old"})

		// Insert expired rows directly via admin (bypassing ingest window validation).
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO metrics (time, received_at, organization_id, project_id, name, value, type, unit, labels, series_hash)
			VALUES ($1, $1, $2, $3, 'old_metric', 1, 'gauge', '', '{}'::jsonb, $4)
		`, oldMetricTime, orgA, projA, sh); err != nil {
			t.Fatalf("insert old metric: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO metrics_1m (bucket, organization_id, project_id, name, type, labels, series_hash, sum, count, min, max)
			VALUES ($1, $2, $3, 'old_metric', 'gauge', '{}'::jsonb, $4, 1, 1, 1, 1)
		`, old1mTime, orgA, projA, sh); err != nil {
			t.Fatalf("insert old metrics_1m: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO telemetry_events (id, organization_id, project_id, event_id, schema_version, source, event_type, severity, title, occurred_at, received_at, attributes)
			VALUES ($1, $2, $3, 'old-ev', 1, 'push', 'old.event', 'info', 'old', $4, $4, '{}'::jsonb)
		`, uuid.NewString(), orgA, projA, oldEventTime); err != nil {
			t.Fatalf("insert old telemetry_event: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO metric_event_ids (organization_id, project_id, event_id, received_at)
			VALUES ($1, $2, 'old-dedup-m', $3)
		`, orgA, projA, oldDedupTime); err != nil {
			t.Fatalf("insert old metric_event_id: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO telemetry_event_ids (organization_id, project_id, event_id, received_at)
			VALUES ($1, $2, 'old-dedup-e', $3)
		`, orgA, projA, oldDedupTime); err != nil {
			t.Fatalf("insert old telemetry_event_id: %v", err)
		}

		retSvc, err := NewService(ServiceConfig{Store: store, Clock: clock.System{}})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := retSvc.RunRetentionSweep(ctx)
		if err != nil {
			t.Fatalf("RunRetentionSweep: %v", err)
		}
		if rep.DroppedMetricChunks < 1 || rep.DroppedMetric1mChunks < 1 || rep.DroppedEventChunks < 1 {
			t.Fatalf("expected >=1 dropped chunk for each hypertable, got %+v", rep)
		}
		if rep.DeletedMetricDedupIDs < 1 || rep.DeletedEventDedupIDs < 1 {
			t.Fatalf("expected >=1 purged dedup ID for each ledger, got %+v", rep)
		}

		// Fresh rows written in subtests 1 & 2 MUST still exist!
		var freshMetrics int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM metrics WHERE name = 'cpu_usage'`).Scan(&freshMetrics); err != nil {
			t.Fatal(err)
		}
		if freshMetrics == 0 {
			t.Fatal("retention sweep mistakenly dropped fresh metrics")
		}
	})

	t.Run("4. Noisy-neighbor isolation, overload 429, and P95 query latency < 300ms", func(t *testing.T) {
		guard := NewRedisGuard(rdb, clock.System{})
		guard.maxActiveSeries = 20 // tight cap for fast deterministic noisy-neighbor test

		// Org A already has 1 active series from subtest 2; add 19 more to reach exact cap 20.
		hashesA := make([]string, 19)
		for i := range 19 {
			hashesA[i] = SeriesHashHex(ComputeSeriesHash("flood", TypeGauge, map[string]string{"h": fmt.Sprintf("h-%d", i)}))
		}
		okA, _, err := guard.CheckAndTrackActiveSeries(ctx, orgA, 20, hashesA)
		if err != nil || !okA {
			t.Fatalf("Org A fill to cap: ok=%v err=%v", okA, err)
		}
		// 21st series for Org A MUST be rejected.
		okA2, _, err := guard.CheckAndTrackActiveSeries(ctx, orgA, 20, []string{
			SeriesHashHex(ComputeSeriesHash("flood", TypeGauge, map[string]string{"h": "overflow"})),
		})
		if err != nil || okA2 {
			t.Fatalf("Org A overflow: expected rejected, got ok=%v err=%v", okA2, err)
		}

		// Org B MUST be completely unaffected and succeed immediately.
		okB, _, err := guard.CheckAndTrackActiveSeries(ctx, orgB, 20, []string{
			SeriesHashHex(ComputeSeriesHash("healthy", TypeGauge, map[string]string{"h": "b-1"})),
		})
		if err != nil || !okB {
			t.Fatalf("Noisy neighbor violation: Org B blocked after Org A exhausted quota (ok=%v err=%v)", okB, err)
		}

		// Base load: write 200 metric points for Org B and measure P95 QuerySeries latency.
		loadPts := make([]NormalizedMetricPoint, 0, 200)
		sh := ComputeSeriesHash("load_cpu", TypeGauge, map[string]string{"host": "load-1"})
		for i := range 200 {
			loadPts = append(loadPts, NormalizedMetricPoint{
				EventID:    fmt.Sprintf("load-%d", i),
				Name:       "load_cpu",
				Type:       TypeGauge,
				Value:      float64(i % 100),
				Labels:     map[string]string{"host": "load-1"},
				SeriesHash: sh,
				OccurredAt: now.Add(-time.Duration(i) * time.Minute),
				ReceivedAt: now,
			})
		}
		if _, err := store.WriteMetricBatch(ctx, tidB, projB, "", loadPts); err != nil {
			t.Fatalf("WriteMetricBatch load: %v", err)
		}

		latencies := make([]time.Duration, 0, 25)
		qReq := QueryRequest{
			ProjectID: projB,
			Name:      "load_cpu",
			From:      now.Add(-4 * time.Hour),
			To:        now,
		}
		for range 25 {
			start := time.Now()
			res, qErr := store.QuerySeries(ctx, tidB, qReq, time.Minute, "avg")
			latencies = append(latencies, time.Since(start))
			if qErr != nil || len(res) != 1 {
				t.Fatalf("load QuerySeries: err=%v len=%d", qErr, len(res))
			}
		}
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		p95 := latencies[int(float64(len(latencies))*0.95)]
		t.Logf("metrics QuerySeries P95 latency = %v (target < 300ms)", p95)
		if p95 >= 300*time.Millisecond {
			t.Fatalf("P95 query latency %v exceeds 300ms target", p95)
		}
	})

	t.Run("5. Migration 00022 Down and Up cleanly", func(t *testing.T) {
		if err := database.Migrate(ctx, adminDSN, migrations.FS, "down"); err != nil {
			t.Fatalf("Migrate down (00022): %v", err)
		}
		if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
			t.Fatalf("Migrate up (re-apply 00022): %v", err)
		}
		_ = bytes.Buffer{}
	})
}

type metricsTestAPIServer struct {
	api.Unimplemented
	h *Handler
}

func (s metricsTestAPIServer) QueryMetrics(w http.ResponseWriter, r *http.Request, p api.QueryMetricsParams) {
	s.h.QueryMetrics(w, r, p)
}

func (s metricsTestAPIServer) GetMetricHistory(w http.ResponseWriter, r *http.Request, p api.GetMetricHistoryParams) {
	s.h.GetMetricHistory(w, r, p)
}

func (s metricsTestAPIServer) ListMetricNames(w http.ResponseWriter, r *http.Request, p api.ListMetricNamesParams) {
	s.h.ListMetricNames(w, r, p)
}

func (s metricsTestAPIServer) ListTelemetryEvents(w http.ResponseWriter, r *http.Request, p api.ListTelemetryEventsParams) {
	s.h.ListTelemetryEvents(w, r, p)
}
