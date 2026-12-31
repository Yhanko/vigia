//go:build benchmark

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/api/types/container"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/identity/password"
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/projects"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/modules/telemetry"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

const (
	loadTimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	loadRedisImage     = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
)

type noopMailer struct{}

func (noopMailer) Send(_ context.Context, _, _, _ string) error { return nil }

type noopObserver struct{}

func (noopObserver) Records(string, string, int) {}
func (noopObserver) Refused(string)              {}

type timedWorker struct {
	river.WorkerDefaults[ingestion.ProcessErrorEventArgs]
	inner     *issues.ProcessErrorEventWorker
	mu        sync.Mutex
	durations []time.Duration
	processed atomic.Int64
	failed    atomic.Int64
}

func (w *timedWorker) Work(ctx context.Context, job *river.Job[ingestion.ProcessErrorEventArgs]) error {
	start := time.Now()
	err := w.inner.Work(ctx, job)
	dur := time.Since(start)
	w.mu.Lock()
	w.durations = append(w.durations, dur)
	w.mu.Unlock()
	if err != nil {
		w.failed.Add(1)
	} else {
		w.processed.Add(1)
	}
	return err
}

func (w *timedWorker) reset() {
	w.mu.Lock()
	w.durations = w.durations[:0]
	w.mu.Unlock()
	w.processed.Store(0)
	w.failed.Store(0)
}

func (w *timedWorker) snapshot() ([]time.Duration, int64, int64) {
	w.mu.Lock()
	cp := make([]time.Duration, len(w.durations))
	copy(cp, w.durations)
	w.mu.Unlock()
	return cp, w.processed.Load(), w.failed.Load()
}

// TestIngestionAndIssuesLoadBenchmark_CTO53 implements ADR-003 §6.2 & CTO #53:
//   - Runs TimescaleDB (2 CPU, 1 GiB RAM, 256 MiB SHM) & Redis (1 CPU, 384 MiB RAM)
//     matching compose.yaml resource limits.
//   - Drives 250 events/s (8 KiB payloads) through real HTTP /api/{id}/envelope/
//     -> Redis dedup/quota -> River ingest queue -> ProcessErrorEventWorker -> issues + issue_events:
//     (1) 5-minute realistic mixed load (50 fingerprints across 5 projects)
//     (2) 60-second single hot fingerprint stress test (all 250 ev/s hitting 1 issue row)
//   - Concurrently probes real POST /api/v1/auth/login (Argon2id + PostgreSQL session)
//     and asserts login P95 < 300ms while reporting ingest P95, worker P95, queue lag, and lock waits.
//
// Run with:
//
//	go test -v -tags=benchmark -timeout=15m -run TestIngestionAndIssuesLoadBenchmark_CTO53 ./tests/e2e/...
func TestIngestionAndIssuesLoadBenchmark_CTO53(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()

	mixedDur := 5 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("VIGIA_LOAD_DURATION")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			mixedDur = d
		}
	}
	hotDur := 60 * time.Second
	if raw := strings.TrimSpace(os.Getenv("VIGIA_HOT_DURATION")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			hotDur = d
		}
	}

	adminPass := randHex(t, 16)
	appPass := randHex(t, 16)
	pepper := []byte(randHex(t, 32))
	sessionSecret := []byte(randHex(t, 32))
	encKey := make([]byte, 32)
	_, _ = rand.Read(encKey)

	// Commits reach the disk, as in production. VIGIA_LOAD_FSYNC=off tells the
	// limits of the code from those of the disk of this machine.
	pgArgs := []string{"postgres", "-c", "io_workers=12", "-c", "max_connections=80"} // as in compose.yaml
	if os.Getenv("VIGIA_LOAD_FSYNC") == "off" {
		pgArgs = append(pgArgs, "-c", "fsync=off")
		t.Log("fsync is off: these numbers do not count the disk")
	}

	pgCtr, err := testcontainers.Run(ctx, loadTimescaleImage,
		testcontainers.WithCmd(pgArgs...),
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":     "vigia_admin",
			"POSTGRES_PASSWORD": adminPass,
			"POSTGRES_DB":       "vigia",
			"TS_TUNE_MEMORY":    "1GB", // what it finds by itself in production
			"TS_TUNE_NUM_CPUS":  "2",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.NanoCPUs = 2_000_000_000
			hc.Memory = 1024 * 1024 * 1024
			hc.ShmSize = 256 * 1024 * 1024
		}),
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

	redisCtr, err := testcontainers.Run(ctx, loadRedisImage,
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.NanoCPUs = 1_000_000_000
			hc.Memory = 384 * 1024 * 1024
		}),
		testcontainers.WithWaitStrategyAndDeadline(
			45*time.Second,
			wait.ForLog("Ready to accept connections").WithStartupTimeout(45*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(redisCtr) })

	pgHost, _ := pgCtr.Host(ctx)
	pgPort, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia_admin:%s@%s:%s/vigia?sslmode=disable", adminPass, pgHost, pgPort.Port())
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 6, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	appDSN := fmt.Sprintf("postgres://vigia_app:%s@%s:%s/vigia?sslmode=disable", appPass, pgHost, pgPort.Port())
	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 24, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("api pool: %v", err)
	}
	t.Cleanup(pool.Close)

	workerPool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 20, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("worker pool: %v", err)
	}
	t.Cleanup(workerPool.Close)

	rHost, _ := redisCtr.Host(ctx)
	rPort, _ := redisCtr.MappedPort(ctx, "6379/tcp")
	rdb := redis.NewClient(&redis.Options{Addr: rHost + ":" + rPort.Port(), PoolSize: 32})
	t.Cleanup(func() { _ = rdb.Close() })

	// Seed high-quota plan for 250 ev/s load testing.
	_, err = adminPool.Exec(ctx, `
		INSERT INTO plans (
			id, name, max_events_per_month, max_events_per_day,
			rate_limit_org_per_min, rate_limit_key_per_min, max_whatsapp_per_month,
			max_projects, max_members, max_alert_rules_per_project,
			max_notification_targets, max_artifact_bytes, event_retention_days, max_logs_per_day, max_records_per_min
		) VALUES ('load_bench', 'Load Bench', 10000000, 1000000, 100000, 100000, 1000, 50, 50, 100, 100, 10485760, 30, 100000000, 1000000)
	`)
	if err != nil {
		t.Fatalf("seed plan: %v", err)
	}

	// Seed org + 20 active verified login probe users (so auth rate-limit per email never trips).
	clk := clock.System{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hasher, err := password.NewHasher(password.Options{})
	if err != nil {
		t.Fatalf("password.NewHasher: %v", err)
	}
	const testPassword = "LoadBenchPassword!2026"
	pwHash, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	orgID := uuid.New()
	_, err = adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status, plan) VALUES ($1, 'Load Org', 'load-org', 'active', 'load_bench')`, orgID)
	if err != nil {
		t.Fatalf("seed org: %v", err)
	}
	var loginEmails []string
	var ownerID uuid.UUID
	for i := range 20 {
		uid := uuid.New()
		if i == 0 {
			ownerID = uid
		}
		email := fmt.Sprintf("probe-%02d@vigia.ao", i)
		loginEmails = append(loginEmails, email)
		_, err = adminPool.Exec(ctx, `
			INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
			VALUES ($1, $2, $3, $4, 'active', now())
		`, uid, email, fmt.Sprintf("Probe %02d", i), pwHash)
		if err != nil {
			t.Fatalf("seed user %d: %v", i, err)
		}
		_, err = adminPool.Exec(ctx, `
			INSERT INTO memberships (id, organization_id, user_id, role, status)
			VALUES ($1, $2, $3, 'owner', 'active')
		`, uuid.New(), orgID, uid)
		if err != nil {
			t.Fatalf("seed membership %d: %v", i, err)
		}
	}

	tid, _ := database.ParseTenantID(orgID.String())
	actor := organizations.Actor{UserID: ownerID.String(), Email: loginEmails[0], MFAEnabled: true, LastAuthAt: clk.Now()}

	// Wire identity, credentials, projects, quotas, issues, River, and ingestion.
	idStore, err := identity.NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("identity.NewPostgresStore: %v", err)
	}
	idSessions, err := session.NewCodec(sessionSecret, "development")
	if err != nil {
		t.Fatalf("session.NewCodec: %v", err)
	}
	kr, err := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(encKey)))
	if err != nil {
		t.Fatalf("crypto.ParseKeyring: %v", err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(kr)
	if err != nil {
		t.Fatalf("crypto.NewEnvelopeEncrypter: %v", err)
	}
	limiter, err := ratelimit.NewRedisLimiter(rdb, clk)
	if err != nil {
		t.Fatalf("ratelimit.NewRedisLimiter: %v", err)
	}
	idSvc, err := identity.NewService(identity.ServiceConfig{
		Store:           idStore,
		Hasher:          hasher,
		Sessions:        idSessions,
		Limiter:         limiter,
		RateLimitSecret: sessionSecret,
		Encrypter:       enc,
		Mailer:          noopMailer{},
		AppURL:          "http://127.0.0.1",
		Clock:           clk,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("identity.NewService: %v", err)
	}
	trustedLoopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}
	idHandler, err := identity.NewHandler(idSvc, idSessions, []string{"http://127.0.0.1"}, trustedLoopback, logger)
	if err != nil {
		t.Fatalf("identity.NewHandler: %v", err)
	}

	orgSvc, _ := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: clk})
	credSvc, _ := credentials.NewService(credentials.ServiceConfig{
		Pool: pool, Cache: credentials.NewRedisCache(rdb), Pepper: pepper, IngestHost: "127.0.0.1", Clock: clk,
	})
	t.Cleanup(func() { credSvc.Close(context.Background()) })

	projSvc, _ := projects.NewService(projects.ServiceConfig{
		Pool: pool, CredentialInvalidator: credSvc, Clock: clk,
	})

	type projectTarget struct {
		publicID int64
		key      string
	}
	var targets []projectTarget
	var logsProject string
	for i := range 5 {
		p, err := projSvc.CreateProject(ctx, tid, actor, fmt.Sprintf("Svc %d", i), fmt.Sprintf("svc-%d", i), "go")
		if err != nil {
			t.Fatalf("CreateProject %d: %v", i, err)
		}
		c, err := credSvc.Create(ctx, tid, actor, credentials.CreateInput{
			ProjectID: p.ID, Kind: credentials.KindDSN, Name: fmt.Sprintf("DSN %d", i),
		})
		if err != nil {
			t.Fatalf("Create DSN %d: %v", i, err)
		}
		logsProject = p.ID
		targets = append(targets, projectTarget{publicID: p.PublicID, key: c.PublicKey})
	}

	quotaSvc, _ := quotas.NewService(quotas.ServiceConfig{Pool: pool, Redis: rdb, Clock: clk})
	issuesSvc, _ := issues.NewService(issues.ServiceConfig{Pool: workerPool, Authorizer: orgSvc, Clock: clk, Logger: logger})
	tw := &timedWorker{inner: issues.NewProcessErrorEventWorker(issuesSvc)}

	workers := river.NewWorkers()
	river.AddWorker(workers, tw)
	river.AddWorker(workers, &telemetry.LogsWorker{Writer: telemetry.Writer{Pool: workerPool}})

	riverClient, err := jobs.NewClient(jobs.ClientOptions{
		Pool:    workerPool,
		Role:    jobs.RoleWorker,
		Workers: workers,
		Logger:  logger,
	})
	if err != nil {
		t.Fatalf("jobs.NewClient worker: %v", err)
	}
	if err := riverClient.Start(ctx); err != nil {
		t.Fatalf("riverClient.Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer stopCancel()
		_ = riverClient.Stop(stopCtx)
	})

	insertClient, err := jobs.NewClient(jobs.ClientOptions{
		Pool:   pool,
		Role:   jobs.RoleInsertOnly,
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("jobs.NewClient insert-only: %v", err)
	}

	ingHandler, err := ingestion.NewHandler(ingestion.HandlerOptions{
		DSNAuth:      credSvc,
		Quotas:       quotaSvc,
		Limiter:      limiter,
		Redis:        rdb,
		Enqueuer:     ingestion.NewBatchingRiverEnqueuer(insertClient),
		Backpressure: jobs.NewBackpressureChecker(pool, jobs.QueueIngest),
		Clock:        clk,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("ingestion.NewHandler: %v", err)
	}

	logsIngest, err := telemetry.NewIngest(telemetry.IngestConfig{
		Auth: credSvc, Quotas: quotaSvc, Limiter: limiter, Observer: noopObserver{},
		Backpressure: jobs.NewBackpressureChecker(pool, jobs.QueueTelemetry),
		Requests:     telemetry.RedisRequestLog{Client: rdb, Logger: logger},
		Enqueuer:     telemetry.RiverEnqueuer{Client: insertClient},
		Sampler:      telemetry.NewProjectSampler(pool, clk),
		Clock:        clk, Logger: logger,
	})
	if err != nil {
		t.Fatalf("telemetry.NewIngest: %v", err)
	}
	logsKey, err := credSvc.Create(ctx, tid, actor, credentials.CreateInput{
		ProjectID: logsProject, Kind: credentials.KindIngest, Name: "Logs", Scopes: []string{"ingest:write"},
	})
	if err != nil {
		t.Fatalf("create the key for logs: %v", err)
	}

	mux := chi.NewRouter()
	ingHandler.Mount(mux)
	logsIngest.Mount(mux)
	mux.Post("/api/v1/auth/login", idHandler.AuthLogin)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	// Pre-build 8 KiB event JSON templates (50 distinct fingerprints for mixed; 1 for hot).
	const payloadPadLen = 7200
	pad := strings.Repeat("diag=ok;step=commit;shard=ao-lua-01;", payloadPadLen/36+1)[:payloadPadLen]
	makeEnvelope := func(eventID string, fpIdx int) []byte {
		ev := fmt.Sprintf(
			`{"event_id":%q,"platform":"go","level":"error","environment":"production","release":"api@2.4.0","exception":{"values":[{"type":"*pgconn.PgError","value":"timeout step %d","stacktrace":{"frames":[{"module":"github.com/acme/pay/mod%02d","function":"Handle%02d","lineno":42,"in_app":true}]}}]},"extra":{"pad":%q}}`,
			eventID, fpIdx, fpIdx, fpIdx, pad,
		)
		return []byte(fmt.Sprintf("{\"event_id\":%q}\n{\"type\":\"event\"}\n%s\n", eventID, ev))
	}

	var ingestP95 time.Duration // of the last scenario
	runScenario := func(name string, dur time.Duration, targetRate int, hotSingleFingerprint bool, logsPerSecond int) {
		t.Run(name, func(t *testing.T) {
			tw.reset()
			var (
				sent        atomic.Int64
				accepted    atomic.Int64
				httpErrors  atomic.Int64
				ingestMu    sync.Mutex
				ingestDurs  []time.Duration
				loginMu     sync.Mutex
				loginDurs   []time.Duration
				loginFails  atomic.Int64
				maxLag      atomic.Int64
				maxLocks    atomic.Int64
				lockSamples atomic.Int64
			)

			scCtx, scCancel := context.WithTimeout(ctx, dur)
			defer scCancel()

			var wg sync.WaitGroup
			var queue []int64 // every 2 seconds
			database0 := writes(ctx, t, adminPool)

			// 1. Concurrent POST /api/v1/auth/login probe (1 req/sec across 20 users).
			wg.Add(1)
			go func() {
				defer wg.Done()
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				idx := 0
				for {
					select {
					case <-scCtx.Done():
						return
					case <-ticker.C:
						email := loginEmails[idx%len(loginEmails)]
						idx++
						body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, testPassword)
						req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", strings.NewReader(body))
						req.Header.Set("Content-Type", "application/json")
						req.Header.Set("Origin", "http://127.0.0.1")
						// Distinct client IP per probe so we benchmark real Argon2id + PG session latency
						// rather than tripping the per-IP 10 req / 15m login rate limit.
						req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.%d.%d", (idx/250)%255, (idx%250)+1))
						start := time.Now()
						resp, err := httpClient.Do(req)
						d := time.Since(start)
						if err != nil {
							loginFails.Add(1)
							continue
						}
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
						if resp.StatusCode != http.StatusOK {
							loginFails.Add(1)
							continue
						}
						loginMu.Lock()
						loginDurs = append(loginDurs, d)
						loginMu.Unlock()
					}
				}
			}()

			// 2. River queue lag & PostgreSQL lock-wait sampler (every 2 seconds).
			wg.Add(1)
			go func() {
				defer wg.Done()
				ticker := time.NewTicker(2 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-scCtx.Done():
						return
					case <-ticker.C:
						var lag int64
						if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE state IN ('available','running')`).Scan(&lag); err == nil {
							queue = append(queue, lag)
							for {
								cur := maxLag.Load()
								if lag <= cur || maxLag.CompareAndSwap(cur, lag) {
									break
								}
							}
						}
						var locks int64
						if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'`).Scan(&locks); err == nil && locks > 0 {
							lockSamples.Add(1)
							for {
								cur := maxLocks.Load()
								if locks <= cur || maxLocks.CompareAndSwap(cur, locks) {
									break
								}
							}
						}
					}
				}
			}()

			// Logs at the same time, 100 to a request (ADR-022 §6, point 3).
			var logsSent, logsRefused atomic.Int64
			if logsPerSecond > 0 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ticker := time.NewTicker(time.Second * 100 / time.Duration(logsPerSecond))
					defer ticker.Stop()
					for {
						select {
						case <-scCtx.Done():
							return
						case <-ticker.C:
						}
						wg.Go(func() {
							var body strings.Builder
							body.WriteString(`{"service":"checkout","logs":[`)
							for i := range 100 {
								if i > 0 {
									body.WriteByte(',')
								}
								fmt.Fprintf(&body, `{"level":"info","message":"request %s finished without problems, response sent to the customer","attributes":{"http.method":"POST","http.route":"/api/v2/orders","duration_ms":%d}}`, uuid.NewString(), i)
							}
							body.WriteString("]}")
							req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/ingest/logs", strings.NewReader(body.String()))
							req.Header.Set("Content-Type", "application/json")
							req.Header.Set("Authorization", "Bearer "+logsKey.Secret)
							resp, err := httpClient.Do(req)
							if err != nil {
								logsRefused.Add(100)
								return
							}
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
							if resp.StatusCode/100 != 2 {
								logsRefused.Add(100)
								return
							}
							logsSent.Add(100)
						})
					}
				}()
			}

			// 3. Events at a fixed rate, whatever the answers take: a generator that
			// waits for them would send less exactly when the server is slow.
			var late atomic.Int64
			send := func(n int64) {
				tgt, fpIdx, prefix := targets[int(n)%len(targets)], int(n)%50, "a"
				if hotSingleFingerprint {
					tgt, fpIdx, prefix = targets[0], 999, "f"
				}
				envBody := makeEnvelope(fmt.Sprintf("%s%x%030x", prefix, len(name)%16, n), fpIdx)
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/%d/envelope/", ts.URL, tgt.publicID), bytes.NewReader(envBody))
				req.Header.Set("Content-Type", "application/x-sentry-envelope")
				req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key="+tgt.key)
				start := time.Now()
				resp, err := httpClient.Do(req)
				d := time.Since(start)
				if err != nil {
					httpErrors.Add(1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					httpErrors.Add(1)
					return
				}
				accepted.Add(1)
				ingestMu.Lock()
				ingestDurs = append(ingestDurs, d)
				ingestMu.Unlock()
			}
			wg.Go(func() {
				start := time.Now()
				for n := int64(1); ; n++ {
					due := start.Add(time.Duration(n) * time.Second / time.Duration(targetRate))
					if wait := time.Until(due); wait > 0 {
						select {
						case <-scCtx.Done():
							return
						case <-time.After(wait):
						}
					} else if scCtx.Err() != nil {
						return
					} else if wait < -100*time.Millisecond {
						late.Add(1) // this process has no time to generate the load
					}
					sent.Add(1)
					wg.Go(func() { send(n) })
				}
			})

			wg.Wait()

			// Wait for River ingest queue to drain completely (max 60s).
			drainStart := time.Now()
			remaining := int64(-1)
			for time.Since(drainStart) < 60*time.Second {
				_ = adminPool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE state IN ('available','running')`).Scan(&remaining)
				if remaining == 0 {
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			drainDur := time.Since(drainStart)

			wDurs, wDone, wFail := tw.snapshot()
			ingP50, ingP95, ingP99 := percentiles(ingestDurs)
			wrkP50, wrkP95, wrkP99 := percentiles(wDurs)
			logP50, logP95, logP99 := percentiles(loginDurs)

			previous := ingestP95
			ingestP95 = ingP95
			if logsPerSecond > 0 {
				t.Logf("CTO #53 [%s] logs sent=%d refused=%d; p95 of the ingestion of errors: %s, %s without logs", name, logsSent.Load(), logsRefused.Load(), ingP95, previous)
				if logsRefused.Load() > 0 {
					t.Errorf("%d logs were refused", logsRefused.Load())
				}
				if ingP95 > previous*120/100 {
					t.Errorf("ADR-022 §6: with logs, p95 of the ingestion of errors is %s, more than 20%% above %s", ingP95, previous)
				}
			}

			t.Logf("CTO #53 [%s] dur=%s target=%d ev/s | sent=%d accepted=%d http_err=%d | worker_done=%d worker_fail=%d | ingest(p50=%s p95=%s p99=%s) | worker(p50=%s p95=%s p99=%s) | login(n=%d fail=%d p50=%s p95=%s p99=%s) | max_queue_lag=%d drain=%s | lock_wait_samples=%d max_lock_waiters=%d",
				name, dur, targetRate,
				sent.Load(), accepted.Load(), httpErrors.Load(),
				wDone, wFail,
				ingP50.Round(time.Millisecond), ingP95.Round(time.Millisecond), ingP99.Round(time.Millisecond),
				wrkP50.Round(time.Millisecond), wrkP95.Round(time.Millisecond), wrkP99.Round(time.Millisecond),
				len(loginDurs), loginFails.Load(),
				logP50.Round(time.Millisecond), logP95.Round(time.Millisecond), logP99.Round(time.Millisecond),
				maxLag.Load(), drainDur.Round(time.Millisecond),
				lockSamples.Load(), maxLocks.Load(),
			)

			var curve []int64
			for i := 14; i < len(queue); i += 15 {
				curve = append(curve, queue[i])
			}
			database1 := writes(ctx, t, adminPool)
			t.Logf("CTO #53 [%s] queue every 30 s: %v; the database wrote %d MiB of WAL in %d fsyncs, %d checkpoints", name, curve,
				(database1.bytes-database0.bytes)>>20, database1.syncs-database0.syncs, database1.checkpoints-database0.checkpoints)

			if want := int64(dur.Seconds()) * int64(targetRate); sent.Load() < want*98/100 {
				t.Errorf("only %d of %d events were sent (%d late): the numbers are not for %d ev/s", sent.Load(), want, late.Load(), targetRate)
			}
			if remaining != 0 {
				t.Errorf("the queue still has %d jobs a minute after the load", remaining)
			}
			if httpErrors.Load() > 0 || wFail > 0 {
				t.Errorf("unexpected errors: http_err=%d worker_fail=%d", httpErrors.Load(), wFail)
			}
			if loginFails.Load() > 0 {
				t.Errorf("unexpected login probe failures: %d", loginFails.Load())
			}
			if logP95 >= 300*time.Millisecond {
				t.Errorf("ADR-003 §6.2 SLO BREACH: login P95=%s >= 300ms under %d ev/s load", logP95, targetRate)
			}
		})
	}

	runScenario("single_hot_fingerprint_250eps", hotDur, 250, true, 0)
	runScenario("mixed_50_fingerprints_250eps", mixedDur, 250, false, 0)
	// Ten times the quota of 50 organizations, spread over the day.
	runScenario("mixed_250eps_with_600_logs", min(mixedDur, 2*time.Minute), 250, false, 600)
}

func percentiles(durs []time.Duration) (p50, p95, p99 time.Duration) {
	if len(durs) == 0 {
		return 0, 0, 0
	}
	cp := make([]time.Duration, len(durs))
	copy(cp, durs)
	slices.Sort(cp)
	at := func(p float64) time.Duration {
		idx := int(float64(len(cp)-1) * p)
		return cp[idx]
	}
	return at(0.50), at(0.95), at(0.99)
}

func randHex(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

type databaseWrites struct{ bytes, syncs, checkpoints int64 }

func writes(ctx context.Context, t *testing.T, pool *pgxpool.Pool) (w databaseWrites) {
	t.Helper()
	if err := pool.QueryRow(ctx, `SELECT pg_current_wal_lsn() - '0/0'::pg_lsn,
		(SELECT coalesce(sum(fsyncs), 0)::bigint FROM pg_stat_io WHERE object = 'wal'),
		(SELECT num_done FROM pg_stat_checkpointer)`).Scan(&w.bytes, &w.syncs, &w.checkpoints); err != nil {
		t.Fatal(err)
	}
	return w
}
