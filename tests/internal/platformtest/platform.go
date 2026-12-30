//go:build integration || contract

// Package platformtest starts a real Vigia backend for end-to-end, load and
// SDK-contract tests: TimescaleDB/PostgreSQL (vigia_app + RLS), Redis,
// optionally Mailpit, River and the public HTTP router, wired like cmd/vigia.
package platformtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/projects"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

// Pinned images, identical to compose.yaml.
const (
	TimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	RedisImage     = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
	MailpitImage   = "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e"
)

// RandomHex returns n random bytes hex-encoded (test passwords and keys).
func RandomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random: %v", err)
	}
	return hex.EncodeToString(b)
}

// PlanLimits is the plan row a harness organization runs on.
type PlanLimits struct {
	EventsPerDay  int
	OrgPerMinute  int
	KeyPerMinute  int
	WhatsAppMonth int
}

// Options selects the optional pieces of the Platform.
type Options struct {
	Plan PlanLimits
	// WithMailpit starts a Mailpit container for real SMTP delivery.
	WithMailpit bool
	// MountIntegrations adds provider webhook routes to the public router.
	MountIntegrations func(r chi.Router)
	// Backpressure overrides the ingest queue checker (nil = real checker).
	Backpressure ingestion.BackpressureChecker
	// NoIngestWorker leaves the ingest queue without consumers, so jobs pile
	// up (backpressure scenarios).
	NoIngestWorker bool
}

// Platform is a running Vigia backend wired like cmd/vigia: real
// TimescaleDB/PostgreSQL (vigia_app + RLS), Redis, River and HTTP router.
type Platform struct {
	Ctx       context.Context
	AdminPool *pgxpool.Pool
	Pool      *pgxpool.Pool
	Redis     *redis.Client
	Encrypter *crypto.EnvelopeEncrypter
	Pepper    []byte

	Orgs        *organizations.Service
	Credentials *credentials.Service
	Projects    *projects.Service
	Quotas      *quotas.Service
	Alerts      *alerts.Service
	Issues      *issues.Service
	Limiter     ratelimit.Limiter
	Insert      *river.Client[pgx.Tx]

	IngestMetrics *ingestion.Metrics
	Metrics       *metrics.Registry
	Server        *httptest.Server
	MailpitAPI    string
	MailpitSMTP   string

	OrgID  uuid.UUID
	Tenant database.TenantID
	Owner  organizations.Actor
}

// Start brings the platform up; everything is torn down by t.Cleanup.
func Start(t *testing.T, opts Options) *Platform {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)

	adminPass, appPass := RandomHex(t, 16), RandomHex(t, 16)
	pgCtr, err := testcontainers.Run(ctx, TimescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":        "vigia_admin",
			"POSTGRES_PASSWORD":    adminPass,
			"POSTGRES_DB":          "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off",
			"NO_TS_TUNE":           "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	redisCtr, err := testcontainers.Run(ctx, RedisImage,
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithWaitStrategy(wait.ForLog("Ready to accept connections").WithStartupTimeout(45*time.Second)),
	)
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(redisCtr) })

	p := &Platform{Ctx: ctx}
	if opts.WithMailpit {
		mpCtr, mErr := testcontainers.Run(ctx, MailpitImage,
			testcontainers.WithExposedPorts("1025/tcp", "8025/tcp"),
			testcontainers.WithWaitStrategy(wait.ForListeningPort("8025/tcp").WithStartupTimeout(45*time.Second)),
		)
		if mErr != nil {
			t.Fatalf("start mailpit: %v", mErr)
		}
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(mpCtr) })
		h, _ := mpCtr.Host(ctx)
		smtpPort, _ := mpCtr.MappedPort(ctx, "1025/tcp")
		apiPort, _ := mpCtr.MappedPort(ctx, "8025/tcp")
		p.MailpitSMTP = fmt.Sprintf("smtp://%s:%s", h, smtpPort.Port())
		p.MailpitAPI = fmt.Sprintf("http://%s:%s", h, apiPort.Port())
	}

	pgHost, _ := pgCtr.Host(ctx)
	pgPort, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia_admin:%s@%s:%s/vigia?sslmode=disable", adminPass, pgHost, pgPort.Port())
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}
	if p.AdminPool, err = database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 30 * time.Second}); err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(p.AdminPool.Close)
	appDSN := fmt.Sprintf("postgres://vigia_app:%s@%s:%s/vigia?sslmode=disable", appPass, pgHost, pgPort.Port())
	if p.Pool, err = database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 24, StatementTimeout: 10 * time.Second}); err != nil {
		t.Fatalf("app pool: %v", err)
	}
	t.Cleanup(p.Pool.Close)

	rHost, _ := redisCtr.Host(ctx)
	rPort, _ := redisCtr.MappedPort(ctx, "6379/tcp")
	p.Redis = redis.NewClient(&redis.Options{Addr: rHost + ":" + rPort.Port(), PoolSize: 32})
	t.Cleanup(func() { _ = p.Redis.Close() })

	p.seedTenant(t, opts.Plan)
	p.wireServices(t, opts)
	return p
}

func (p *Platform) seedTenant(t *testing.T, plan PlanLimits) {
	t.Helper()
	ctx := p.Ctx
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO plans (
			id, name, max_events_per_month, max_events_per_day,
			rate_limit_org_per_min, rate_limit_key_per_min, max_whatsapp_per_month,
			max_projects, max_members, max_alert_rules_per_project,
			max_notification_targets, max_artifact_bytes, event_retention_days
		) VALUES ('harness', 'Harness', $1, $2, $3, $4, $5, 20, 20, 50, 50, 1048576, 30)
	`, plan.EventsPerDay*30, plan.EventsPerDay, plan.OrgPerMinute, plan.KeyPerMinute, plan.WhatsAppMonth); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	userID := uuid.New()
	p.OrgID = uuid.New()
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
		VALUES ($1, 'owner@e2e.vigia.test', 'E2E Owner', 'hash', 'active', now())
	`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, status, plan) VALUES ($1, 'E2E Org', 'e2e-org', 'active', 'harness')
	`, p.OrgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, 'owner', 'active')
	`, uuid.New(), p.OrgID, userID); err != nil {
		t.Fatalf("seed membership: %v", err)
	}
	p.Tenant, _ = database.ParseTenantID(p.OrgID.String())
	p.Owner = organizations.Actor{UserID: userID.String(), Email: "owner@e2e.vigia.test", MFAEnabled: true, LastAuthAt: time.Now()}
}

func (p *Platform) wireServices(t *testing.T, opts Options) {
	t.Helper()
	clk := clock.System{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var err error

	encKey := make([]byte, 32)
	if _, err := rand.Read(encKey); err != nil {
		t.Fatalf("encryption key: %v", err)
	}
	kr, err := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(encKey)))
	if err != nil {
		t.Fatalf("ParseKeyring: %v", err)
	}
	if p.Encrypter, err = crypto.NewEnvelopeEncrypter(kr); err != nil {
		t.Fatalf("NewEnvelopeEncrypter: %v", err)
	}
	p.Pepper = []byte(RandomHex(t, 32))

	if p.Insert, err = jobs.NewClient(jobs.ClientOptions{Pool: p.Pool, Role: jobs.RoleInsertOnly, Logger: logger}); err != nil {
		t.Fatalf("insert client: %v", err)
	}
	if p.Orgs, err = organizations.NewService(organizations.ServiceConfig{Pool: p.Pool, Clock: clk}); err != nil {
		t.Fatalf("organizations: %v", err)
	}
	if p.Credentials, err = credentials.NewService(credentials.ServiceConfig{
		Pool: p.Pool, Cache: credentials.NewRedisCache(p.Redis), Pepper: p.Pepper, IngestHost: "127.0.0.1", Clock: clk,
	}); err != nil {
		t.Fatalf("credentials: %v", err)
	}
	t.Cleanup(func() { p.Credentials.Close(context.Background()) })
	if p.Alerts, err = alerts.NewService(alerts.ServiceConfig{
		Pool: p.Pool, Authorizer: p.Orgs, Enqueuer: alerts.RiverTxEnqueuer{Client: p.Insert}, Clock: clk, Logger: logger,
	}); err != nil {
		t.Fatalf("alerts: %v", err)
	}
	if p.Projects, err = projects.NewService(projects.ServiceConfig{
		Pool: p.Pool, CredentialInvalidator: p.Credentials, DefaultAlertRules: p.Alerts, Clock: clk,
	}); err != nil {
		t.Fatalf("projects: %v", err)
	}
	if p.Quotas, err = quotas.NewService(quotas.ServiceConfig{Pool: p.Pool, Redis: p.Redis, Clock: clk}); err != nil {
		t.Fatalf("quotas: %v", err)
	}
	if p.Issues, err = issues.NewService(issues.ServiceConfig{
		Pool: p.Pool, Authorizer: p.Orgs, AlertEvaluator: alerts.NewIssuesAdapter(p.Alerts), Clock: clk, Logger: logger,
	}); err != nil {
		t.Fatalf("issues: %v", err)
	}
	if p.Limiter, err = ratelimit.NewRedisLimiter(p.Redis, clk); err != nil {
		t.Fatalf("limiter: %v", err)
	}

	if !opts.NoIngestWorker {
		p.StartIngestWorker(t)
	}

	backpressure := opts.Backpressure
	if backpressure == nil {
		backpressure = jobs.NewBackpressureChecker(p.Pool, jobs.QueueIngest)
	}
	p.IngestMetrics = &ingestion.Metrics{}
	ingest, err := ingestion.NewHandler(ingestion.HandlerOptions{
		DSNAuth:              p.Credentials,
		Quotas:               p.Quotas,
		Limiter:              p.Limiter,
		Redis:                p.Redis,
		Enqueuer:             ingestion.NewBatchingRiverEnqueuer(p.Insert),
		Backpressure:         backpressure,
		AdvertiseUnsupported: true,
		Clock:                clk,
		Logger:               logger,
		Metrics:              p.IngestMetrics,
	})
	if err != nil {
		t.Fatalf("ingestion handler: %v", err)
	}

	p.Metrics = metrics.NewRegistry("api", "e2e")
	p.Server = httptest.NewServer(httpserver.NewHandler(httpserver.Options{
		MaxBodyBytes:      1 << 20,
		MountIngestion:    ingest.Mount,
		MountIntegrations: opts.MountIntegrations,
		Metrics:           p.Metrics.HTTPMiddleware(),
	}))
	t.Cleanup(p.Server.Close)
}

// StartIngestWorker starts the River worker role (ingest + alerts queues).
func (p *Platform) StartIngestWorker(t *testing.T) {
	t.Helper()
	workers := river.NewWorkers()
	river.AddWorker(workers, issues.NewProcessErrorEventWorker(p.Issues))
	worker, err := jobs.NewClient(jobs.ClientOptions{
		Pool: p.Pool, Role: jobs.RoleWorker, Workers: workers,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("worker client: %v", err)
	}
	if err := worker.Start(p.Ctx); err != nil {
		t.Fatalf("worker start: %v", err)
	}
	t.Cleanup(func() { StopRiver(worker) })
}

// NewProjectDSN creates a project (with its default alert rule) and a DSN.
func (p *Platform) NewProjectDSN(t *testing.T, name string) (projects.Project, string) {
	t.Helper()
	slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	proj, err := p.Projects.CreateProject(p.Ctx, p.Tenant, p.Owner, name, slug, "go")
	if err != nil {
		t.Fatalf("CreateProject %s: %v", name, err)
	}
	cred, err := p.Credentials.Create(p.Ctx, p.Tenant, p.Owner, credentials.CreateInput{
		ProjectID: proj.ID, Kind: credentials.KindDSN, Name: name + " DSN",
	})
	if err != nil {
		t.Fatalf("Create DSN %s: %v", name, err)
	}
	host := strings.TrimPrefix(p.Server.URL, "http://")
	return proj, fmt.Sprintf("http://%s@%s/%d", cred.PublicKey, host, proj.PublicID)
}

// StopRiver stops a River client with a bounded timeout.
func StopRiver(c interface{ Stop(context.Context) error }) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = c.Stop(ctx)
}

// Eventually polls cond until it holds or the timeout expires.
func Eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}
