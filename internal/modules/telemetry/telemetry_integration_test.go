//go:build integration

package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

const contentProto = "application/x-protobuf"

type nopMailer struct{}

func (nopMailer) Send(context.Context, string, string, string) error { return nil }

type counters map[string]int

func (c counters) Records(signal, outcome string, n int) { c[signal+" "+outcome] += n }
func (c counters) Refused(reason string)                 { c[reason]++ }

// overload is a Backpressure a test can turn on.
type overload struct {
	Backpressure
	on bool
}

func (o *overload) IsOverloaded(ctx context.Context) (bool, jobs.QueueStats, error) {
	if o.on {
		return true, jobs.QueueStats{}, nil
	}
	return o.Backpressure.IsOverloaded(ctx)
}

// brokenQueue is an Enqueuer a test can break.
type brokenQueue struct {
	Enqueuer
	err error
}

func (q *brokenQueue) Enqueue(ctx context.Context, args []river.JobArgs) error {
	if q.err != nil {
		return q.err
	}
	return q.Enqueuer.Enqueue(ctx, args)
}

type tenantFixture struct {
	id                   database.TenantID
	org, project, second string
	owner, viewer        organizations.Actor
	key                  string
}

type stack struct {
	t         *testing.T
	ctx       context.Context
	adminDSN  string
	admin     *pgxpool.Pool
	pool      *pgxpool.Pool
	redis     *testcontainers.DockerContainer
	rdb       *redis.Client
	clk       *clock.Fake
	quotas    *quotas.Service
	svc       *Service
	ingest    *Ingest
	seen      counters
	over      *overload
	queue     *brokenQueue
	routes    http.Handler
	worker    Writer
	processed int64
	queued    string // log records read by work, as text
}

func start(t *testing.T, ctx context.Context, image, port, ready string, times int, env map[string]string) (*testcontainers.DockerContainer, string) {
	t.Helper()
	c, err := testcontainers.Run(ctx, image, testcontainers.WithEnv(env), testcontainers.WithExposedPorts(port),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute, wait.ForLog(ready).WithOccurrence(times), wait.ForListeningPort(port)))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := c.PortEndpoint(ctx, port, "")
	if err != nil {
		t.Fatal(err)
	}
	return c, addr
}

func newStack(t *testing.T) *stack {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	_, addr := start(t, ctx, "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		"5432/tcp", "database system is ready to accept connections", 2, map[string]string{
			"POSTGRES_USER": "vigia_admin", "POSTGRES_PASSWORD": "test_admin", "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off", "NO_TS_TUNE": "true",
		})
	rc, raddr := start(t, ctx, "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483",
		"6379/tcp", "Ready to accept connections", 1, nil)
	dsn := func(user, pass string) string {
		return "postgres://" + user + ":" + pass + "@" + addr + "/vigia?sslmode=disable"
	}

	// Whole seconds, away from the end of a minute and of a day.
	now := time.Now().UTC().Truncate(time.Minute).Add(5 * time.Second)
	s := &stack{t: t, ctx: ctx, adminDSN: dsn("vigia_admin", "test_admin"), redis: rc, clk: clock.NewFake(now), seen: counters{}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(errors.Join(database.EnsureRoles(ctx, s.adminDSN, "test_app"), database.Migrate(ctx, s.adminDSN, migrations.FS, "up")))
	var err error
	s.admin, err = pgxpool.New(ctx, s.adminDSN)
	must(err)
	t.Cleanup(s.admin.Close)
	s.pool, err = database.NewPool(ctx, dsn("vigia_app", "test_app"), database.PoolOptions{MaxConns: 8})
	must(err)
	t.Cleanup(s.pool.Close)
	s.rdb = redis.NewClient(&redis.Options{Addr: raddr, MaxRetries: -1, DialTimeout: time.Second})
	t.Cleanup(func() { _ = s.rdb.Close() })

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	creds, err := credentials.NewService(credentials.ServiceConfig{Pool: s.pool, Pepper: testPepper, Clock: s.clk, Logger: log})
	must(err)
	t.Cleanup(func() { creds.Close(context.Background()) })
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: s.pool, Clock: s.clk})
	must(err)
	s.quotas, err = quotas.NewService(quotas.ServiceConfig{Pool: s.pool, Redis: s.rdb, Mailer: nopMailer{}, Authorizer: orgs, Clock: s.clk, Logger: log})
	must(err)
	limiter, err := ratelimit.NewRedisLimiter(s.rdb, s.clk)
	must(err)
	client, err := jobs.NewClient(jobs.ClientOptions{Pool: s.pool, Role: jobs.RoleInsertOnly})
	must(err)
	s.over = &overload{Backpressure: jobs.NewBackpressureChecker(s.pool, jobs.QueueTelemetry)}
	s.queue = &brokenQueue{Enqueuer: RiverEnqueuer{Client: client}}
	s.ingest, err = NewIngest(IngestConfig{
		Auth: creds, Quotas: s.quotas, Limiter: limiter, Backpressure: s.over, Requests: RedisRequestLog{s.rdb, log},
		Enqueuer: s.queue, Sampler: NewProjectSampler(s.pool, s.clk), Observer: s.seen, Clock: s.clk, Logger: log,
	})
	must(err)
	r := chi.NewRouter()
	s.ingest.Mount(r)
	s.routes = r
	s.svc = NewService(s.pool, orgs, s.rdb, s.clk, log)
	s.worker = Writer{Pool: s.pool}
	return s
}

var testPepper = bytes.Repeat([]byte{7}, 32)

func (s *stack) exec(sql string, args ...any) {
	s.t.Helper()
	if _, err := s.admin.Exec(s.ctx, sql, args...); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
}

func (s *stack) count(sql string, args ...any) (n int) {
	s.t.Helper()
	if err := s.admin.QueryRow(s.ctx, sql, args...).Scan(&n); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// seed creates an organization with two projects and an ingestion key.
func (s *stack) seed(slug string, publicID int) tenantFixture {
	s.t.Helper()
	f := tenantFixture{org: uuid.NewString(), project: uuid.NewString(), second: uuid.NewString()}
	f.id, _ = database.ParseTenantID(f.org)
	s.exec(`INSERT INTO organizations (id, name, slug, status) VALUES ($1, $2, $2, 'active')`, f.org, slug)
	for i, p := range []string{f.project, f.second} {
		s.exec(`INSERT INTO projects (id, organization_id, public_id, name, slug) VALUES ($1, $2, $3, 'P', $4)`, p, f.org, publicID+i, fmt.Sprintf("shop-%d", i))
	}
	env := uuid.NewString()
	s.exec(`INSERT INTO environments (id, organization_id, project_id, name) VALUES ($1, $2, $3, 'production')`, env, f.org, f.project)
	actor := func(role string) organizations.Actor {
		user := uuid.NewString()
		s.exec(`INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, $2, 'U', 'x', 'active', now())`, user, role+"@"+slug+".test")
		s.exec(`INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, $4, 'active')`, uuid.New(), f.org, user, role)
		return organizations.Actor{UserID: user, MFAEnabled: true, LastAuthAt: s.clk.Now()}
	}
	f.owner, f.viewer = actor("owner"), actor("viewer")
	f.key = s.credential(f, f.project, env, credentials.KindIngest)
	return f
}

func (s *stack) credential(f tenantFixture, project, env, kind string) string {
	s.t.Helper()
	key, prefix, err := credentials.GenerateSecretKey(kind)
	if err != nil {
		s.t.Fatal(err)
	}
	s.exec(`INSERT INTO api_credentials (id, organization_id, project_id, environment_id, kind, name, prefix, secret_hash, scopes, created_by)
		VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, 'k', $6, $7, ARRAY['ingest:write'], $8)`,
		uuid.New(), f.org, project, env, kind, prefix, credentials.HashSecret(testPepper, key), f.owner.UserID)
	return key
}

type call struct {
	path, key, contentType, encoding string
	body                             []byte
}

func (s *stack) do(c call) *httptest.ResponseRecorder {
	s.t.Helper()
	r := httptest.NewRequestWithContext(s.ctx, http.MethodPost, c.path, bytes.NewReader(c.body))
	r.Header.Set("Content-Type", c.contentType)
	if c.encoding != "" {
		r.Header.Set("Content-Encoding", c.encoding)
	}
	if c.key != "" {
		r.Header.Set("Authorization", "Bearer "+c.key)
	}
	w := httptest.NewRecorder()
	s.routes.ServeHTTP(w, r)
	return w
}

const (
	pathLogs   = "/api/v1/ingest/otel/v1/logs"
	pathSpans  = "/api/v1/ingest/otel/v1/traces"
	pathSimple = "/api/v1/ingest/logs"
)

func (s *stack) send(key, path string, m proto.Message) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.do(call{path: path, key: key, contentType: contentProto, body: mustProto(s.t, m)})
}

// work runs the jobs queued since the last call, twice each: a job that runs
// again must not change anything.
func (s *stack) work() {
	s.t.Helper()
	rows, err := s.admin.Query(s.ctx, `SELECT id, kind, queue, args FROM river_job WHERE id > $1 ORDER BY id`, s.processed)
	if err != nil {
		s.t.Fatal(err)
	}
	type job struct {
		ID          int64
		Kind, Queue string
		Args        []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[job])
	if err != nil {
		s.t.Fatal(err)
	}
	for _, j := range list {
		s.processed = j.ID
		if j.Queue != jobs.QueueTelemetry {
			s.t.Errorf("%s went to queue %s", j.Kind, j.Queue)
		}
		for range 2 {
			switch j.Kind {
			case ProcessLogsArgs{}.Kind():
				var a ProcessLogsArgs
				if err = json.Unmarshal(j.Args, &a); err == nil {
					s.queued = fmt.Sprintf("%s\n%+v %+v", s.queued, a.Records, a.Resources)
					err = s.worker.WriteLogs(s.ctx, a)
				}
			case ProcessSpansArgs{}.Kind():
				var a ProcessSpansArgs
				if err = json.Unmarshal(j.Args, &a); err == nil {
					err = s.worker.WriteSpans(s.ctx, a)
				}
			}
			if err != nil {
				s.t.Fatalf("%s: %v", j.Kind, err)
			}
		}
	}
}

func (s *stack) log(body string) *logs.LogRecord {
	return &logs.LogRecord{TimeUnixNano: nanos(s.clk.Now()), Body: str(body), SeverityNumber: 9}
}

func newID(n int) []byte {
	id := uuid.New()
	return id[:n]
}

func (s *stack) used(f tenantFixture, resource string) int64 {
	s.t.Helper()
	u, err := s.quotas.GetUsage(s.ctx, f.id, f.owner)
	if err != nil {
		s.t.Fatal(err)
	}
	return u.Telemetry[resource]
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status = %d, want %d: %s", w.Code, want, w.Body)
	}
	retry := w.Header().Get("Retry-After")
	if n, err := strconv.Atoi(retry); (want == 429 || want == 503) != (err == nil && n > 0) {
		t.Errorf("status %d with Retry-After %q", want, retry)
	}
}

func TestTelemetry(t *testing.T) {
	s := newStack(t)
	a, b := s.seed("alfa", 100), s.seed("beta", 200)
	t.Run("ingestion", func(t *testing.T) { s.t = t; testIngestion(t, s, a) })
	t.Run("sampling", func(t *testing.T) { s.t = t; testSampling(t, s, a) })
	t.Run("search", func(t *testing.T) { s.t = t; testSearch(t, s, s.seed("gama", 300), b) })
	t.Run("quotas", func(t *testing.T) { s.t = t; testQuotas(t, s, s.seed("delta", 400)) })
	t.Run("isolation", func(t *testing.T) { s.t = t; testIsolation(t, s, a, b) })
	t.Run("retention", func(t *testing.T) { s.t = t; testRetention(t, s, a) })
	t.Run("unavailable", func(t *testing.T) { s.t = t; testUnavailable(t, s, a) })
	t.Run("migration", func(t *testing.T) {
		tables := func() int {
			return s.count(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = 'public' AND relname IN ('logs', 'spans')`)
		}
		migrate := func(cmd string) {
			t.Helper()
			if err := database.Migrate(s.ctx, s.adminDSN, migrations.FS, cmd); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
		}
		// Later migrations go first.
		for steps := 0; tables() > 0; steps++ {
			if steps == 20 {
				t.Fatal("the tables are still there after going down 20 migrations")
			}
			migrate("down")
		}
		migrate("up")
		if n := tables(); n != 2 {
			t.Errorf("after up: %d tables, want 2", n)
		}
	})
}

// Every row of ADR-006 §3.4.
func testIngestion(t *testing.T, s *stack, a tenantFixture) {
	stored := func() int { return s.count(`SELECT count(*) FROM logs WHERE organization_id = $1`, a.org) }

	t.Run("accepted, and the same request again", func(t *testing.T) {
		req := logsRequest(s.log("one"), s.log("two"))
		for range 3 {
			w := s.send(a.key, pathLogs, req)
			wantStatus(t, w, 200)
			if w.Body.Len() != 0 || w.Header().Get("Content-Type") != contentProto {
				t.Errorf("body = %q, type = %s", w.Body, w.Header().Get("Content-Type"))
			}
		}
		s.work()
		if n, u := stored(), s.used(a, "logs"); n != 2 || u != 2 {
			t.Errorf("stored %d and counted %d, want 2", n, u)
		}
		if s.count(`SELECT count(*) FROM logs WHERE service = 'checkout' AND environment_id IS NOT NULL AND resource ->> 'service.name' = 'checkout'`) != 2 {
			t.Error("service, environment or resource is wrong")
		}
	})
	t.Run("partly rejected", func(t *testing.T) {
		w := s.send(a.key, pathLogs, logsRequest(s.log("three"), &logs.LogRecord{TimeUnixNano: 1, Body: str("old")}))
		wantStatus(t, w, 200)
		var resp collogs.ExportLogsServiceResponse
		if err := proto.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.PartialSuccess.GetRejectedLogRecords() != 1 || resp.PartialSuccess.ErrorMessage == "" {
			t.Errorf("response = %v (%v)", &resp, err)
		}
		w = s.send(a.key, pathSpans, spansRequest(&trace.Span{Name: "no ids"}))
		wantStatus(t, w, 200)
		var spans coltrace.ExportTraceServiceResponse
		if err := proto.Unmarshal(w.Body.Bytes(), &spans); err != nil || spans.PartialSuccess.GetRejectedSpans() != 1 {
			t.Errorf("response = %v (%v)", &spans, err)
		}
		s.work()
		if stored() != 3 {
			t.Errorf("stored = %d, want 3", stored())
		}
	})
	t.Run("JSON and gzip", func(t *testing.T) {
		raw, err := protojson.Marshal(logsRequest(s.log("json")))
		if err != nil {
			t.Fatal(err)
		}
		w := s.do(call{path: pathLogs, key: a.key, contentType: "application/json; charset=utf-8", body: raw})
		wantStatus(t, w, 200)
		if w.Body.String() != "{}" {
			t.Errorf("body = %s", w.Body)
		}
		w = s.do(call{path: pathSimple, key: a.key, contentType: "application/json", encoding: "gzip", body: gz(t, []byte(`{"logs":[{"message":"simple","level":"warn"}]}`))})
		wantStatus(t, w, 202)
		if got := strings.TrimSpace(w.Body.String()); got != `{"accepted":1,"rejected":0}` {
			t.Errorf("body = %s", got)
		}
		s.work()
		if stored() != 5 {
			t.Errorf("stored = %d, want 5", stored())
		}
	})
	t.Run("refused", func(t *testing.T) {
		client := s.credential(a, a.project, "", credentials.KindClient)
		good := mustProto(t, logsRequest(s.log("x")))
		var many []*logs.LogRecord
		for range DefaultMaxBatchItems + 1 {
			many = append(many, &logs.LogRecord{})
		}
		for name, c := range map[string]struct {
			call
			status int
			code   int32 // google.rpc.Code
		}{
			"no key":            {call{path: pathLogs, contentType: contentProto, body: good}, 401, 16},
			"unknown key":       {call{path: pathLogs, key: "vg_ing_" + strings.Repeat("a", 12) + "_" + strings.Repeat("b", 64), contentType: contentProto, body: good}, 401, 16},
			"browser key":       {call{path: pathLogs, key: client, contentType: contentProto, body: good}, 403, 7},
			"DSN key":           {call{path: pathLogs, key: strings.Repeat("a", 32), contentType: contentProto, body: good}, 403, 7},
			"malformed":         {call{path: pathLogs, key: a.key, contentType: contentProto, body: []byte("nonsense")}, 400, 3},
			"truncated gzip":    {call{path: pathLogs, key: a.key, contentType: contentProto, encoding: "gzip", body: gz(t, good)[:15]}, 400, 3},
			"malformed JSON":    {call{path: pathSpans, key: a.key, contentType: "application/json", body: []byte(`{`)}, 400, 3},
			"media type":        {call{path: pathLogs, key: a.key, contentType: "text/plain", body: good}, 415, 3},
			"encoding":          {call{path: pathLogs, key: a.key, contentType: contentProto, encoding: "br", body: good}, 415, 3},
			"too many records":  {call{path: pathLogs, key: a.key, contentType: contentProto, body: mustProto(t, logsRequest(many...))}, 413, 3},
			"compressed size":   {call{path: pathLogs, key: a.key, contentType: contentProto, body: make([]byte, 1<<20+1)}, 413, 3},
			"decompressed size": {call{path: pathLogs, key: a.key, contentType: contentProto, encoding: "gzip", body: gz(t, make([]byte, 10<<20+1))}, 413, 3},
			"metrics":           {call{path: "/api/v1/ingest/otel/v1/metrics", key: a.key, contentType: contentProto, body: good}, 404, 12},
		} {
			t.Run(name, func(t *testing.T) {
				w := s.do(c.call)
				wantStatus(t, w, c.status)
				var st status.Status
				err := proto.Unmarshal(w.Body.Bytes(), &st)
				if strings.HasPrefix(c.contentType, "application/json") || c.contentType == "text/plain" {
					err = protojson.Unmarshal(w.Body.Bytes(), &st)
				}
				if err != nil || st.Code != c.code || st.Message == "" {
					t.Errorf("status = %v (%v)", &st, err)
				}
			})
		}
		w := s.do(call{path: pathSimple, contentType: "application/json", body: []byte(`{}`)})
		wantStatus(t, w, 401)
		var env httpserver.ErrorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || !strings.Contains(w.Body.String(), "INVALID_API_KEY") {
			t.Errorf("simple logs must use the normal envelope: %s", w.Body)
		}
		wantStatus(t, s.do(call{path: pathSimple, key: a.key, contentType: contentProto, body: good}), 415)
	})
	t.Run("queue too long", func(t *testing.T) {
		s.over.on = true
		defer func() { s.over.on = false }()
		wantStatus(t, s.send(a.key, pathLogs, logsRequest(s.log("later"))), 429)
	})
	t.Run("queue fails, then the client tries again", func(t *testing.T) {
		req, before := logsRequest(s.log("retry me")), s.used(a, "logs")
		s.queue.err = errors.New("down")
		wantStatus(t, s.send(a.key, pathLogs, req), 503)
		if got := s.used(a, "logs"); got != before {
			t.Errorf("used = %d, want the refund to leave %d", got, before)
		}
		s.queue.err = nil
		wantStatus(t, s.send(a.key, pathLogs, req), 200)
		s.work()
		if s.count(`SELECT count(*) FROM logs WHERE body = 'retry me'`) != 1 {
			t.Error("the repeated request was not stored once")
		}
	})
	t.Run("same request at the same time", func(t *testing.T) {
		raw := mustProto(t, logsRequest(s.log("twice")))
		sum, credID := sha256.Sum256(raw), ""
		if err := s.admin.QueryRow(s.ctx, `SELECT id::text FROM api_credentials WHERE organization_id = $1 AND kind = 'ingest'`, a.org).Scan(&credID); err != nil {
			t.Fatal(err)
		}
		if st, err := s.ingest.Requests.Begin(s.ctx, requestKey(credID, "logs", sum)); err != nil || st != RequestNew {
			t.Fatal(st, err)
		}
		wantStatus(t, s.do(call{path: pathLogs, key: a.key, contentType: contentProto, body: raw}), 503)
	})
	t.Run("secrets never reach the queue", func(t *testing.T) {
		wantStatus(t, s.send(a.key, pathLogs, logsRequest(s.log("login password=hunter2 "+secretKey))), 200)
		s.queued = ""
		s.work()
		if !strings.Contains(s.queued, "login password=") {
			t.Fatalf("the job was not read: %s", s.queued)
		}
		if strings.Contains(s.queued, "hunter2") || strings.Contains(s.queued, "0123456789abcdef0123") {
			t.Error("a secret reached the queue")
		}
		if n := s.count(`SELECT count(*) FROM logs l WHERE l::text LIKE '%hunter2%'`); n != 0 {
			t.Errorf("%d rows with secrets", n)
		}
	})
}

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (s *stack) span(traceID []byte, status trace.Status_StatusCode) *trace.Span {
	return &trace.Span{
		TraceId: traceID, SpanId: newID(8), Name: "op", Kind: 2, Status: &trace.Status{Code: status},
		StartTimeUnixNano: nanos(s.clk.Now()), EndTimeUnixNano: nanos(s.clk.Now().Add(time.Millisecond)),
	}
}

func testSampling(t *testing.T, s *stack, a tenantFixture) {
	s.exec(`UPDATE projects SET trace_sample_percent = 0 WHERE id = $1`, a.project)
	id := newID(16)
	w := s.send(a.key, pathSpans, spansRequest(s.span(id, 0), s.span(id, 1), s.span(id, 2)))
	wantStatus(t, w, 200)
	if w.Body.Len() != 0 {
		t.Error("spans outside the sample are not a partial success")
	}
	s.work()
	if n := s.count(`SELECT count(*) FROM spans WHERE trace_id = $1 AND status = 2`, id); n != 1 || s.count(`SELECT count(*) FROM spans WHERE trace_id = $1`, id) != 1 {
		t.Errorf("only the failed span must stay")
	}
	if used, out := s.used(a, "spans"), s.used(a, "spans_unsampled"); used != 1 || out != 2 {
		t.Errorf("used = %d, unsampled = %d", used, out)
	}
	s.exec(`UPDATE projects SET trace_sample_percent = 100 WHERE id = $1`, a.project)
	s.clk.Advance(2 * time.Minute) // the percentage is cached for a minute
}

func testQuotas(t *testing.T, s *stack, f tenantFixture) {
	s.exec(`INSERT INTO plans SELECT (jsonb_populate_record(p, '{"id":"small","name":"Small","max_logs_per_day":5,"max_records_per_min":4}')).* FROM plans p WHERE id = 'beta'`)
	s.exec(`UPDATE organizations SET plan = 'small' WHERE id = $1`, f.org)
	send := func(bodies ...string) *httptest.ResponseRecorder {
		var recs []*logs.LogRecord
		for _, b := range bodies {
			recs = append(recs, s.log(b))
		}
		return s.send(f.key, pathLogs, logsRequest(recs...))
	}
	wantStatus(t, send("1", "2", "3"), 200)
	wantStatus(t, send("4", "5"), 429) // 5 in a minute
	s.clk.Advance(time.Minute)
	if _, err := s.quotas.FlushDirtyUsage(s.ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.rdb.FlushDB(s.ctx).Err(); err != nil { // Redis loses everything
		t.Fatal(err)
	}
	wantStatus(t, send("6", "7", "8"), 429) // 6 in a day
	wantStatus(t, send("9", "10"), 200)
	s.clk.Advance(time.Minute)
	w := send("11")
	wantStatus(t, w, 429)
	if after, _ := strconv.Atoi(w.Header().Get("Retry-After")); after <= 60 {
		t.Errorf("Retry-After = %d, want the end of the day", after)
	}
	wantStatus(t, s.send(f.key, pathSpans, spansRequest(s.span(newID(16), 0))), 200) // spans have their own quota
	if u := s.used(f, "logs"); u != 5 {
		t.Errorf("used = %d, want 5", u)
	}
}

func testSearch(t *testing.T, s *stack, a, b tenantFixture) {
	other := s.credential(a, a.second, "", credentials.KindIngest)
	now := s.clk.Now()
	period := Period{now.Add(-time.Hour), now.Add(time.Minute)}
	id := newID(16)
	root, child, failed := s.span(id, 0), s.span(id, 0), s.span(id, 2)
	child.ParentSpanId, failed.ParentSpanId = root.SpanId, child.SpanId
	web, api, db := spansRequest(root), spansRequest(child), spansRequest(failed)
	web.ResourceSpans[0].Resource.Attributes[0].Value = str("web")
	api.ResourceSpans[0].Resource.Attributes[0].Value = str("api")
	db.ResourceSpans[0].Resource.Attributes[0].Value = str("db")
	wantStatus(t, s.send(a.key, pathSpans, web), 200)
	wantStatus(t, s.send(a.key, pathSpans, db), 200)
	wantStatus(t, s.send(other, pathSpans, api), 200) // the trace crosses projects

	var recs []*logs.LogRecord
	for i := range 7 {
		r := s.log(fmt.Sprintf("Order %d is 100%% done_x", i))
		r.TimeUnixNano = nanos(now.Add(-time.Duration(i/2) * time.Second)) // pairs share their time
		r.SeverityNumber = logs.SeverityNumber(i*3 + 1)                    //nolint:gosec // small
		r.TraceId = id
		r.Attributes = append(r.Attributes, kv("order.id", str(fmt.Sprint(i))))
		recs = append(recs, r)
	}
	wantStatus(t, s.send(a.key, pathLogs, logsRequest(recs...)), 200)
	s.work()
	issue := uuid.New()
	s.exec(`INSERT INTO issues (id, organization_id, project_id, fingerprint, title, first_seen, last_seen) VALUES ($1, $2, $3, $4, 'Boom', now(), now())`,
		issue, a.org, a.project, bytes.Repeat([]byte{1}, 32))
	s.exec(`INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, received_at, occurred_at, payload, trace_id)
		VALUES ($1, $2, $3, $4, $5, now(), now(), '{}', $6)`, uuid.New(), a.org, a.project, issue, strings.Repeat("e", 32), id)

	ptr := func(s string) *string { return &s }
	search := func(f LogFilter) []sqlcgen.SearchLogsRow {
		t.Helper()
		if f.To.IsZero() {
			f.Period = period
		}
		if f.Limit == 0 {
			f.Limit = 100
		}
		rows, err := s.svc.SearchLogs(s.ctx, a.id, a.viewer, a.project, f)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	t.Run("filters", func(t *testing.T) {
		sev := int16(13)
		for name, c := range map[string]struct {
			f    LogFilter
			want int
		}{
			"all":             {LogFilter{}, 7},
			"severity":        {LogFilter{MinSeverity: &sev}, 3},
			"service":         {LogFilter{Service: ptr("checkout")}, 7},
			"unknown service": {LogFilter{Service: ptr("x")}, 0},
			"trace":           {LogFilter{TraceID: id}, 7},
			"other trace":     {LogFilter{TraceID: newID(16)}, 0},
			"text":            {LogFilter{Text: ptr("oRDer 3")}, 1},
			"percent sign":    {LogFilter{Text: ptr("100% done_x")}, 7},
			"no wildcards":    {LogFilter{Text: ptr("Order%done")}, 0},
			"underscore":      {LogFilter{Text: ptr("done.x")}, 0},
			"attribute":       {LogFilter{AttributeKey: ptr("order.id"), AttributeValue: ptr("3")}, 1},
			"resource":        {LogFilter{AttributeKey: ptr("service.name"), AttributeValue: ptr("checkout")}, 7},
			"earlier":         {LogFilter{Period: Period{now.Add(-time.Hour), now.Add(-2 * time.Second)}}, 1},
			"SQL":             {LogFilter{Text: ptr("' OR 1=1 --")}, 0},
		} {
			if got := len(search(c.f)); got != c.want {
				t.Errorf("%s: %d logs, want %d", name, got, c.want)
			}
		}
	})
	t.Run("pages", func(t *testing.T) {
		seen := map[string]bool{}
		var after *Position
		for {
			rows := search(LogFilter{Limit: 2, After: after})
			for _, r := range rows[:min(2, len(rows))] {
				if seen[r.ID.String()] {
					t.Fatal("a log came twice")
				}
				seen[r.ID.String()] = true
			}
			if len(rows) <= 2 {
				break
			}
			after = &Position{rows[1].Time.Time, rows[1].ID}
		}
		if len(seen) != 7 {
			t.Errorf("saw %d logs, want 7", len(seen))
		}
	})
	t.Run("traces", func(t *testing.T) {
		roots, err := s.svc.ListTraces(s.ctx, a.id, a.viewer, a.project, TraceFilter{Period: period, Limit: 10})
		if err != nil || len(roots) != 1 || roots[0].Service != "web" {
			t.Fatalf("roots = %+v (%v)", roots, err)
		}
		tr, err := s.svc.GetTrace(s.ctx, a.id, a.viewer, id)
		if err != nil || len(tr.Spans) != 3 || len(tr.Errors) != 1 || tr.Truncated || isPartial(tr.Spans) {
			t.Fatalf("trace = %+v (%v)", tr, err)
		}
		s.exec(`UPDATE projects SET status = 'deleting' WHERE id = $1`, a.second)
		tr, err = s.svc.GetTrace(s.ctx, a.id, a.viewer, id)
		if err != nil || len(tr.Spans) != 2 || !isPartial(tr.Spans) {
			t.Errorf("spans of a deleted project must be hidden: %d (%v)", len(tr.Spans), err)
		}
		if _, err := s.svc.SearchLogs(s.ctx, a.id, a.viewer, a.second, LogFilter{Period: period}); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted project: %v", err)
		}
		s.exec(`UPDATE projects SET status = 'active' WHERE id = $1`, a.second)
	})
	t.Run("service map", func(t *testing.T) {
		period := Period{now.Add(-30 * time.Minute), now.Add(time.Minute)}
		for range 2 { // the second comes from the cache
			m, err := s.svc.ServiceMap(s.ctx, a.id, a.viewer, a.project, period)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Nodes) != 2 || len(m.Edges) != 1 || m.Edges[0].Source != "api" || m.Edges[0].Target != "db" || m.Edges[0].Errors != 1 || m.Truncated {
				t.Errorf("map = %+v", m)
			}
		}
		if _, err := s.svc.ServiceMap(s.ctx, b.id, b.viewer, a.project, period); !errors.Is(err, ErrNotFound) {
			t.Errorf("cached map of another tenant: %v", err)
		}
	})
	t.Run("limits", func(t *testing.T) {
		week, long := Period{now.Add(-maxPeriod), now}, Period{now.Add(-maxPeriod - time.Second), now}
		for name, c := range map[string]struct {
			f    LogFilter
			want error
		}{
			"7 days":           {LogFilter{Period: week}, nil},
			"more than 7 days": {LogFilter{Period: long}, ErrInvalidPeriod},
			"backwards":        {LogFilter{Period: Period{now, now}}, ErrInvalidPeriod},
			"text in a week":   {LogFilter{Period: week, Text: ptr("abc")}, ErrInvalidPeriod},
			"attribute, week":  {LogFilter{Period: week, AttributeKey: ptr("a"), AttributeValue: ptr("b")}, ErrInvalidPeriod},
			"short text":       {LogFilter{Period: period, Text: ptr("ab")}, ErrInvalidInput},
			"NUL":              {LogFilter{Period: period, Text: ptr("a\x00bc")}, ErrInvalidInput},
			"key alone":        {LogFilter{Period: period, AttributeKey: ptr("a")}, ErrInvalidInput},
			"environment":      {LogFilter{Period: period, EnvironmentID: ptr("x")}, ErrInvalidInput},
		} {
			if _, err := s.svc.SearchLogs(s.ctx, a.id, a.viewer, a.project, c.f); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", name, err, c.want)
			}
		}
		if _, err := s.svc.ServiceMap(s.ctx, a.id, a.viewer, a.project, Period{now.Add(-61 * time.Minute), now}); !errors.Is(err, ErrInvalidPeriod) {
			t.Errorf("map of 61 minutes: %v", err)
		}
		for range maxSearchesPerOrg {
			s.svc.begin(a.org)
		}
		if _, err := s.svc.GetTrace(s.ctx, a.id, a.viewer, id); !errors.Is(err, ErrTooManySearches) {
			t.Errorf("fourth search: %v", err)
		}
		if _, err := s.svc.SearchLogs(s.ctx, b.id, b.viewer, b.project, LogFilter{Period: period}); err != nil {
			t.Errorf("another organization must not wait: %v", err)
		}
		for range maxSearchesPerOrg {
			s.svc.end(a.org)
		}
		err := s.svc.search(s.ctx, a.id, a.viewer, a.project, false, func(q *sqlcgen.Queries, _, _ pgtype.UUID) error {
			_, err := q.InsertLogs(s.ctx, sqlcgen.InsertLogsParams{Resources: []byte("[]")})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("a search could write: %v", err)
		}
		defer func(d time.Duration) { queryTimeout = d }(queryTimeout)
		queryTimeout = time.Millisecond
		s.exec(`INSERT INTO logs (time, id, organization_id, project_id, severity, service, body)
			SELECT $3, gen_random_uuid(), $1, $2, 9, 's', repeat('lorem ipsum ', 100) FROM generate_series(1, 20000)`, a.org, a.project, now)
		if _, err := s.svc.SearchLogs(s.ctx, a.id, a.viewer, a.project, LogFilter{Period: period, Text: ptr("nothing like it")}); !errors.Is(err, ErrTooExpensive) {
			t.Errorf("slow search: %v, want ErrTooExpensive", err)
		}
	})
}

func testIsolation(t *testing.T, s *stack, a, b tenantFixture) {
	id := newID(16)
	wantStatus(t, s.send(a.key, pathSpans, spansRequest(s.span(id, 0))), 200)
	s.work()
	now := s.clk.Now()
	period := Period{now.Add(-time.Hour), now.Add(time.Minute)}
	if _, err := s.svc.GetTrace(s.ctx, a.id, a.viewer, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.GetTrace(s.ctx, b.id, b.owner, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("trace of another tenant: %v", err)
	}
	if _, err := s.svc.GetTrace(s.ctx, a.id, b.owner, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("user of another tenant: %v", err)
	}
	if _, err := s.svc.SearchLogs(s.ctx, b.id, b.owner, a.project, LogFilter{Period: period}); !errors.Is(err, ErrNotFound) {
		t.Errorf("project of another tenant: %v", err)
	}
	for _, table := range []string{"logs", "spans"} {
		if s.count(`SELECT count(*) FROM `+table+` WHERE organization_id = $1`, a.org) == 0 {
			t.Fatalf("no %s to look for", table)
		}
		var n int
		if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s without a tenant: %d rows (%v)", table, n, err)
		}
		err := database.WithTenantTx(s.ctx, s.pool, b.id, func(tx pgx.Tx) error {
			return tx.QueryRow(s.ctx, `SELECT count(*) FROM `+table+` WHERE organization_id = $1`, a.org).Scan(&n)
		})
		if err != nil || n != 0 {
			t.Errorf("%s of another tenant: %d rows (%v)", table, n, err)
		}
		for _, sql := range []string{"DELETE FROM " + table, "UPDATE " + table + " SET service = 'x'", "TRUNCATE " + table} {
			if _, err := s.pool.Exec(s.ctx, sql); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("%s: %v", sql, err)
			}
		}
		rows, err := s.admin.Query(s.ctx, `SELECT format('%I.%I', chunk_schema, chunk_name) FROM timescaledb_information.chunks WHERE hypertable_name = $1`, table)
		if err != nil {
			t.Fatal(err)
		}
		chunks, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(chunks) == 0 {
			t.Fatalf("chunks of %s: %v", table, err)
		}
		for _, chunk := range chunks {
			if !strings.HasPrefix(chunk, "vigia_"+strings.TrimSuffix(table, "s")+"_chunks.") {
				t.Errorf("%s is outside the private schema", chunk)
			}
			if _, err := s.pool.Exec(s.ctx, "SELECT * FROM "+chunk); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("%s read directly: %v", chunk, err)
			}
		}
	}
	err := s.worker.WriteLogs(s.ctx, ProcessLogsArgs{
		Origin:    Origin{OrganizationID: b.org, ProjectID: b.project, ReceivedAt: now},
		Resources: []Resource{{Service: "s", Attributes: json.RawMessage(`{}`)}},
		Records:   []LogRecord{{ID: uuid.NewString(), Time: now, Severity: 9, Resource: 3, Attributes: json.RawMessage(`{}`)}},
	})
	var cancelled *river.JobCancelError
	if !errors.As(err, &cancelled) {
		t.Errorf("a job that can never work must be cancelled: %v", err)
	}
	err = database.WithTenantTx(s.ctx, s.pool, b.id, func(tx pgx.Tx) error {
		_, err := tx.Exec(s.ctx, `INSERT INTO logs (time, id, organization_id, project_id, severity, service, body) VALUES (now(), gen_random_uuid(), $1, $2, 9, 's', 'b')`, a.org, a.project)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("wrote into another tenant: %v", err)
	}
	err = database.WithTenantTx(s.ctx, s.pool, a.id, func(tx pgx.Tx) error {
		_, err := tx.Exec(s.ctx, `SELECT erase_subject_logs_and_spans($1, $2, 'user.id', 'u', now() - interval '1 day', now())`, a.org, a.project)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "no running erasure request") {
		t.Errorf("erased without a request: %v", err)
	}
}

func testRetention(t *testing.T, s *stack, a tenantFixture) {
	before := s.count(`SELECT (SELECT count(*) FROM logs) + (SELECT count(*) FROM spans)`)
	for _, days := range []int{6, 9} {
		s.exec(`INSERT INTO logs (time, id, organization_id, project_id, severity, service, body) VALUES (now() - make_interval(days => $3), gen_random_uuid(), $1, $2, 9, 's', 'b')`, a.org, a.project, days)
		s.exec(`INSERT INTO spans (time, organization_id, project_id, trace_id, span_id, service, name, kind, status, duration_us)
			VALUES (now() - make_interval(days => $3), $1, $2, $4, $5, 's', 'n', 1, 0, 1)`, a.org, a.project, days, newID(16), newID(8))
	}
	w := RetentionWorker{Pool: s.pool}
	for range 2 {
		if err := w.Work(s.ctx, nil); err != nil {
			t.Fatal(err)
		}
		if n := s.count(`SELECT (SELECT count(*) FROM logs) + (SELECT count(*) FROM spans)`); n != before+2 {
			t.Errorf("%d rows left, want %d", n, before+2)
		}
	}
}

func testUnavailable(t *testing.T, s *stack, a tenantFixture) {
	req := logsRequest(s.log("while down"))
	timeout := 2 * time.Second
	if err := s.redis.Stop(s.ctx, &timeout); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, s.send(a.key, pathLogs, req), 503)
	closed, err := pgxpool.New(s.ctx, s.adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	creds, err := credentials.NewService(credentials.ServiceConfig{Pool: closed, Pepper: testPepper, Clock: s.clk})
	if err != nil {
		t.Fatal(err)
	}
	defer creds.Close(s.ctx)
	good := s.ingest.Auth
	s.ingest.Auth = creds
	defer func() { s.ingest.Auth = good }()
	wantStatus(t, s.send(a.key, pathLogs, req), 503) // and never 401: the client would drop its data
}
