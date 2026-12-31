//go:build integration

package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// sink stands for the ingest pipeline: it keeps what was sent and records the
// identifiers in the ledger, like the worker does.
type sink struct {
	mu     sync.Mutex
	events []metrics.NormalizedTelemetryEvent
	points []metrics.NormalizedMetricPoint
}

func (s *sink) IngestNormalizedMetricsTx(ctx context.Context, tx pgx.Tx, org, project, _, _ string, points []metrics.NormalizedMetricPoint) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range points {
		if _, err := tx.Exec(ctx, `INSERT INTO metric_event_ids (organization_id, project_id, event_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, org, project, p.EventID); err != nil {
			return 0, err
		}
	}
	s.points = append(s.points, points...)
	return len(points), nil
}

func (s *sink) IngestNormalizedEventsTx(ctx context.Context, tx pgx.Tx, org, project, _, _ string, events []metrics.NormalizedTelemetryEvent) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range events {
		if _, err := tx.Exec(ctx, `INSERT INTO telemetry_event_ids (organization_id, project_id, event_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, org, project, e.EventID); err != nil {
			return 0, err
		}
	}
	s.events = append(s.events, events...)
	return len(events), nil
}

func (s *sink) reset() { s.mu.Lock(); s.events, s.points = nil, nil; s.mu.Unlock() }

// titles counts how many different events, and how many in total, carry each title.
func (s *sink) titles() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	ids := map[string]string{}
	for _, e := range s.events {
		if ids[e.EventID] == "" {
			out[e.Title]++
		}
		ids[e.EventID] = e.Title
	}
	return out
}

type authz struct{ err error }

func (a authz) Authorize(context.Context, database.TenantID, organizations.Actor, organizations.Permission) (string, error) {
	return "owner", a.err
}

type env struct {
	*dbtest.DB
	org   dbtest.Org
	svc   *Service
	sink  *sink
	actor organizations.Actor
	port  uint16
	http  *httptest.Server
	serve http.HandlerFunc
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := dbtest.Start(t)
	e := &env{DB: db, org: db.SeedOrg(t, "acme"), sink: &sink{}}
	e.actor = organizations.Actor{UserID: e.org.Owner.String(), LastAuthAt: time.Now()}
	e.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.serve(w, r) }))
	t.Cleanup(e.http.Close)
	hu, _ := url.Parse(e.http.URL)
	httpPort, _ := strconv.Atoi(hu.Port())
	client, err := ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second, MaxResponseBytes: MaxHTTPResponseBytes,
		AllowedPorts: map[uint16]struct{}{uint16(httpPort): {}}}, ssrf.TestOptions{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	du, _ := url.Parse(db.AdminDSN)
	dbPort, _ := strconv.Atoi(du.Port())
	e.port = uint16(dbPort)
	e.svc, err = NewService(ServiceConfig{
		Pool: db.App, Authorizer: authz{}, Cipher: dbtest.Encrypter(t), Ingester: e.sink, HTTPClient: client,
		PGXDialer: ssrf.NewPGXDialerForTests(ssrf.PGXDialerOptions{MaxReadBytes: MaxDBReadBytes}, true), DisableDBTLSForTst: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(t, `CREATE SCHEMA ext`)
	db.Exec(t, `CREATE ROLE reader LOGIN PASSWORD 'reader_pass'`)
	db.Exec(t, `GRANT USAGE ON SCHEMA ext TO reader`)
	return e
}

func (e *env) dbConfig(table, cursor, tie string, limit int, columns ...string) map[string]any {
	return map[string]any{"engine": "postgres", "host": "127.0.0.1", "port": e.port, "database": "vigia", "username": "reader",
		"schema": "ext", "view": table, "columns": columns, "cursor_column": cursor, "tiebreaker_column": tie, "limit": limit}
}

func (e *env) create(t *testing.T, kind, output string, config map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(config)
	in := CreateInput{ProjectID: e.org.Project.String(), Name: "c-" + uuid.NewString()[:8], Kind: kind, OutputKind: output, Config: raw}
	if kind == KindDBReadOnly {
		in.Credentials = &CredentialsPayload{DBPass: "reader_pass"}
	}
	c, err := e.svc.Create(context.Background(), e.org.Tenant(), e.actor, in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Exec(t, `DELETE FROM collectors WHERE id = $1`, c.ID); e.sink.reset() })
	return c.ID
}

func (e *env) get(t *testing.T, id string) Collector {
	t.Helper()
	c, err := e.svc.Get(context.Background(), e.org.Tenant(), e.actor, id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// run executes the collector and requires the run itself to succeed.
func (e *env) run(t *testing.T, id string) Collector {
	t.Helper()
	if err := e.svc.ExecuteCollector(context.Background(), e.org.Tenant(), id); err != nil {
		t.Fatalf("run: %v", err)
	}
	c := e.get(t, id)
	if c.LastErrorCode != "" {
		t.Fatalf("run failed with %s", c.LastErrorCode)
	}
	return c
}

func (e *env) table(t *testing.T, ddl, name string) {
	t.Helper()
	e.Exec(t, "CREATE TABLE ext."+name+" "+ddl)
	e.Exec(t, "GRANT SELECT ON ext."+name+" TO reader")
}

func wantTitles(t *testing.T, s *sink, want ...string) {
	t.Helper()
	got := s.titles()
	for _, w := range want {
		if got[w] != 1 {
			t.Errorf("%q collected %d times, want 1", w, got[w])
		}
	}
	if len(got) != len(want) {
		t.Errorf("collected %d different titles, want %d: %v", len(got), len(want), got)
	}
}

// TestDBCollectorCursor covers CTO #108 and #109 for db_readonly.
func TestDBCollectorCursor(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)

	t.Run("more rows than the page size inside the overlap window", func(t *testing.T) {
		e.table(t, `(id bigint, at timestamptz, title text)`, "dense")
		e.Exec(t, `INSERT INTO ext.dense SELECT i, now() - interval '1 hour' + i * interval '10 ms', 'row ' || i FROM generate_series(1, 300) i`)
		cfg := e.dbConfig("dense", "at", "id", 50, "title")
		cfg["cursor_is_temporal"] = true
		id := e.create(t, KindDBReadOnly, OutputEvents, cfg)
		var last time.Time
		for range 7 {
			c := e.run(t, id)
			at, err := time.Parse(time.RFC3339Nano, c.CursorValue)
			if err != nil || at.Before(last) {
				t.Fatalf("cursor %q went back from %s (%v)", c.CursorValue, last, err)
			}
			last = at
		}
		if n := len(e.sink.titles()); n != 300 {
			t.Fatalf("collected %d of 300 rows", n)
		}
		if n := len(e.sink.events); n != 300 {
			t.Errorf("%d events sent for 300 rows: rows already stored must not use quota again", n)
		}
		// A row committed late, a few seconds behind the cursor.
		e.Exec(t, `INSERT INTO ext.dense SELECT 1000, at - interval '20 seconds', 'late' FROM ext.dense WHERE id = 300`)
		if c := e.run(t, id); c.CursorValue != last.Format(time.RFC3339Nano) {
			t.Errorf("cursor moved from %s to %s because of an older row", last, c.CursorValue)
		}
		if e.sink.titles()["late"] != 1 {
			t.Error("the late row was not collected")
		}
	})

	t.Run("the cursor uses the real type of the column", func(t *testing.T) {
		for _, c := range []struct{ typ, a, b, c string }{
			{"text", "'10'", "'123'", "'9'"},
			{"numeric", "9.5", "10.25", "100000000000000000000.5"},
			{"int4", "9", "10", "123"},
			{"smallint", "9", "10", "123"},
			{"double precision", "0.1", "9", "1e21"},
			{"timestamp", "'2026-01-01 10:00:00.123456'", "'2026-01-01 10:05:00'", "'2026-01-02 00:00'"},
			{"date", "'2026-01-01'", "'2026-01-02'", "'2026-01-03'"},
			{"uuid", "'00000000-0000-4000-8000-000000000001'", "'00000000-0000-4000-8000-00000000000a'", "'10000000-0000-4000-8000-000000000001'"},
			{"varchar(40)", "'2026-01-01T00:00:00Z'", "'2026-01-02T00:00:00Z'", "'x'"},
		} {
			t.Run(c.typ, func(t *testing.T) {
				e.Exec(t, `DROP TABLE IF EXISTS ext.typed`)
				collate := ""
				if c.typ == "text" || strings.HasPrefix(c.typ, "varchar") {
					collate = ` COLLATE "C"`
				}
				e.table(t, `(k `+c.typ+collate+`, title text)`, "typed")
				e.Exec(t, `INSERT INTO ext.typed VALUES (`+c.a+`, 'a'), (`+c.b+`, 'b')`)
				id := e.create(t, KindDBReadOnly, OutputEvents, e.dbConfig("typed", "k", "k", 1, "title"))
				e.run(t, id)
				e.run(t, id)
				e.Exec(t, `INSERT INTO ext.typed VALUES (`+c.c+`, 'c')`)
				e.run(t, id)
				wantTitles(t, e.sink, "a", "b", "c")
			})
		}
	})

	t.Run("a row dated in the future does not block the ones after it", func(t *testing.T) {
		e.table(t, `(id bigint, at timestamptz, title text)`, "future")
		e.Exec(t, `INSERT INTO ext.future VALUES (1, now() - interval '1 minute', 'ok'), (2, now() + interval '10 years', 'bad clock')`)
		id := e.create(t, KindDBReadOnly, OutputEvents, e.dbConfig("future", "at", "id", 50, "title"))
		e.run(t, id)
		e.Exec(t, `INSERT INTO ext.future VALUES (3, now(), 'next')`)
		e.run(t, id)
		wantTitles(t, e.sink, "ok", "next")
	})

	t.Run("changing the table or the cursor column starts from the beginning", func(t *testing.T) {
		e.table(t, `(id bigint, other bigint, title text)`, "first")
		e.table(t, `(id bigint, other bigint, title text)`, "second")
		e.Exec(t, `INSERT INTO ext.first VALUES (1, 1, 'first 1'), (900, 2, 'first 900')`)
		e.Exec(t, `INSERT INTO ext.second VALUES (1, 1, 'second 1'), (900, 2, 'second 900')`)
		id := e.create(t, KindDBReadOnly, OutputEvents, e.dbConfig("first", "id", "id", 50, "title"))
		e.run(t, id)
		update := func(cfg map[string]any) Collector {
			t.Helper()
			raw, _ := json.Marshal(cfg)
			c, err := e.svc.Update(ctx, e.org.Tenant(), e.actor, id, UpdateInput{Config: raw})
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		if c := update(e.dbConfig("first", "id", "id", 10, "title")); c.CursorValue != "900" {
			t.Errorf("changing only the page size lost the cursor: %q", c.CursorValue)
		}
		if c := update(e.dbConfig("second", "id", "id", 10, "title")); c.CursorValue != "" || c.CursorTiebreaker != "" || c.CursorUpdatedAt != nil {
			t.Errorf("cursor kept after changing the table: %+v", c)
		}
		e.run(t, id)
		wantTitles(t, e.sink, "first 1", "first 900", "second 1", "second 900")
		if c := update(e.dbConfig("second", "other", "id", 10, "title")); c.CursorValue != "" {
			t.Errorf("cursor kept after changing its column: %q", c.CursorValue)
		}
	})

	t.Run("privileges are checked on every run, including column grants", func(t *testing.T) {
		e.table(t, `(id bigint, title text)`, "guarded")
		e.Exec(t, `INSERT INTO ext.guarded VALUES (1, 'x')`)
		id := e.create(t, KindDBReadOnly, OutputEvents, e.dbConfig("guarded", "id", "id", 50, "title"))
		e.run(t, id)
		for _, grant := range []string{"UPDATE (title)", "INSERT (id)", "DELETE"} {
			e.Exec(t, `GRANT `+grant+` ON ext.guarded TO reader`)
			if err := e.svc.ExecuteCollector(ctx, e.org.Tenant(), id); err != nil {
				t.Fatal(err)
			}
			if c := e.get(t, id); c.LastErrorCode != "PRIVILEGE_ERROR" {
				t.Errorf("%s: last error %q, want PRIVILEGE_ERROR", grant, c.LastErrorCode)
			}
			e.Exec(t, `REVOKE ALL ON ext.guarded FROM reader`)
			e.Exec(t, `GRANT SELECT ON ext.guarded TO reader`)
			e.run(t, id)
		}
	})

	t.Run("values and dates of metrics", func(t *testing.T) {
		at := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Microsecond)
		for _, c := range []struct{ typ, value string }{
			{"int4", "42"}, {"smallint", "42"}, {"bigint", "42"}, {"numeric", "42.0"}, {"real", "42"}, {"double precision", "42"},
		} {
			e.Exec(t, `DROP TABLE IF EXISTS ext.points`)
			e.table(t, `(at timestamptz, name text, value `+c.typ+`)`, "points")
			e.Exec(t, `INSERT INTO ext.points VALUES ($1, 'cpu', `+c.value+`)`, at)
			id := e.create(t, KindDBReadOnly, OutputMetrics, e.dbConfig("points", "at", "name", 50, "name", "value"))
			e.sink.reset()
			e.run(t, id)
			if len(e.sink.points) != 1 || e.sink.points[0].Value != 42 {
				t.Errorf("%s: points %+v, want one with 42", c.typ, e.sink.points)
			} else if !e.sink.points[0].OccurredAt.Equal(at) {
				t.Errorf("%s: occurred at %s, want %s", c.typ, e.sink.points[0].OccurredAt, at)
			}
		}
	})

	t.Run("occurred_at mapped from its own column", func(t *testing.T) {
		at := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Microsecond)
		e.table(t, `(id bigint, happened timestamptz, title text)`, "dated")
		e.Exec(t, `INSERT INTO ext.dated VALUES (1, $1, 'dated')`, at)
		cfg := e.dbConfig("dated", "id", "id", 50, "title", "happened")
		cfg["column_mapping"] = map[string]string{"occurred_at": "happened"}
		e.run(t, e.create(t, KindDBReadOnly, OutputEvents, cfg))
		if len(e.sink.events) != 1 || !e.sink.events[0].OccurredAt.Equal(at) {
			t.Errorf("events %+v, want one at %s", e.sink.events, at)
		}
	})
}

// TestHTTPCollectorCursor covers CTO #108 and #109 for http_get_json.
func TestHTTPCollectorCursor(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	config := func(cursor, tie string) map[string]any {
		cfg := map[string]any{"url": e.http.URL + "/items", "items_path": "$.items[*]", "cursor_query_param": "since",
			"mapping": map[string]string{"title": "$.title", "occurred_at": "$.when"}}
		if cursor != "" {
			cfg["cursor_field"] = cursor
		}
		if tie != "" {
			cfg["tiebreaker_field"] = tie
		}
		return cfg
	}
	reply := func(body string) {
		e.serve = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
	}

	t.Run("numbers are compared as numbers", func(t *testing.T) {
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.id", "$.id"))
		reply(`{"items":[{"id":10,"title":"ten"},{"id":9,"title":"nine"}]}`)
		if c := e.run(t, id); c.CursorValue != "10" {
			t.Errorf("cursor %q, want 10", c.CursorValue)
		}
		reply(`{"items":[{"id":12345678901234567,"title":"big"},{"id":11,"title":"eleven"}]}`)
		if c := e.run(t, id); c.CursorValue != "12345678901234567" {
			t.Errorf("cursor %q, want 12345678901234567", c.CursorValue)
		}
		reply(`{"items":[{"id":9,"title":"nine"}]}`)
		if c := e.run(t, id); c.CursorValue != "12345678901234567" {
			t.Errorf("cursor went back to %q", c.CursorValue)
		}
		wantTitles(t, e.sink, "nine", "ten", "eleven", "big")
	})

	t.Run("items without a stable identity are refused", func(t *testing.T) {
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.id", ""))
		reply(`{"items":[{"id":1,"title":"one"},{"title":"no id"}]}`)
		e.run(t, id)
		reply(`{"items":[{"title":"another"},{"id":2,"title":"two"},{"id":2,"title":"same id"}]}`)
		e.run(t, id)
		wantTitles(t, e.sink, "one", "two")

		raw, _ := json.Marshal(config("", ""))
		if _, err := e.svc.Create(ctx, e.org.Tenant(), e.actor, CreateInput{ProjectID: e.org.Project.String(), Name: "x", Kind: KindHTTPGetJSON, Config: raw}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("a collector that could never identify an item was accepted: %v", err)
		}
	})

	t.Run("a page with no usable item is a failure, not a success", func(t *testing.T) {
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.missing", ""))
		reply(`{"items":[{"id":1,"title":"one"}]}`)
		if err := e.svc.ExecuteCollector(ctx, e.org.Tenant(), id); err != nil {
			t.Fatal(err)
		}
		if c := e.get(t, id); c.LastErrorCode != "ITEMS_REJECTED" || c.ConsecutiveFailures != 1 {
			t.Errorf("last error %q, failures %d", c.LastErrorCode, c.ConsecutiveFailures)
		}
	})

	t.Run("the date of the item is kept", func(t *testing.T) {
		at := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.id", ""))
		reply(`{"items":[{"id":1,"title":"dated","when":"` + at.Format(time.RFC3339) + `"}]}`)
		e.run(t, id)
		if len(e.sink.events) != 1 || !e.sink.events[0].OccurredAt.Equal(at) {
			t.Errorf("events %+v, want one at %s", e.sink.events, at)
		}
	})

	t.Run("changing the URL during a run discards the old cursor", func(t *testing.T) {
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.id", ""))
		started, release := make(chan struct{}), make(chan struct{})
		e.serve = func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			<-release
			_, _ = w.Write([]byte(`{"items":[{"id":500,"title":"old source"}]}`))
		}
		done := make(chan error, 1)
		go func() { done <- e.svc.ExecuteCollector(ctx, e.org.Tenant(), id) }()
		<-started
		cfg := config("$.id", "")
		cfg["url"] = e.http.URL + "/other"
		raw, _ := json.Marshal(cfg)
		if _, err := e.svc.Update(ctx, e.org.Tenant(), e.actor, id, UpdateInput{Config: raw}); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if c := e.get(t, id); c.CursorValue != "" {
			t.Errorf("the cursor of the old URL (%q) was stored for the new one", c.CursorValue)
		}
	})

	t.Run("a busy organization postpones the run", func(t *testing.T) {
		id := e.create(t, KindHTTPGetJSON, OutputEvents, config("$.id", ""))
		reply(`{"items":[{"id":1,"title":"postponed"}]}`)
		e.svc.rdb = dbtest.StartRedis(t)
		defer func() { e.svc.rdb = nil }()
		var release []func()
		for range MaxConcurrentPerOrg {
			free, ok := e.svc.acquireOrgConcurrencySlot(ctx, e.org.ID.String())
			if !ok {
				t.Fatal("no slot")
			}
			release = append(release, free)
		}
		worker := NewRunCollectorWorker(e.svc)
		job := &river.Job[RunCollectorArgs]{Args: RunCollectorArgs{OrganizationID: e.org.ID.String(), CollectorID: id}}
		var snooze *river.JobSnoozeError
		if err := worker.Work(ctx, job); !errors.As(err, &snooze) {
			t.Errorf("busy: got %v, want the job to be postponed", err)
		}
		if _, err := e.svc.TestCollector(ctx, e.org.Tenant(), e.actor, id); !errors.Is(err, ErrBusy) {
			t.Errorf("a test beyond the limit of runs: got %v, want ErrBusy", err)
		}
		for _, free := range release {
			free()
		}
		if err := worker.Work(ctx, job); err != nil {
			t.Fatal(err)
		}
		wantTitles(t, e.sink, "postponed")
	})

	t.Run("an authorization failure is not always a refusal", func(t *testing.T) {
		defer func() { e.svc.authz = authz{} }()
		for _, c := range []struct{ in, want error }{
			{organizations.ErrForbidden, ErrForbidden},
			{organizations.ErrNotFound, ErrNotFound},
			{organizations.ErrMFASetupRequired, ErrMFARequired},
			{errors.New("database is down"), ErrServiceUnavailable},
		} {
			e.svc.authz = authz{err: c.in}
			if err := e.svc.Delete(ctx, e.org.Tenant(), e.actor, uuid.NewString()); !errors.Is(err, c.want) {
				t.Errorf("delete with %v: got %v, want %v", c.in, err, c.want)
			}
			if _, err := e.svc.Get(ctx, e.org.Tenant(), e.actor, uuid.NewString()); !errors.Is(err, c.want) {
				t.Errorf("get with %v: got %v, want %v", c.in, err, c.want)
			}
		}
	})

	t.Run("changing a target needs a recent authentication", func(t *testing.T) {
		raw, _ := json.Marshal(config("$.id", ""))
		_, err := e.svc.Create(ctx, e.org.Tenant(), organizations.Actor{UserID: e.org.Owner.String()},
			CreateInput{ProjectID: e.org.Project.String(), Name: "x", Kind: KindHTTPGetJSON, Config: raw})
		if !errors.Is(err, ErrReauthRequired) {
			t.Errorf("unknown authentication time: got %v, want ErrReauthRequired", err)
		}
	})
}
