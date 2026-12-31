//go:build integration

package monitors

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/migrations"
)

type limitAt struct{ max int }

func (l limitAt) MonitorLimitReachedTx(ctx context.Context, tx pgx.Tx, org pgtype.UUID) (bool, error) {
	n, err := sqlcgen.New(tx).CountMonitorsByOrg(ctx, org)
	return int(n) >= l.max, err
}

type queue struct {
	mu     sync.Mutex
	checks []CheckArgs
}

func (q *queue) EnqueueChecksTx(_ context.Context, _ pgx.Tx, checks []CheckArgs) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.checks = append(q.checks, checks...)
	return nil
}

func (q *queue) take() []CheckArgs {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.checks
	q.checks = nil
	return out
}

// fakeIncidents stands in for the incidents module of Phase 4.
type fakeIncidents struct {
	log         []string
	last        OpenInput
	maintenance bool
	err         error
}

func (f *fakeIncidents) Open(_ context.Context, _ pgx.Tx, in OpenInput) (Publish, error) {
	f.log, f.last = append(f.log, "open "+in.DedupKey), in
	return nil, f.err
}

func (f *fakeIncidents) StillDown(context.Context, pgx.Tx, uuid.UUID, string, time.Time) (Publish, error) {
	return nil, f.err
}

func (f *fakeIncidents) Recover(_ context.Context, _ pgx.Tx, _ uuid.UUID, key string, _ time.Time) (Publish, error) {
	f.log = append(f.log, "recover "+key)
	return nil, f.err
}

func (f *fakeIncidents) Close(_ context.Context, _ pgx.Tx, _, id uuid.UUID, _ string, _ time.Time) error {
	f.log = append(f.log, "close monitor:"+id.String())
	return f.err
}

func (f *fakeIncidents) InMaintenance(context.Context, pgx.Tx, Scope, time.Time) (bool, error) {
	return f.maintenance, nil
}

func TestMonitorsIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := testcontainers.Run(ctx, "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER": "vigia_admin", "POSTGRES_PASSWORD": "test_admin", "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off", "NO_TS_TUNE": "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
			wait.ForListeningPort("5432/tcp")))
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "5432/tcp")
	dsn := func(user, pass string) string {
		return "postgres://" + user + ":" + pass + "@" + host + ":" + port.Port() + "/vigia?sslmode=disable"
	}
	adminDSN := dsn("vigia_admin", "test_admin")
	if err := errors.Join(database.EnsureRoles(ctx, adminDSN, "test_app"), database.Migrate(ctx, adminDSN, migrations.FS, "up")); err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	pool, err := database.NewPool(ctx, dsn("vigia_app", "test_app"), database.PoolOptions{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		if err := admin.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}

	type tenant struct {
		id      database.TenantID
		org     string
		project string
		env     string
		owner   organizations.Actor
		viewer  organizations.Actor
	}
	seed := func(slug string, publicID int) tenant {
		org, project, env := uuid.NewString(), uuid.NewString(), uuid.NewString()
		id, err := database.ParseTenantID(org)
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO organizations (id, name, slug, status) VALUES ($1, $2, $2, 'active')`, org, slug)
		exec(`INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, $3, 'P', 'p', 'go', 'active')`, project, org, publicID)
		exec(`INSERT INTO environments (id, organization_id, project_id, name) VALUES ($1, $2, $3, 'production')`, env, org, project)
		actor := func(role string) organizations.Actor {
			user := uuid.NewString()
			exec(`INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, $2, 'U', 'x', 'active', now())`, user, role+"@"+slug+".test")
			exec(`INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, $4, 'active')`, uuid.New(), org, user, role)
			return organizations.Actor{UserID: user, MFAEnabled: true, LastAuthAt: time.Now()}
		}
		return tenant{id, org, project, env, actor("owner"), actor("viewer")}
	}
	a, b := seed("alfa", 71), seed("beta", 72)

	clk := clock.NewFake(time.Now().UTC().Truncate(time.Second))
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	q, inc := &queue{}, &fakeIncidents{}
	svc, err := NewService(ServiceConfig{Pool: pool, Authorizer: orgs, Limiter: limitAt{3}, Enqueuer: q, Incidents: inc, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	up := true
	checker := NewChecker(pool, &Prober{}, inc, clk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	checker.probe = func(context.Context, Target) (Outcome, error) {
		if up {
			return Outcome{Up: true, HTTPStatus: 200, Latency: 40 * time.Millisecond, Attempts: 1}, nil
		}
		return Outcome{Latency: time.Second, ErrorCode: ssrf.CodeTimeout, Attempts: 2}, nil
	}
	scheduler := Scheduler{Pool: pool, Enqueuer: q, Clock: clk}
	settings := func(name string) Settings {
		s := DefaultSettings()
		s.Name, s.URL = name, "https://example.com/health?token=hunter2"
		return s
	}
	mon, err := svc.Create(ctx, a.id, a.owner, a.project, func() Settings { s := settings("Site"); s.EnvironmentID = a.env; return s }())
	if err != nil {
		t.Fatal(err)
	}
	id := mon.ID.String()
	get := func() sqlcgen.Monitor {
		t.Helper()
		m, err := svc.Get(ctx, a.id, a.owner, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	check := func(ok bool) CheckArgs {
		t.Helper()
		clk.Advance(time.Minute)
		up = ok
		args := CheckArgs{OrganizationID: a.org, MonitorID: id, ScheduledAt: clk.Now()}
		if err := checker.Run(ctx, args); err != nil {
			t.Fatal(err)
		}
		return args
	}

	t.Run("permissions, limit and other tenants", func(t *testing.T) {
		if _, err := svc.Create(ctx, a.id, a.viewer, a.project, settings("x")); !errors.Is(err, ErrForbidden) {
			t.Fatalf("viewer created a monitor: %v", err)
		}
		if list, err := svc.List(ctx, a.id, a.viewer, a.project); err != nil || len(list) != 1 {
			t.Fatalf("viewer list: %d, %v", len(list), err)
		}
		other := settings("x")
		other.EnvironmentID = b.env
		if _, err := svc.Create(ctx, a.id, a.owner, a.project, other); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("environment of another tenant accepted: %v", err)
		}
		if _, err := svc.Create(ctx, a.id, a.owner, b.project, settings("x")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("project of another tenant accepted: %v", err)
		}
		for name, call := range map[string]func() error{
			"get":    func() error { _, err := svc.Get(ctx, b.id, b.owner, id); return err },
			"update": func() error { _, err := svc.Update(ctx, b.id, b.owner, id, func(*Settings) {}); return err },
			"delete": func() error { return svc.Delete(ctx, b.id, b.owner, id) },
			"test":   func() error { _, err := svc.Test(ctx, b.id, b.owner, id); return err },
			"results": func() error {
				_, _, err := svc.Results(ctx, b.id, b.owner, id, clk.Now().Add(-time.Hour), clk.Now(), 10)
				return err
			},
			"uptime": func() error {
				_, err := svc.Uptime(ctx, b.id, b.owner, id, clk.Now().Add(-time.Hour), clk.Now(), "")
				return err
			},
			"as A": func() error { _, err := svc.Get(ctx, a.id, b.owner, id); return err },
		} {
			if err := call(); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s from another tenant: %v, want ErrNotFound", name, err)
			}
		}
		for range 2 {
			extra, err := svc.Create(ctx, a.id, a.owner, a.project, settings("extra"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = svc.Delete(ctx, a.id, a.owner, extra.ID.String()) }()
		}
		if _, err := svc.Create(ctx, a.id, a.owner, a.project, settings("x")); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("over the limit: %v", err)
		}
		if n := count(`SELECT count(*) FROM audit_logs WHERE changes::text LIKE '%hunter2%'`); n != 0 {
			t.Fatal("the audit log has the query string of the URL")
		}
	})

	t.Run("each due monitor is scheduled once", func(t *testing.T) {
		q.take()
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if _, err := scheduler.Run(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if got := q.take(); len(got) != 1 || got[0].MonitorID != id || got[0].OrganizationID != a.org {
			t.Fatalf("scheduled %+v, want the one monitor once", got)
		}
		exec(`UPDATE monitors SET next_check_at = now() - interval '3 hours'`)
		if n, err := scheduler.Run(ctx); err != nil || n != 1 {
			t.Fatalf("after an outage: %d, %v; missed checks must not pile up", n, err)
		}
		if n := count(`SELECT count(*) FROM monitors WHERE next_check_at BETWEEN now() AND now() + interval '61 seconds'`); n != 1 {
			t.Fatal("next check is not one interval away")
		}
		for _, stop := range []string{
			`UPDATE monitors SET enabled = false, next_check_at = now()`,
			`UPDATE projects SET status = 'deleting', deleted_at = now()`,
			`UPDATE organizations SET status = 'pending_deletion', purge_after = now() + interval '14 days'`,
		} {
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, e1 := tx.Exec(ctx, `UPDATE monitors SET next_check_at = now() - interval '1 minute'`)
			_, e2 := tx.Exec(ctx, stop)
			var n int
			e3 := tx.QueryRow(ctx, `SELECT count(*) FROM claim_due_monitors(10)`).Scan(&n)
			_ = tx.Rollback(ctx)
			if err := errors.Join(e1, e2, e3); err != nil || n != 0 {
				t.Errorf("%s: %d scheduled, err %v", stop, n, err)
			}
		}
	})

	t.Run("failure and recovery open and close one incident", func(t *testing.T) {
		inc.log = nil
		check(true)
		check(false)
		check(false)
		if m := get(); m.State != StateUp || len(inc.log) != 0 {
			t.Fatalf("down after 2 of 3 failures: %s %v", m.State, inc.log)
		}
		last := check(false)
		if err := checker.Run(ctx, last); err != nil { // the same job again
			t.Fatal(err)
		}
		check(false)
		m := get()
		if m.State != StateDown || !m.StateChangedAt.Time.Equal(last.ScheduledAt) {
			t.Fatalf("state %s since %v, want down since %v", m.State, m.StateChangedAt.Time, last.ScheduledAt)
		}
		if n := count(`SELECT count(*) FROM monitor_check_results WHERE checked_at = $1`, last.ScheduledAt); n != 1 {
			t.Fatalf("job run twice wrote %d rows", n)
		}
		if inc.last.Severity != "critical" || inc.last.SourceType != "monitor" || inc.last.EnvironmentID == nil || inc.last.EnvironmentID.String() != a.env {
			t.Fatalf("incident input %+v", inc.last)
		}
		check(true)
		check(true)
		check(true)
		if want := "open monitor:" + id + "|recover monitor:" + id; strings.Join(inc.log, "|") != want || get().State != StateUp {
			t.Fatalf("incidents %v, state %s", inc.log, get().State)
		}
	})

	t.Run("nothing is saved when the incident fails", func(t *testing.T) {
		check(false)
		check(false)
		before := count(`SELECT count(*) FROM monitor_check_results`)
		inc.err = errors.New("incidents unavailable")
		up = false
		clk.Advance(time.Minute)
		err := checker.Run(ctx, CheckArgs{OrganizationID: a.org, MonitorID: id, ScheduledAt: clk.Now()})
		inc.err = nil
		if err == nil || get().State != StateUp || count(`SELECT count(*) FROM monitor_check_results`) != before {
			t.Fatalf("err %v, state %s: the job must fail as a whole and be retried", err, get().State)
		}
		check(true)
	})

	t.Run("maintenance, manual, stale and disabled checks do not count", func(t *testing.T) {
		inc.log = nil
		rows := func() int { return count(`SELECT count(*) FROM monitor_check_results`) }
		inc.maintenance = true
		for range 4 {
			check(false)
		}
		inc.maintenance = false
		q.take()
		for range 4 {
			clk.Advance(manualWindow)
			if _, err := svc.Test(ctx, a.id, a.owner, id); err != nil {
				t.Fatal(err)
			}
		}
		up = false
		for _, args := range q.take() {
			if err := checker.Run(ctx, args); err != nil {
				t.Fatal(err)
			}
		}
		if m := get(); m.State != StateUp || m.ConsecutiveFailures != 0 || len(inc.log) != 0 {
			t.Fatalf("state %s, failures %d, incidents %v", m.State, m.ConsecutiveFailures, inc.log)
		}
		if n := count(`SELECT count(*) FROM monitor_check_results WHERE manual`); n != 4 {
			t.Fatalf("%d manual results, want 4", n)
		}
		n := rows()
		if err := checker.Run(ctx, CheckArgs{OrganizationID: a.org, MonitorID: id, ScheduledAt: clk.Now().Add(-10 * time.Minute)}); err != nil || rows() != n {
			t.Fatalf("a stale check was made (err %v)", err)
		}
		// The organization in the job is the tenant: another one finds nothing.
		if err := checker.Run(ctx, CheckArgs{OrganizationID: b.org, MonitorID: id, ScheduledAt: clk.Now()}); err != nil || rows() != n {
			t.Fatalf("a job of another tenant wrote a result (err %v)", err)
		}
	})

	t.Run("uptime by day in the asked time zone", func(t *testing.T) {
		exec(`DELETE FROM monitor_check_results`)
		// 23:30 UTC is already the next day in Luanda (UTC+1).
		day := clk.Now().Truncate(24 * time.Hour)
		add := func(at time.Time, status string, maintenance, manual bool) {
			exec(`INSERT INTO monitor_check_results (checked_at, organization_id, project_id, monitor_id, status, latency_ms, attempts, maintenance, manual)
				VALUES ($1, $2, $3, $4, $5, 100, 1, $6, $7)`, at, a.org, a.project, id, status, maintenance, manual)
		}
		for i := range 3 {
			add(day.Add(-6*time.Hour+time.Duration(i)*time.Minute), "up", false, false)
		}
		add(day.Add(-5*time.Hour), "down", false, false)
		add(day.Add(-30*time.Minute), "up", false, false)
		add(day.Add(-4*time.Hour), "down", true, false)
		add(day.Add(-3*time.Hour), "down", false, true)
		from, to := day.Add(-24*time.Hour), day
		u, err := svc.Uptime(ctx, a.id, a.viewer, id, from, to, "Africa/Luanda")
		if err != nil {
			t.Fatal(err)
		}
		if u.Checks != 5 || u.UpChecks != 4 || len(u.Days) != 2 || u.Days[0].Checks != 4 || u.Days[1].Checks != 1 ||
			!u.Days[1].Day.Time.Equal(day.Add(-time.Hour)) {
			t.Fatalf("got %+v", u)
		}
		if u, err = svc.Uptime(ctx, a.id, a.viewer, id, from, to, ""); err != nil || len(u.Days) != 1 || u.Timezone != "UTC" {
			t.Fatalf("UTC: %+v, %v", u, err)
		}
		for _, tz := range []string{"Local", "Mars/Olympus", "'; DROP TABLE monitors; --"} {
			if _, err := svc.Uptime(ctx, a.id, a.viewer, id, from, to, tz); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("timezone %q: %v", tz, err)
			}
		}
		if _, err := svc.Uptime(ctx, a.id, a.viewer, id, from.Add(-MaxRange), to, ""); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("range over 31 days: %v", err)
		}
		list, more, err := svc.Results(ctx, a.id, a.viewer, id, from, to, 2)
		if err != nil || !more || len(list) != 2 || !list[0].CheckedAt.Time.After(list[1].CheckedAt.Time) {
			t.Fatalf("results: %d, more %v, err %v", len(list), more, err)
		}
	})

	t.Run("a new URL, turning off and deleting close the incident", func(t *testing.T) {
		goDown := func() {
			inc.log = nil
			for range 3 {
				check(false)
			}
			if get().State != StateDown {
				t.Fatal("not down")
			}
		}
		goDown()
		if m, err := svc.Update(ctx, a.id, a.owner, id, func(s *Settings) { s.Name = "Renamed" }); err != nil || m.State != StateDown {
			t.Fatalf("a rename changed the state: %v %v", m.State, err)
		}
		if m, err := svc.Update(ctx, a.id, a.owner, id, func(s *Settings) { s.URL = "https://example.org/" }); err != nil || m.State != StatePending || len(inc.log) != 2 {
			t.Fatalf("new URL: %v %v %v", m.State, inc.log, err)
		}
		goDown()
		if m, err := svc.Update(ctx, a.id, a.owner, id, func(s *Settings) { s.Enabled = false }); err != nil || m.State != StatePending || len(inc.log) != 2 {
			t.Fatalf("turned off: %v %v %v", m.State, inc.log, err)
		}
		n := count(`SELECT count(*) FROM monitor_check_results`)
		check(false)
		if count(`SELECT count(*) FROM monitor_check_results`) != n {
			t.Fatal("a disabled monitor was checked")
		}
		if _, err := svc.Update(ctx, a.id, a.owner, id, func(s *Settings) { s.Enabled = true }); err != nil {
			t.Fatal(err)
		}
		goDown()
		if err := svc.Delete(ctx, a.id, a.owner, id); err != nil || len(inc.log) != 2 {
			t.Fatalf("delete: %v %v", inc.log, err)
		}
		if n := count(`SELECT count(*) FROM monitor_check_results`); n != 0 {
			t.Fatalf("%d results left after the delete", n)
		}
	})

	t.Run("HTTP", func(t *testing.T) {
		h := NewHandler(svc, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		as := func(user, body string) (*httptest.ResponseRecorder, *http.Request) {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			if user != "" {
				r = r.WithContext(identity.WithActiveSession(ctx, identity.ActiveSession{ID: uuid.NewString(), UserID: user}))
			}
			return httptest.NewRecorder(), r
		}
		create := func(user, body string) *httptest.ResponseRecorder {
			w, r := as(user, body)
			h.CreateProjectMonitor(w, r, b.org, b.project, api.CreateProjectMonitorParams{})
			return w
		}
		for body, want := range map[string]int{
			`{"name":"x","url":"http://10.0.0.1/"}`:                        http.StatusBadRequest,
			`{"name":"x","url":"https://example.com","retries":99999999}`:  http.StatusBadRequest,
			`{"name":"x","url":"https://example.com","organizationId":""}`: http.StatusBadRequest,
		} {
			if w := create(b.owner.UserID, body); w.Code != want {
				t.Errorf("%s: %d %s", body, w.Code, w.Body)
			}
		}
		if w := create("", `{}`); w.Code != http.StatusUnauthorized {
			t.Errorf("no session: %d", w.Code)
		}
		w := create(b.owner.UserID, `{"name":"API","url":"https://example.com","expectedStatuses":[200,204],"severity":"warning"}`)
		var m api.MonitorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if m.IntervalSeconds != 60 || len(m.ExpectedStatuses) != 2 || m.Severity != "warning" || m.State != StatePending || m.LastCheckedAt != nil {
			t.Fatalf("got %+v", m)
		}
		w, r := as(b.owner.UserID, `{"enabled":false,"expectedStatuses":[]}`)
		h.UpdateMonitor(w, r, b.org, m.Id, api.UpdateMonitorParams{})
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || w.Code != http.StatusOK || m.Enabled || len(m.ExpectedStatuses) != 0 || m.Severity != "warning" {
			t.Fatalf("patch: %d %+v", w.Code, m)
		}
		w, r = as(b.owner.UserID, ``)
		h.GetMonitorUptime(w, r, b.org, m.Id, api.GetMonitorUptimeParams{From: clk.Now().Add(-time.Hour), To: clk.Now()})
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "uptimePercent") {
			t.Fatalf("uptime without checks: %d %s", w.Code, w.Body)
		}
	})

	t.Run("isolation in the database and retention", func(t *testing.T) {
		var bMonitor string
		if err := admin.QueryRow(ctx, `SELECT id FROM monitors WHERE organization_id = $1`, b.org).Scan(&bMonitor); err != nil {
			t.Fatal(err)
		}
		for _, age := range []string{"1 hour", "40 days"} {
			exec(`INSERT INTO monitor_check_results (checked_at, organization_id, project_id, monitor_id, status, latency_ms, attempts)
				VALUES (now() - $1::interval, $2, $3, $4, 'up', 1, 1)`, age, b.org, b.project, bMonitor)
		}
		err := database.WithTenantTx(ctx, pool, a.id, func(tx pgx.Tx) error {
			for _, table := range []string{"monitors", "monitor_check_results", "dashboards"} {
				var n int
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE organization_id = $1", b.org).Scan(&n); err != nil || n != 0 {
					t.Errorf("tenant A sees %d rows of B in %s (err %v)", n, table, err)
				}
			}
			_, err := tx.Exec(ctx, `INSERT INTO monitor_check_results (checked_at, organization_id, project_id, monitor_id, status, latency_ms, attempts)
				VALUES (now(), $1, $2, $3, 'up', 1, 1)`, b.org, b.project, bMonitor)
			return err
		})
		if err == nil {
			t.Error("tenant A wrote a result of B")
		}
		var chunk string
		if err := admin.QueryRow(ctx, `SELECT format('%I.%I', chunk_schema, chunk_name) FROM timescaledb_information.chunks
			WHERE hypertable_name = 'monitor_check_results' LIMIT 1`).Scan(&chunk); err != nil || !strings.HasPrefix(chunk, "vigia_monitor_chunks.") {
			t.Fatalf("chunk %q, err %v", chunk, err)
		}
		if _, err := pool.Exec(ctx, "SELECT * FROM "+chunk); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("chunk read directly: %v, want permission denied", err)
		}
		if n, err := sqlcgen.New(pool).DropOldMonitorChunks(ctx); err != nil || n < 1 {
			t.Fatalf("retention dropped %d chunks, err %v", n, err)
		}
		if n := count(`SELECT count(*) FROM monitor_check_results`); n != 1 {
			t.Fatalf("%d results left, want the recent one", n)
		}
	})
}
