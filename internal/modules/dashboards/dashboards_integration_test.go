//go:build integration

package dashboards

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

func TestDashboardsIntegration(t *testing.T) {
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
	pool, err := database.NewPool(ctx, dsn("vigia_app", "test_app"), database.PoolOptions{MaxConns: 5})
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
	orgA, orgB, projB := uuid.NewString(), uuid.NewString(), uuid.NewString()
	owner, viewer, other := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'A', 'a-org', 'active'), ($2, 'B', 'b-org', 'active')`, orgA, orgB)
	exec(`INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 81, 'P', 'p', 'go', 'active')`, projB, orgB)
	for user, m := range map[string][2]string{owner: {orgA, "member"}, viewer: {orgA, "viewer"}, other: {orgB, "owner"}} {
		exec(`INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, $2, 'U', 'x', 'active', now())`, user, user+"@x.test")
		exec(`INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, $4, 'active')`, uuid.New(), m[0], user, m[1])
	}
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: pool, Clock: clock.System{}})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(NewService(pool, orgs, clock.System{}), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	call := func(user, body string, fn func(http.ResponseWriter, *http.Request)) (int, api.DashboardResponse) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(identity.WithActiveSession(ctx, identity.ActiveSession{ID: uuid.NewString(), UserID: user}))
		w := httptest.NewRecorder()
		fn(w, r)
		var d api.DashboardResponse
		_ = json.Unmarshal(w.Body.Bytes(), &d)
		return w.Code, d
	}
	create := func(user, org, body string) (int, api.DashboardResponse) {
		return call(user, body, func(w http.ResponseWriter, r *http.Request) {
			h.CreateDashboard(w, r, org, api.CreateDashboardParams{})
		})
	}
	config := `{"schemaVersion":1,"timeRange":"24h","widgets":[{"id":"a","title":"Errors","type":"bar","source":"errors","layout":{"x":0,"y":0,"w":6,"h":4}}]}`

	code, d := create(owner, orgA, `{"name":" Main ","config":`+config+`}`)
	if code != http.StatusCreated || d.Name != "Main" || d.Revision != 1 || len(d.Config.Widgets) != 1 || d.Config.Widgets[0].Layout.W != 6 {
		t.Fatalf("create: %d %+v", code, d)
	}
	get := func(user, org string) int {
		code, _ := call(user, "", func(w http.ResponseWriter, r *http.Request) { h.GetDashboard(w, r, org, d.Id) })
		return code
	}
	put := func(user, org, body string) (int, api.DashboardResponse) {
		return call(user, body, func(w http.ResponseWriter, r *http.Request) {
			h.UpdateDashboard(w, r, org, d.Id, api.UpdateDashboardParams{})
		})
	}
	del := func(user, org string) int {
		code, _ := call(user, "", func(w http.ResponseWriter, r *http.Request) {
			h.DeleteDashboard(w, r, org, d.Id, api.DeleteDashboardParams{})
		})
		return code
	}
	expect := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}
	change := `{"name":"New","revision":1,"config":` + config + `}`

	expect("viewer reads", get(viewer, orgA), http.StatusOK)
	code, _ = create(viewer, orgA, `{"name":"x","config":`+config+`}`)
	expect("viewer creates", code, http.StatusForbidden)
	code, _ = put(viewer, orgA, change)
	expect("viewer changes", code, http.StatusForbidden)
	expect("viewer deletes", del(viewer, orgA), http.StatusForbidden)
	expect("other tenant reads, own org", get(other, orgB), http.StatusNotFound)
	expect("other tenant reads, org A", get(other, orgA), http.StatusNotFound)
	code, _ = put(other, orgB, change)
	expect("other tenant changes", code, http.StatusNotFound)
	expect("other tenant deletes", del(other, orgB), http.StatusNotFound)
	code, _ = create(owner, orgA, `{"name":"x","projectId":"`+projB+`","config":`+config+`}`)
	expect("project of another tenant", code, http.StatusNotFound)
	code, _ = create(owner, orgA, `{"name":"x"}`)
	expect("no config", code, http.StatusBadRequest)

	code, d2 := put(owner, orgA, change)
	if code != http.StatusOK || d2.Revision != 2 || d2.Name != "New" {
		t.Fatalf("update: %d %+v", code, d2)
	}
	code, _ = put(owner, orgA, change)
	expect("update of an old revision", code, http.StatusConflict)

	exec(`INSERT INTO dashboards (id, organization_id, name, config) SELECT gen_random_uuid(), $1, 'x', '{}' FROM generate_series(2, $2::int)`, orgA, MaxPerOrganization)
	code, _ = create(owner, orgA, `{"name":"x","config":`+config+`}`)
	expect("over the limit", code, http.StatusTooManyRequests)
	expect("delete", del(owner, orgA), http.StatusNoContent)
	expect("read after delete", get(owner, orgA), http.StatusNotFound)
	var audited int
	if err := admin.QueryRow(ctx, `SELECT count(DISTINCT action) FROM audit_logs WHERE resource_type = 'dashboard' AND organization_id = $1`, orgA).Scan(&audited); err != nil || audited != 3 {
		t.Errorf("%d audited actions, want 3 (err %v)", audited, err)
	}
}
