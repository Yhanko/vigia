//go:build integration

package privacy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
	"github.com/Yhanko/vigia/internal/platform/objectstore/disk"
	"github.com/Yhanko/vigia/migrations"
)

type tenantFixture struct {
	org, user, project uuid.UUID
	tenant             database.TenantID
	owner              organizations.Actor
}

type env struct {
	ctx      context.Context
	admin    *pgxpool.Pool
	svc      *Service
	store    *disk.Store
	dir      string
	adminDSN string
}

func (e *env) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.admin.Exec(e.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := e.admin.QueryRow(e.ctx, sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	c, err := testcontainers.Run(ctx, "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER": "vigia_admin", "POSTGRES_PASSWORD": "test_admin", "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off", "NO_TS_TUNE": "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
			wait.ForListeningPort("5432/tcp")),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "5432/tcp")
	dsn := func(user, pass string) string {
		return fmt.Sprintf("postgres://%s:%s@%s:%s/vigia?sslmode=disable", user, pass, host, port.Port())
	}
	e := &env{ctx: ctx, dir: t.TempDir(), adminDSN: dsn("vigia_admin", "test_admin")}
	if err := database.EnsureRoles(ctx, e.adminDSN, "test_app"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx, e.adminDSN, migrations.FS, "up"); err != nil {
		t.Fatal(err)
	}
	opts := database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second}
	if e.admin, err = database.NewPool(ctx, e.adminDSN, opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.admin.Close)
	app, err := database.NewPool(ctx, dsn("vigia_app", "test_app"), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	if e.store, err = disk.New(disk.Config{BaseDir: e.dir}); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypto.ParseKeyring([]byte("k1:" + strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(keyring)
	if err != nil {
		t.Fatal(err)
	}
	authz, err := organizations.NewService(organizations.ServiceConfig{Pool: app})
	if err != nil {
		t.Fatal(err)
	}
	client, err := jobs.NewClient(jobs.ClientOptions{Pool: app, Role: jobs.RoleInsertOnly})
	if err != nil {
		t.Fatal(err)
	}
	if e.svc, err = NewService(ServiceConfig{Pool: app, Store: e.store, Cipher: enc, Authorizer: authz, Enqueuer: RiverEnqueuer{Client: client}}); err != nil {
		t.Fatal(err)
	}
	return e
}

// seed creates an organization with a row in most tenant tables, three events
// (two of them from anna) and one stored source map.
func (e *env) seed(t *testing.T, name string, publicID int) tenantFixture {
	t.Helper()
	f := tenantFixture{org: uuid.New(), user: uuid.New(), project: uuid.New()}
	f.tenant, _ = database.ParseTenantID(f.org.String())
	f.owner = organizations.Actor{UserID: f.user.String(), MFAEnabled: true, LastAuthAt: time.Now(), RequestID: "req-test"}
	e.exec(t, `INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, $2, $3, 'PWHASH', 'active', now())`, f.user, name+"@test.vigia", name)
	e.exec(t, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, $2, $2, 'active')`, f.org, name)
	e.exec(t, `INSERT INTO memberships (id, organization_id, user_id, role) VALUES ($1, $2, $3, 'owner')`, uuid.New(), f.org, f.user)
	e.exec(t, `INSERT INTO projects (id, organization_id, public_id, name, slug) VALUES ($1, $2, $3, 'Shop', 'shop')`, f.project, f.org, publicID)
	envID, dest, rule := uuid.New(), uuid.New(), uuid.New()
	e.exec(t, `INSERT INTO environments (id, organization_id, project_id, name) VALUES ($1, $2, $3, 'production')`, envID, f.org, f.project)
	e.exec(t, `INSERT INTO api_credentials (id, organization_id, project_id, kind, name, prefix, public_key, created_by)
		VALUES ($1, $2, $3, 'dsn', 'web', $4, $5, $6)`, uuid.New(), f.org, f.project, fmt.Sprintf("%08x", publicID), fmt.Sprintf("%032x", 0xd50000+publicID), f.user)
	e.exec(t, `INSERT INTO notification_destinations (id, organization_id, channel, name, config_encrypted) VALUES ($1, $2, 'email', 'ops', 'DESTSECRET')`, dest, f.org)
	e.exec(t, `INSERT INTO alert_rules (id, organization_id, project_id, name, rule_type) VALUES ($1, $2, $3, 'new', 'new_issue')`, rule, f.org, f.project)
	e.exec(t, `INSERT INTO usage_aggregates (organization_id, resource, period_kind, period_start, used) VALUES ($1, 'events', 'day', current_date, 3)`, f.org)
	e.exec(t, `INSERT INTO audit_logs (id, organization_id, actor_type, action, resource_type, result, request_id) VALUES ($1, $2, 'system', 'org.created', 'organization', 'success', 'r')`, uuid.New(), f.org)

	shared, onlyAnna := uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{shared, onlyAnna} {
		e.exec(t, `INSERT INTO issues (id, organization_id, project_id, fingerprint, title, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, 'Boom', now(), now())`, id, f.org, f.project, bytes.Repeat([]byte{byte(i + 1)}, 32))
	}
	e.exec(t, `INSERT INTO notifications (id, organization_id, project_id, issue_id, idempotency_key, channel, destination_id, trigger_type, status)
		VALUES ($1, $2, $3, $4, 'k', 'email', $5, 'new_issue', 'sent')`, uuid.New(), f.org, f.project, shared, dest)
	for i, ev := range []struct {
		issue uuid.UUID
		age   time.Duration
		user  string
	}{
		{shared, time.Hour, `{"id":"u-1","email":"Anna@Example.com"}`},
		{shared, time.Hour, `{"id":"u-2","email":"bob@example.com"}`},
		{onlyAnna, 20 * 24 * time.Hour, `{"id":"u-1","email":"anna@example.com"}`},
	} {
		at := time.Now().Add(-ev.age)
		e.exec(t, `INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, received_at, occurred_at, payload)
			VALUES ($1, $2, $3, $4, $5, $6, $6, jsonb_build_object('user', $7::jsonb))`, uuid.New(), f.org, f.project, ev.issue, fmt.Sprintf("%032d", i), at, ev.user)
	}
	for i, attrs := range []string{`{"user.email":"ANNA@example.com"}`, `{"user":{"email":"anna@example.com"}}`, `{"user.email":"bob@example.com"}`} {
		e.exec(t, `INSERT INTO logs (time, id, organization_id, project_id, severity, service, body, attributes)
			VALUES (now(), $1, $2, $3, 9, 's', 'b', $4)`, uuid.New(), f.org, f.project, attrs)
		e.exec(t, `INSERT INTO spans (time, organization_id, project_id, trace_id, span_id, service, name, kind, status, duration_us, attributes)
			VALUES (now(), $1, $2, $3, $4, 's', 'n', 1, 0, 1, $5)`, f.org, f.project, bytes.Repeat([]byte{byte(i + 1)}, 16), bytes.Repeat([]byte{1}, 8), attrs)
	}
	key := "org/" + f.org.String() + "/" + strings.Repeat("a", 64)
	e.put(t, key, 48*time.Hour)
	e.exec(t, `INSERT INTO sourcemap_artifacts (id, organization_id, project_id, debug_id, sha256, object_key, size_bytes)
		VALUES ($1, $2, $3, 'dbg', $4, $5, 1)`, uuid.New(), f.org, f.project, strings.Repeat("a", 64), key)
	return f
}

// put stores an object last modified some time ago.
func (e *env) put(t *testing.T, key string, age time.Duration) {
	t.Helper()
	if err := e.store.Put(e.ctx, key, []byte("x")); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(filepath.Join(e.dir, key), at, at); err != nil {
		t.Fatal(err)
	}
}

func (e *env) exists(key string) bool {
	_, err := e.store.Stat(e.ctx, key)
	return !errors.Is(err, objectstore.ErrNotFound)
}

// tenantTables lists every public table that belongs to a tenant.
func (e *env) tenantTables(t *testing.T) []string {
	t.Helper()
	rows, err := e.admin.Query(e.ctx, `SELECT c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped
		WHERE c.relkind IN ('r', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 15 {
		t.Fatalf("tenant tables = %v (%v)", tables, err)
	}
	return tables
}

func TestDataLifecycle(t *testing.T) {
	e := setup(t)
	a, b := e.seed(t, "alpha", 1), e.seed(t, "beta", 2)

	t.Run("every tenant table is covered", func(t *testing.T) {
		exported := map[string]bool{"organizations": true}
		for _, s := range exportSections {
			exported[s.table] = true
		}
		for _, table := range e.tenantTables(t) {
			if _, excluded := notExported[table]; !excluded && !exported[table] {
				t.Errorf("%s: add it to exportSections, or to notExported with the reason", table)
			}
			var ok bool
			if err := e.admin.QueryRow(e.ctx, `SELECT has_table_privilege('vigia_definer', 'public.' || quote_ident($1), 'SELECT')
				AND has_table_privilege('vigia_definer', 'public.' || quote_ident($1), 'DELETE')`, table).Scan(&ok); err != nil || !ok {
				t.Errorf("%s: vigia_definer needs SELECT and DELETE to purge deleted customers (%v)", table, err)
			}
		}
	})

	t.Run("export", func(t *testing.T) { testExport(t, e, a, b) })
	t.Run("erasure", func(t *testing.T) { testErasure(t, e, a, b) })
	t.Run("orphans", func(t *testing.T) { testOrphans(t, e, a) })
	t.Run("purge", func(t *testing.T) { testPurge(t, e, a, b) })

	t.Run("migration goes down and up again", func(t *testing.T) {
		for _, cmd := range []string{"down", "up"} {
			if err := database.Migrate(e.ctx, e.adminDSN, migrations.FS, cmd); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
			// The lookups that already used vigia_definer must keep working.
			if _, err := e.svc.pool.Exec(e.ctx, `SELECT * FROM lookup_dsn_key($1)`, fmt.Sprintf("%032x", 0xd50002)); err != nil {
				t.Errorf("after %s: lookup_dsn_key: %v", cmd, err)
			}
			if _, err := e.svc.pool.Exec(e.ctx, `SELECT * FROM lookup_api_credential_by_prefix('ingest', 'abcdefabcdef')`); err != nil {
				t.Errorf("after %s: lookup_api_credential_by_prefix: %v", cmd, err)
			}
		}
	})
}

func testExport(t *testing.T, e *env, a, b tenantFixture) {
	stale := a.owner
	stale.LastAuthAt = time.Now().Add(-time.Hour)
	if _, err := e.svc.RequestExport(e.ctx, a.tenant, stale); !errors.Is(err, ErrReauthRequired) {
		t.Errorf("stale session: %v, want ErrReauthRequired", err)
	}
	if _, err := e.svc.RequestExport(e.ctx, a.tenant, b.owner); !errors.Is(err, organizations.ErrNotFound) {
		t.Errorf("other tenant: %v, want ErrNotFound", err)
	}
	admin := a.owner
	adminID := uuid.New()
	admin.UserID = adminID.String()
	e.exec(t, `INSERT INTO users (id, email, name, password_hash) VALUES ($1, 'admin@test.vigia', 'A', 'PWHASH')`, adminID)
	e.exec(t, `INSERT INTO memberships (id, organization_id, user_id, role) VALUES ($1, $2, $3, 'admin')`, uuid.New(), a.org, adminID)
	if _, err := e.svc.RequestExport(e.ctx, a.tenant, admin); !errors.Is(err, organizations.ErrForbidden) {
		t.Errorf("admin: %v, want ErrForbidden", err)
	}

	req, err := e.svc.RequestExport(e.ctx, a.tenant, a.owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RequestExport(e.ctx, a.tenant, a.owner); !errors.Is(err, ErrExportActive) {
		t.Errorf("second export: %v, want ErrExportActive", err)
	}
	if n := e.count(t, `SELECT count(*) FROM river_job WHERE kind = 'privacy.process_request'`); n != 1 {
		t.Errorf("queued jobs = %d, want 1", n)
	}
	if _, err := e.svc.OpenExport(e.ctx, a.tenant, a.owner, req.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("download before it is ready: %v", err)
	}
	if err := e.svc.ProcessRequest(e.ctx, a.org.String(), req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.OpenExport(e.ctx, b.tenant, b.owner, req.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("export of another tenant: %v, want ErrNotFound", err)
	}
	dl, err := e.svc.OpenExport(e.ctx, a.tenant, a.owner, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := dl.WriteTo(e.ctx, &out); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	lines := bufio.NewScanner(zr)
	for lines.Scan() {
		var rec struct {
			Type string
			Data map[string]any
		}
		if err := json.Unmarshal(lines.Bytes(), &rec); err != nil {
			t.Fatalf("line %q: %v", lines.Text(), err)
		}
		got[rec.Type]++
		for _, secret := range []string{b.org.String(), "PWHASH", "DESTSECRET", fmt.Sprintf("%032x", 0xd50001), "beta@test.vigia"} {
			if strings.Contains(lines.Text(), secret) {
				t.Errorf("export leaks %q: %s", secret, lines.Text())
			}
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]int{"organization": 1, "member": 2, "project": 1, "issue": 2, "event": 3, "log": 3, "span": 3, "alert_rule": 1, "api_credential": 1, "source_map": 1, "notification_destination": 1} {
		if got[kind] != want {
			t.Errorf("%s records = %d, want %d", kind, got[kind], want)
		}
	}
	key, _ := ExportPart(a.tenant.String(), dl.id.String(), 0)
	raw, err := e.store.Get(e.ctx, key)
	if err != nil || bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		t.Errorf("the stored part must be encrypted (%v)", err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_logs WHERE organization_id = $1 AND action LIKE 'privacy.export_%'`, a.org); n != 3 {
		t.Errorf("audit entries = %d, want requested, completed and downloaded", n)
	}
	// Expired: no longer downloadable.
	e.exec(t, `UPDATE data_requests SET expires_at = now() - interval '1 minute' WHERE id = $1`, req.ID)
	if _, err := e.svc.OpenExport(e.ctx, a.tenant, a.owner, req.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired export: %v, want ErrNotFound", err)
	}
}

func testErasure(t *testing.T, e *env, a, b tenantFixture) {
	if _, err := e.svc.RequestErasure(e.ctx, a.tenant, a.owner, b.project.String(), SubjectUserEmail, "anna@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("project of another tenant: %v, want ErrNotFound", err)
	}
	for _, bad := range []struct {
		f SubjectField
		v string
	}{{"user.name", "x"}, {SubjectUserID, "  "}, {SubjectUserID, strings.Repeat("x", 400)}, {SubjectUserID, "a\x00b"}} {
		if _, err := e.svc.RequestErasure(e.ctx, a.tenant, a.owner, a.project.String(), bad.f, bad.v); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%v: %v, want ErrInvalidInput", bad, err)
		}
	}
	for i, attrs := range []string{`{"user.email":"Anna@example.com"}`, `{"user":{"email":"anna@example.com"}}`, `{"user.email":"bob@example.com"}`} {
		for _, f := range []tenantFixture{a, b} {
			e.exec(t, `INSERT INTO telemetry_events (id, organization_id, project_id, event_id, source, event_type, title, occurred_at, received_at, attributes)
				VALUES (gen_random_uuid(), $1, $2, $3, 'push', 'deploy', 'x', now(), now(), $4)`, f.org, f.project, fmt.Sprint("ev-", i), attrs)
		}
	}
	req, err := e.svc.RequestErasure(e.ctx, a.tenant, a.owner, a.project.String(), SubjectUserEmail, " anna@example.com ")
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT (SELECT count(*) FROM river_job WHERE args::text ILIKE '%anna%') + (SELECT count(*) FROM audit_logs WHERE changes::text ILIKE '%anna%')
		+ (SELECT count(*) FROM data_requests WHERE encode(subject_encrypted, 'escape') ILIKE '%anna%')`); n != 0 {
		t.Error("the person's e-mail is stored in clear")
	}
	if err := e.svc.ProcessRequest(e.ctx, a.org.String(), req.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM issue_events WHERE organization_id = $1`, a.org); n != 1 {
		t.Errorf("events left = %d, want only bob's", n)
	}
	if n := e.count(t, `SELECT count(*) FROM issues WHERE organization_id = $1`, a.org); n != 1 {
		t.Errorf("issues left = %d, want the one bob also hit", n)
	}
	for org, want := range map[uuid.UUID]int{a.org: 2, b.org: 6} {
		if n := e.count(t, `SELECT (SELECT count(*) FROM logs WHERE organization_id = $1) + (SELECT count(*) FROM spans WHERE organization_id = $1)`, org); n != want {
			t.Errorf("logs and spans left = %d, want %d", n, want)
		}
	}
	for org, want := range map[uuid.UUID]int{a.org: 1, b.org: 3} {
		if n := e.count(t, `SELECT count(*) FROM telemetry_events WHERE organization_id = $1`, org); n != want {
			t.Errorf("telemetry events left = %d, want %d", n, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM issue_events WHERE organization_id = $1`, b.org); n != 3 {
		t.Errorf("events of the other tenant = %d, want 3", n)
	}
	if n := e.count(t, `SELECT count(*) FROM data_requests WHERE id = $1 AND status = 'completed' AND affected_events = 8 AND subject_encrypted IS NULL`, req.ID); n != 1 {
		t.Error("the request must end completed, with the count and without the subject")
	}
	list, err := e.svc.List(e.ctx, a.tenant, a.owner)
	if err != nil || len(list) != 2 || list[0].ID != req.ID {
		t.Errorf("list = %+v (%v)", list, err)
	}

	// Last failed attempt: the request ends as failed and forgets the subject.
	req, err = e.svc.RequestErasure(e.ctx, a.tenant, a.owner, a.project.String(), SubjectUserID, "u-9")
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE data_requests SET subject_encrypted = 'corrupt' WHERE id = $1`, req.ID)
	job := &river.Job[ProcessRequestArgs]{JobRow: newJobRow(4, 4), Args: ProcessRequestArgs{OrganizationID: a.org.String(), RequestID: req.ID}}
	if err := NewProcessRequestWorker(e.svc).Work(e.ctx, job); err == nil {
		t.Error("a corrupt subject must fail")
	}
	if n := e.count(t, `SELECT count(*) FROM data_requests WHERE id = $1 AND status = 'failed' AND subject_encrypted IS NULL`, req.ID); n != 1 {
		t.Error("the request must end as failed")
	}
}

func testOrphans(t *testing.T, e *env, a tenantFixture) {
	base := "org/" + a.org.String() + "/"
	e.put(t, base+"chunks/old", 48*time.Hour)
	e.put(t, base+"chunks/new", time.Hour)
	var exported string
	if err := e.admin.QueryRow(e.ctx, `SELECT id::text FROM data_requests WHERE kind = 'export'`).Scan(&exported); err != nil {
		t.Fatal(err)
	}
	expired := base + "exports/" + exported + "/000000"
	e.put(t, expired, 48*time.Hour)
	if _, err := e.svc.Cleanup(e.ctx); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{
		base + "chunks/old": false, expired: false,
		base + "chunks/new": true, base + strings.Repeat("a", 64): true,
	} {
		if e.exists(key) != want {
			t.Errorf("%s: exists = %v, want %v", key, !want, want)
		}
	}
}

func testPurge(t *testing.T, e *env, a, b tenantFixture) {
	if _, err := e.svc.purge(e.ctx, mustUUID(t, b.org), mustUUID(t, uuid.Nil)); err == nil {
		t.Fatal("purging a live project must fail")
	}
	// Still inside the 14 days: nothing happens.
	e.exec(t, `UPDATE organizations SET status = 'pending_deletion', purge_after = now() + interval '1 day' WHERE id = $1`, a.org)
	e.exec(t, `UPDATE projects SET status = 'deleting', deleted_at = now() - interval '13 days' WHERE id = $1`, b.project)
	if rep, err := e.svc.Cleanup(e.ctx); err != nil || rep.PurgedOrganizations+rep.PurgedProjects != 0 {
		t.Fatalf("inside the grace period: %+v (%v)", rep, err)
	}

	e.exec(t, `UPDATE organizations SET purge_after = now() - interval '1 minute' WHERE id = $1`, a.org)
	rep, err := e.svc.Cleanup(e.ctx)
	if err != nil || rep.PurgedOrganizations != 1 || rep.PurgedProjects != 0 {
		t.Fatalf("purge organization: %+v (%v)", rep, err)
	}
	for _, table := range e.tenantTables(t) {
		n := e.count(t, "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()+" WHERE organization_id = $1", a.org)
		if table == "audit_logs" && n == 0 {
			t.Error("audit logs must survive until their own retention")
		}
		if table != "audit_logs" && n != 0 {
			t.Errorf("%s still has %d rows of the purged organization", table, n)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM organizations WHERE id = $1 AND status = 'deleted' AND name = 'deleted' AND slug = 'deleted-' || id`, a.org); n != 1 {
		t.Error("the organization must become an anonymous tombstone")
	}
	if e.exists("org/" + a.org.String() + "/" + strings.Repeat("a", 64)) {
		t.Error("the files of the purged organization must be gone")
	}
	for org, want := range map[uuid.UUID]int{a.org: 0, b.org: 6} {
		if n := e.count(t, `SELECT (SELECT count(*) FROM logs WHERE organization_id = $1) + (SELECT count(*) FROM spans WHERE organization_id = $1)`, org); n != want {
			t.Errorf("logs and spans left = %d, want %d", n, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM issue_events WHERE organization_id = $1`, b.org); n != 3 {
		t.Errorf("the other organization lost events: %d left", n)
	}

	e.exec(t, `UPDATE projects SET deleted_at = now() - interval '15 days' WHERE id = $1`, b.project)
	if rep, err := e.svc.Cleanup(e.ctx); err != nil || rep.PurgedProjects != 1 {
		t.Fatalf("purge project: %+v (%v)", rep, err)
	}
	if n := e.count(t, `SELECT (SELECT count(*) FROM projects WHERE id = $1) + (SELECT count(*) FROM issue_events WHERE project_id = $1)
		+ (SELECT count(*) FROM issues WHERE project_id = $1)`, b.project); n != 0 {
		t.Errorf("purged project still has %d rows", n)
	}
	if n := e.count(t, `SELECT count(*) FROM memberships WHERE organization_id = $1`, b.org); n != 1 {
		t.Error("purging a project must not touch its organization")
	}
}

func mustUUID(t *testing.T, id uuid.UUID) pgtype.UUID {
	t.Helper()
	u, err := parseUUID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func newJobRow(attempt, maxAttempts int) *rivertype.JobRow {
	return &rivertype.JobRow{Attempt: attempt, MaxAttempts: maxAttempts}
}
