//go:build benchmark

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // for wait.ForSQL
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

type allowAll struct{}

func (allowAll) Authorize(context.Context, database.TenantID, organizations.Actor, organizations.Permission) (string, error) {
	return "owner", nil
}

// TestFiveMillionRows measures ADR-022 §6 with the limits and the settings of
// the db service in compose.yaml: 5 million logs and 5 million spans of 50
// organizations over 7 days. The first organization is at the limit of its
// quota, 100 000 records a day.
//
//	go test -v -tags benchmark -timeout 50m -run TestFiveMillionRows ./internal/modules/telemetry
func TestFiveMillionRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	// The rows are written with more memory and without waiting for the disk:
	// only reading is measured. Then the same data is opened by a new server with
	// the limits and the settings of production, and nothing in memory.
	//
	// VIGIA_SCALE_VOLUME names a Docker volume that keeps the rows, because
	// writing them takes most of the time. Create it first (docker volume create):
	// Testcontainers removes the volumes that it creates.
	volume, keep := os.Getenv("VIGIA_SCALE_VOLUME"), true
	if volume == "" {
		volume, keep = "vigia-scale-"+uuid.NewString(), false
	}
	start := func(cpus, gib int64, settings ...string) (stop func(), admin, pool *pgxpool.Pool) {
		t.Helper()
		pg, err := testcontainers.Run(ctx, "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
			testcontainers.WithEnv(map[string]string{
				"POSTGRES_USER": "vigia_admin", "POSTGRES_PASSWORD": "test_admin", "POSTGRES_DB": "vigia",
				"PGDATA": "/data/pg", "TS_TUNE_MEMORY": "1GB", "TS_TUNE_NUM_CPUS": "2", // what it finds by itself in production
			}),
			testcontainers.WithMounts(testcontainers.VolumeMount(volume, "/data")),
			testcontainers.WithCmd(append([]string{"postgres", "-c", "io_workers=12", "-c", "max_connections=80"}, settings...)...),
			testcontainers.WithExposedPorts("5432/tcp"),
			testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
				hc.NanoCPUs, hc.Memory, hc.ShmSize = cpus*1_000_000_000, gib<<30, 256<<20
			}),
			testcontainers.WithWaitStrategyAndDeadline(3*time.Minute, wait.ForSQL("5432/tcp", "pgx", func(host string, port network.Port) string {
				return "postgres://vigia_admin:test_admin@" + net.JoinHostPort(host, port.Port()) + "/vigia?sslmode=disable"
			})))
		if keep {
			testcontainers.CleanupContainer(t, pg)
		} else {
			testcontainers.CleanupContainer(t, pg, testcontainers.RemoveVolumes(volume))
		}
		if err != nil {
			t.Fatal(err)
		}
		addr, err := pg.PortEndpoint(ctx, "5432/tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		dsn := "postgres://vigia_admin:test_admin@" + addr + "/vigia?sslmode=disable"
		if err := errors.Join(database.EnsureRoles(ctx, dsn, "test_app"), database.Migrate(ctx, dsn, migrations.FS, "up")); err != nil {
			t.Fatal(err)
		}
		if admin, err = database.NewPool(ctx, dsn, database.PoolOptions{MaxConns: 4, StatementTimeout: 20 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		if pool, err = database.NewPool(ctx, "postgres://vigia_app:test_app@"+addr+"/vigia?sslmode=disable", database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second}); err != nil {
			t.Fatal(err)
		}
		return func() {
			admin.Close()
			pool.Close()
			if err := errors.Join(pg.Stop(ctx, new(2*time.Minute)), pg.Terminate(ctx)); err != nil {
				t.Fatal(err)
			}
		}, admin, pool
	}
	stop, admin, _ := start(4, 4, "-c", "shared_buffers=2GB", "-c", "fsync=off", "-c", "full_page_writes=off",
		"-c", "autovacuum=off", "-c", "max_wal_size=16GB", "-c", "checkpoint_timeout=1h", "-c", "maintenance_work_mem=512MB")
	rows := 5_000_000
	if n, err := strconv.Atoi(os.Getenv("VIGIA_SCALE_ROWS")); err == nil {
		rows = n // to try the test; the limits are for five million
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%.200s", err, sql)
		}
	}

	// 14 of every 100 records are of organization 0. Rows arrive in the order of
	// time, with the organizations mixed. 10 spans to a trace, one of them the
	// root; one log in two has a trace.
	started := time.Now()
	end := started.UTC().Truncate(time.Minute)
	const parts = 14
	load := func(part int) error {
		from, to := part*rows/parts, (part+1)*rows/parts-1
		if _, err := admin.Exec(ctx, `
				INSERT INTO logs (time, id, organization_id, project_id, severity, service, body, trace_id, span_id, attributes, resource)
				SELECT $1::timestamptz - INTERVAL '7 days' + n * $4::float8 * INTERVAL '1 second', uuidv7(), md5('org' || o)::uuid, md5('project' || o)::uuid,
				       CASE WHEN h % 100 < 3 THEN 17 WHEN h % 100 < 10 THEN 13 ELSE 9 END, 'service-' || h / 100 % 7,
				       'request ' || md5(n::text) || ' to /api/v2/orders/' || n || ' finished in ' || n % 900 || ' ms for customer ' || md5('c' || n % 5000)
				         || CASE WHEN n % 20000 = 0 THEN ' connection refused by payment gateway' ELSE ' without problems, response sent' END,
				       CASE WHEN n % 2 = 0 THEN decode(md5('t' || n / 20), 'hex') END, CASE WHEN n % 2 = 0 THEN substr(decode(md5('s' || n), 'hex'), 1, 8) END,
				       jsonb_build_object('http.method', 'POST', 'http.status_code', 200 + n % 5, 'http.route', '/api/v2/orders/{id}', 'customer.id', md5('c' || n % 5000), 'duration_ms', n % 900),
				       jsonb_build_object('service.name', 'service-' || h / 100 % 7, 'service.version', '2.4.0', 'host.name', 'web-' || n % 4, 'deployment.environment', 'production')
				  FROM generate_series($2::bigint, $3::bigint) n, LATERAL (SELECT hashint8(n) & 2147483647) y(h), LATERAL (SELECT CASE WHEN n % 100 < 14 THEN 0 ELSE 1 + n % 49 END) x(o)`, end, from, to, 7*86400/float64(rows)); err != nil {
			return fmt.Errorf("logs: %w", err)
		}
		if _, err := admin.Exec(ctx, `
				INSERT INTO spans (time, organization_id, project_id, trace_id, span_id, parent_span_id, service, name, kind, status, duration_us, attributes, resource)
				SELECT $1::timestamptz - INTERVAL '7 days' + n * $4::float8 * INTERVAL '1 second', md5('org' || o)::uuid, md5('project' || o)::uuid,
				       decode(md5('t' || n / 10), 'hex'), substr(decode(md5('s' || n), 'hex'), 1, 8),
				       CASE WHEN n % 10 > 0 THEN substr(decode(md5('s' || n - 1), 'hex'), 1, 8) END,
				       'service-' || h / 100 % 7, 'POST /api/v2/orders/{id}', 1 + n % 5, CASE WHEN n % 50 = 0 THEN 2 ELSE 1 END, 1000 + n % 900000,
				       jsonb_build_object('http.method', 'POST', 'http.status_code', 200 + n % 5, 'http.route', '/api/v2/orders/{id}', 'customer.id', md5('c' || n % 5000)),
				       jsonb_build_object('service.name', 'service-' || h / 100 % 7, 'service.version', '2.4.0', 'host.name', 'web-' || n % 4, 'deployment.environment', 'production')
				  FROM generate_series($2::bigint, $3::bigint) n, LATERAL (SELECT hashint8(n) & 2147483647) y(h), LATERAL (SELECT CASE WHEN n / 10 % 100 < 14 THEN 0 ELSE 1 + n / 10 % 49 END) x(o)`, end, from, to, 7*86400/float64(rows)); err != nil {
			return fmt.Errorf("spans: %w", err)
		}
		return nil
	}
	var loaded *time.Time // where the rows of a kept volume end
	if err := admin.QueryRow(ctx, `SELECT max(time) FROM logs`).Scan(&loaded); err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		end = loaded.UTC().Truncate(time.Minute)
	} else {
		exec(`INSERT INTO organizations (id, name, slug) SELECT md5('org' || n)::uuid, 'Org ' || n, 'org-' || n FROM generate_series(0, 49) n`)
		exec(`INSERT INTO projects (id, organization_id, public_id, name, slug, platform)
		SELECT md5('project' || n)::uuid, md5('org' || n)::uuid, 7000 + n, 'P', 'p', 'go' FROM generate_series(0, 49) n`)

		errs := make(chan error, 2)
		for worker := range 2 {
			go func() {
				var err error
				for part := worker; part < parts && err == nil; part += 2 {
					err = load(part)
				}
				errs <- err
			}()
		}
		if err := errors.Join(<-errs, <-errs); err != nil {
			t.Fatal(err)
		}
		exec(`VACUUM ANALYZE logs`)
		exec(`VACUUM ANALYZE spans`)
		exec(`CHECKPOINT`)
		t.Logf("loaded in %s", time.Since(started).Round(time.Second))
	}
	stop()
	stop, admin, pool := start(2, 1)
	defer func() { stop() }()
	var buffers, fsync string
	if err := admin.QueryRow(ctx, `SELECT current_setting('shared_buffers'), current_setting('fsync')`).Scan(&buffers, &fsync); err != nil {
		t.Fatal(err)
	}
	t.Logf("shared_buffers %s, fsync %s", buffers, fsync)
	for _, table := range []string{"logs", "spans"} {
		var n, total, index int64
		var days float64
		if err := admin.QueryRow(ctx, fmt.Sprintf(`SELECT n, days, total_bytes, index_bytes FROM hypertable_detailed_size('%s'),
			(SELECT count(*), extract(epoch FROM max(time) - min(time)) / 86400 FROM %s) x(n, days)`, table, table)).Scan(&n, &days, &total, &index); err != nil {
			t.Fatal(err)
		}
		if days < 6.9 {
			t.Fatalf("%s covers %.1f days", table, days)
		}
		if n != int64(rows) {
			t.Fatalf("%s has %d rows", table, n)
		}
		t.Logf("%-5s %d rows, %.2f GiB, %d bytes a row (%d in indexes)", table, n, float64(total)/(1<<30), total/n, index/n)
	}

	svc := NewService(pool, allowAll{}, nil, clock.System{}, slog.New(slog.DiscardHandler))
	org := func(n int) (tenant database.TenantID, project string) {
		var id string
		if err := admin.QueryRow(ctx, `SELECT md5('org' || $1::int)::uuid::text, md5('project' || $1::int)::uuid::text`, n).Scan(&id, &project); err != nil {
			t.Fatal(err)
		}
		tenant, err := database.ParseTenantID(id)
		if err != nil {
			t.Fatal(err)
		}
		return tenant, project
	}
	big, bigProject := org(0)
	week, actor := Period{end.Add(-maxPeriod), end}, organizations.Actor{UserID: uuid.NewString()}
	str := func(s string) *string { return &s }
	severity := func(n int16) *int16 { return &n }
	day := func(i int) Period {
		to := end.Add(-time.Duration(i%12) * 12 * time.Hour)
		return Period{to.Add(-maxScanPeriod), to}
	}
	traceOf := func(i int) []byte { // of organization 0: t/10 % 100 < 14
		var id []byte
		if err := admin.QueryRow(ctx, `SELECT trace_id FROM spans WHERE organization_id = md5('org0')::uuid AND parent_span_id IS NULL AND time >= $1 ORDER BY time LIMIT 1`,
			end.Add(-maxPeriod+time.Duration(i)*5*time.Hour)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const n = 30
	var traces [n + 1][]byte
	for i := range traces {
		traces[i] = traceOf(i)
	}
	logs := func(tenant database.TenantID, project string, f LogFilter, atLeast int) error {
		f.Limit = 100
		found, err := svc.SearchLogs(ctx, tenant, actor, project, f)
		if err == nil && len(found) < atLeast {
			return fmt.Errorf("found %d logs", len(found))
		}
		return err
	}
	failed, slow := true, 890*time.Millisecond
	for _, c := range []struct {
		name  string
		limit time.Duration
		run   func(i int) error
	}{
		{"logs by service, 7 days", 500 * time.Millisecond, func(i int) error {
			tenant, project := org(i % 50)
			return logs(tenant, project, LogFilter{Period: week, Service: str(fmt.Sprintf("service-%d", i%7))}, 1)
		}},
		{"logs by severity, 7 days", 500 * time.Millisecond, func(i int) error {
			tenant, project := org(i % 50)
			return logs(tenant, project, LogFilter{Period: week, MinSeverity: severity(17)}, 1)
		}},
		{"logs of an unknown service, 7 days", 500 * time.Millisecond, func(i int) error {
			return logs(big, bigProject, LogFilter{Period: week, Service: str(fmt.Sprintf("none-%d", i))}, 0)
		}},
		{"logs by trace, 7 days", 500 * time.Millisecond, func(i int) error {
			return logs(big, bigProject, LogFilter{Period: week, TraceID: traces[i]}, 0)
		}},
		{"a trace", 500 * time.Millisecond, func(i int) error {
			found, err := svc.GetTrace(ctx, big, actor, traces[i])
			if err == nil && len(found.Spans) != 10 {
				return fmt.Errorf("%d spans", len(found.Spans))
			}
			return err
		}},
		{"traces that failed and were slow, 7 days", 500 * time.Millisecond, func(i int) error {
			tenant, project := org(i % 50)
			_, err := svc.ListTraces(ctx, tenant, actor, project, TraceFilter{Period: week, Failed: &failed, MinDuration: &slow, Limit: 100})
			return err
		}},
		{"service map, 1 hour", 3 * time.Second, func(i int) error {
			to := end.Add(-time.Duration(i) * 5 * time.Hour)
			_, err := svc.ServiceMap(ctx, big, actor, bigProject, Period{to.Add(-maxMapPeriod), to})
			return err
		}},
		{"rare text, 24 hours at the quota", 3 * time.Second, func(i int) error {
			return logs(big, bigProject, LogFilter{Period: day(i), Text: str("refused by payment")}, 1)
		}},
		{"absent text, 24 hours at the quota", 3 * time.Second, func(i int) error {
			return logs(big, bigProject, LogFilter{Period: day(i), Text: str(fmt.Sprintf("never written %d", i))}, 0)
		}},
		{"attribute, 24 hours at the quota", 3 * time.Second, func(i int) error {
			return logs(big, bigProject, LogFilter{Period: day(i), AttributeKey: str("customer.id"), AttributeValue: str("nobody")}, 0)
		}},
	} {
		// The first time more comes from the disk, and it says how fast that is. The
		// limits are for a server at work.
		var first time.Duration
		took, late := make([]time.Duration, 0, n), 0
		for i := range n + 1 {
			start := time.Now()
			err := c.run(i)
			d := time.Since(start)
			if i == 0 {
				first = d
			} else {
				took = append(took, d)
			}
			if errors.Is(err, ErrTooExpensive) {
				late++
			} else if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		slices.Sort(took)
		p95 := took[n*95/100]
		t.Logf("%-42s first %5d ms, then p50 %5d ms, p95 %5d ms, max %5d ms, stopped %d of %d", c.name,
			first.Milliseconds(), took[n/2].Milliseconds(), p95.Milliseconds(), took[n-1].Milliseconds(), late, n+1)
		if p95 >= c.limit {
			t.Errorf("%s: p95 %s, limit %s", c.name, p95, c.limit)
		}
	}
}
