//go:build integration

package security_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// TestPgBouncerKeepsTenantsApart runs the real PgBouncer image with only two
// server connections shared by many clients of two tenants: the tenant set by
// WithTenantTx must never leak to the next transaction on the same connection,
// and the statement timeout must survive the pooler.
func TestPgBouncerKeepsTenantsApart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	nw, err := network.New(ctx)
	if err != nil {
		t.Fatalf("network: %v", err)
	}
	t.Cleanup(func() { _ = nw.Remove(context.Background()) })

	adminPass := platformtest.RandomHex(t, 16)
	// Quotes check the escaping of userlist.txt.
	appPass := `a"b` + platformtest.RandomHex(t, 16)
	db, err := testcontainers.Run(ctx, platformtest.TimescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER": "vigia", "POSTGRES_PASSWORD": adminPass, "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --auth-host=scram-sha-256", "NO_TS_TUNE": "true",
		}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
			wait.ForListeningPort("5432/tcp")),
	)
	if err != nil {
		t.Fatalf("start db: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(db) })
	host, _ := db.Host(ctx)
	port, _ := db.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia:%s@%s:%s/vigia?sslmode=disable", adminPass, host, port.Port())
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	bouncer, err := testcontainers.Run(ctx, "",
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context: "../..", Dockerfile: "infrastructure/docker/pgbouncer/Dockerfile",
		}),
		testcontainers.WithEnv(map[string]string{
			"PGBOUNCER_POOL_SIZE": "2", "PGBOUNCER_STATEMENT_TIMEOUT_MS": "7000",
			"PGBOUNCER_PASSWORD_FILE": "/etc/app_password",
		}),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			Reader: strings.NewReader(appPass), ContainerFilePath: "/etc/app_password", FileMode: 0o444,
		}),
		testcontainers.WithTmpfs(map[string]string{"/run/pgbouncer": "size=1m,mode=0700,uid=65532,gid=65532"}),
		network.WithNetwork([]string{"pgbouncer"}, nw),
		testcontainers.WithExposedPorts("6432/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("6432/tcp")),
	)
	if err != nil {
		t.Fatalf("start pgbouncer: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(bouncer) })
	bPort, _ := bouncer.MappedPort(ctx, "6432/tcp")

	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	orgs := []uuid.UUID{uuid.New(), uuid.New()}
	for i, id := range orgs {
		if _, err := admin.Exec(ctx, `INSERT INTO organizations (id, name, slug, status, plan)
			SELECT $1, $2, $2, 'active', id FROM plans LIMIT 1`, id, fmt.Sprintf("org-%d", i)); err != nil {
			t.Fatalf("seed org: %v", err)
		}
		if _, err := admin.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status)
			VALUES ($1, $2, $3, 'p', 'p', 'go', 'active')`, uuid.New(), id, 1000+i); err != nil {
			t.Fatalf("seed project: %v", err)
		}
	}

	dsn := (&dsnParts{user: "vigia_app", pass: appPass, addr: host + ":" + bPort.Port()}).String()
	pool, err := database.NewPool(ctx, dsn, database.PoolOptions{MaxConns: 20, StatementTimeout: 7 * time.Second})
	if err != nil {
		t.Fatalf("pool through pgbouncer: %v", err)
	}
	defer pool.Close()

	var timeout string
	if err := pool.QueryRow(ctx, "SHOW statement_timeout").Scan(&timeout); err != nil || timeout != "7s" {
		t.Errorf("statement_timeout through pgbouncer = %q (%v), want 7s", timeout, err)
	}

	var wg sync.WaitGroup
	backends := sync.Map{}
	for i := range 20 {
		wg.Go(func() {
			org := orgs[i%2]
			tenant, _ := database.ParseTenantID(org.String())
			for range 25 {
				err := database.WithTenantTx(ctx, pool, tenant, func(tx pgx.Tx) error {
					var n, foreign, pid int
					if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE organization_id <> $1), pg_backend_pid()
						FROM projects`, org).Scan(&n, &foreign, &pid); err != nil {
						return err
					}
					backends.Store(pid, true)
					if n != 1 || foreign != 0 {
						return fmt.Errorf("saw %d projects, %d of another tenant", n, foreign)
					}
					return nil
				})
				if err != nil {
					t.Errorf("tenant %d: %v", i%2, err)
					return
				}
				// Outside a tenant transaction nothing may be visible.
				var leaked int
				if err := pool.QueryRow(ctx, "SELECT count(*) FROM projects").Scan(&leaked); err == nil && leaked != 0 {
					t.Errorf("tenant context leaked: %d projects visible without a tenant", leaked)
					return
				}
			}
		})
	}
	wg.Wait()
	used := 0
	backends.Range(func(any, any) bool { used++; return true })
	if used == 0 || used > 2 {
		t.Errorf("20 clients used %d server connections, want at most 2", used)
	}
}

type dsnParts struct{ user, pass, addr string }

func (d *dsnParts) String() string {
	return "postgres://" + d.user + ":" + strings.ReplaceAll(d.pass, `"`, "%22") + "@" + d.addr + "/vigia?sslmode=disable"
}
