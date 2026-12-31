//go:build integration

package security_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

// TestAutomaticEncryptedBackup (TASKS 2.9 go-live): the compose "backup"
// service image dumps the real schema, encrypts it with the age PUBLIC key
// only, applies retention, reports freshness through its healthcheck, refuses
// a bad recipient without touching existing backups, and the file it wrote
// restores into a fresh database with the tenant data and RLS intact.
func TestAutomaticEncryptedBackup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	nw, err := network.New(ctx)
	if err != nil {
		t.Fatalf("network: %v", err)
	}
	t.Cleanup(func() { _ = nw.Remove(context.Background()) })

	const pgPassword = "backup-test-admin-password"
	db, err := testcontainers.Run(ctx, timescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER": "vigia", "POSTGRES_PASSWORD": pgPassword, "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync", "NO_TS_TUNE": "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start db: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(db) })

	host, _ := db.Host(ctx)
	port, _ := db.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia:%s@%s:%s/vigia?sslmode=disable", pgPassword, host, port.Port())
	if err := database.EnsureRoles(ctx, adminDSN, "backup-test-app-password"); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	pool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 2, StatementTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	orgName := "Backup Org " + uuid.NewString()[:8]
	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, $2, 'backup-org', 'active')`, uuid.New(), orgName); err != nil {
		t.Fatalf("seed org: %v", err)
	}

	// The age key pair: only the public half goes into the container.
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "backup-private.key")
	if out, err := exec.CommandContext(ctx, "go", "run", "filippo.io/age/cmd/age-keygen@v1.2.1", "-o", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen: %v (%s)", err, out)
	}
	pubKey := agePublicKey(t, keyPath)
	writeFile(t, filepath.Join(tmp, "postgres_password"), pgPassword)
	writeFile(t, filepath.Join(tmp, "recipient"), pubKey)
	writeFile(t, filepath.Join(tmp, "bad_recipient"), "not-an-age-key")

	runBackup := func(recipientFile, script string) (int, string, testcontainers.Container) {
		t.Helper()
		ctr, rErr := testcontainers.Run(ctx, "",
			testcontainers.WithDockerfile(testcontainers.FromDockerfile{
				Context:    "../..",
				Dockerfile: "infrastructure/docker/backup/Dockerfile",
				Repo:       "vigia-backup-test",
				Tag:        "it",
				KeepImage:  true,
			}),
			network.WithNetwork([]string{"backup"}, nw),
			testcontainers.WithEnv(map[string]string{"PGHOST": "db", "BACKUP_RETENTION_DAYS": "14"}),
			testcontainers.WithFiles(
				testcontainers.ContainerFile{HostFilePath: filepath.Join(tmp, "postgres_password"), ContainerFilePath: "/run/secrets/postgres_password", FileMode: 0o444},
				testcontainers.ContainerFile{HostFilePath: filepath.Join(tmp, recipientFile), ContainerFilePath: "/run/secrets/backup_age_recipient", FileMode: 0o444},
			),
			testcontainers.WithEntrypoint("sh", "-c", script),
			testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(5*time.Minute)),
		)
		if rErr != nil {
			t.Fatalf("run backup container: %v", rErr)
		}
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })
		state, sErr := ctr.State(ctx)
		if sErr != nil {
			t.Fatalf("backup container state: %v", sErr)
		}
		logs, _ := ctr.Logs(ctx)
		raw, _ := io.ReadAll(logs)
		return state.ExitCode, string(raw), ctr
	}

	// 1. One run with an expired backup already in the volume.
	const expired = "vigia_20200101T000000Z.dump.age"
	code, logs, ctr := runBackup("recipient",
		`touch -d "2020-01-01 00:00:00" /backups/`+expired+` &&
		 /usr/local/bin/vigia-backup.sh once &&
		 /usr/local/bin/vigia-backup.sh check &&
		 ls /backups`)
	t.Logf("backup container output:\n%s", logs)
	if code != 0 {
		t.Fatalf("backup run exited with %d", code)
	}
	name := regexp.MustCompile(`file=(vigia_\d{8}T\d{6}Z\.dump\.age)`).FindStringSubmatch(logs)
	if name == nil {
		t.Fatal("no successful backup in the logs")
	}
	if !strings.Contains(logs, "retention removed "+expired) || strings.Contains(logs, expired+"\n") {
		t.Fatal("retention did not remove the expired backup")
	}
	if !strings.Contains(logs, "last successful backup") {
		t.Fatal("healthcheck did not report the fresh backup")
	}

	// The platform can see the backup age (vigia_heartbeat_age_seconds).
	if _, hb := execIn(ctx, t, db, []string{"psql", "-U", "vigia", "-d", "vigia", "-tAc",
		"SELECT 'fresh' FROM platform_heartbeats WHERE name = 'backup' AND last_success_at > now() - interval '10 minutes'"}); !strings.Contains(hb, "fresh") {
		t.Fatalf("backup heartbeat not recorded: %q", hb)
	}

	// 2. The file is age ciphertext, not a readable dump.
	rc, err := ctr.CopyFileFromContainer(ctx, "/backups/"+name[1])
	if err != nil {
		t.Fatalf("copy backup out: %v", err)
	}
	encrypted, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !strings.HasPrefix(string(encrypted), "age-encryption.org/v1") || strings.Contains(string(encrypted), orgName) {
		t.Fatal("backup is not age-encrypted or leaks tenant data in clear")
	}
	encPath := filepath.Join(tmp, name[1])
	writeFile(t, encPath, string(encrypted))

	// 3. Restore it (private key from the "vault") into a fresh database.
	dumpPath := filepath.Join(tmp, "restore.dump")
	if out, err := exec.CommandContext(ctx, "go", "run", "filippo.io/age/cmd/age@v1.2.1", "-d", "-i", keyPath, "-o", dumpPath, encPath).CombinedOutput(); err != nil {
		t.Fatalf("age decrypt: %v (%s)", err, out)
	}
	if err := db.CopyFileToContainer(ctx, dumpPath, "/tmp/restore.dump", 0o444); err != nil {
		t.Fatalf("copy dump in: %v", err)
	}
	for _, cmd := range [][]string{
		{"createdb", "-U", "vigia", "restored"},
		{"pg_restore", "-U", "vigia", "-d", "restored", "--exit-on-error", "/tmp/restore.dump"},
	} {
		if exit, out := execIn(ctx, t, db, cmd); exit != 0 {
			t.Fatalf("%v exited %d: %s", cmd, exit, out)
		}
	}
	_, out := execIn(ctx, t, db, []string{"psql", "-U", "vigia", "-d", "restored", "-tAc",
		"SELECT name FROM organizations UNION ALL SELECT relname || ':' || relforcerowsecurity FROM pg_class WHERE relname = 'issues'"})
	if !strings.Contains(out, orgName) || !strings.Contains(out, "issues:t") {
		t.Fatalf("restored database is missing the tenant row or the forced RLS: %q", out)
	}

	// 4. A bad recipient fails loudly and leaves no file behind.
	code, logs, _ = runBackup("bad_recipient", `/usr/local/bin/vigia-backup.sh once; echo "exit=$?"; ls /backups | wc -l`)
	if code != 0 || !strings.Contains(logs, "exit=1") || !strings.Contains(logs, "does not hold an age public key") {
		t.Fatalf("bad recipient: container exit %d, logs:\n%s", code, logs)
	}
	if !strings.HasSuffix(strings.TrimSpace(logs), "0") {
		t.Fatalf("bad recipient must not write any file, logs:\n%s", logs)
	}
	// And an empty volume is unhealthy.
	code, logs, _ = runBackup("recipient", `/usr/local/bin/vigia-backup.sh check`)
	if code == 0 || !strings.Contains(logs, "no successful backup yet") {
		t.Fatalf("check on an empty volume: exit %d, logs: %s", code, logs)
	}
}

func agePublicKey(t *testing.T, keyPath string) string {
	t.Helper()
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read age key: %v", err)
	}
	m := regexp.MustCompile(`(?m)^# public key: (age1[0-9a-z]+)$`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("age key file has no public key line")
	}
	return m[1]
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func execIn(ctx context.Context, t *testing.T, ctr testcontainers.Container, cmd []string) (int, string) {
	t.Helper()
	code, r, err := ctr.Exec(ctx, cmd)
	if err != nil {
		t.Fatalf("exec %v: %v", cmd, err)
	}
	out, _ := io.ReadAll(r)
	return code, string(out)
}
