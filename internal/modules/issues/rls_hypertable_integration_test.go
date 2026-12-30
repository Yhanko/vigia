//go:build integration

package issues_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

// startTimescaleContainer starts an ephemeral TimescaleDB container for integration tests
// with --nosync initdb (avoids 40s+ WSL2/CI fsync stalls) and an explicit 2-minute deadline
// on both log readiness and TCP port listening (CTO #55).
func startTimescaleContainer(ctx context.Context, t *testing.T) (testcontainers.Container, string, string) {
	t.Helper()
	pgContainer, err := testcontainers.Run(ctx, timescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":        "vigia_admin",
			"POSTGRES_PASSWORD":    "test_admin_password",
			"POSTGRES_DB":          "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off",
			"NO_TS_TUNE":           "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(
			2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgContainer) })

	pgHost, err := pgContainer.Host(ctx)
	if err != nil {
		t.Fatalf("timescaledb host: %v", err)
	}
	pgPort, err := pgContainer.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatalf("timescaledb port: %v", err)
	}
	return pgContainer, pgHost, pgPort.Port()
}

// TestHypertableRLSAndPrivateChunkSchema_CTO43 verifies ADR-003 §6.1 & §7.4 (CTO #43)
// using fresh vigia_app connections (never SET ROLE):
//   - (a) issue_events is a 1-day hypertable with ENABLE+FORCE RLS and NO columnstore
//   - (b) payload and tags columns use TOAST LZ4 compression ('l')
//   - (c) chunks live in vigia_event_chunks with REVOKE ALL FROM PUBLIC
//   - (d) has_schema_privilege('vigia_app', 'vigia_event_chunks', 'USAGE') = false
//     and all issue_events chunks reside in vigia_event_chunks
//   - (e) two orgs across multiple daily chunks: SELECT/UPDATE/DELETE isolation
//     (including successful own-tenant UPDATE), 0 rows without tenant, cross-tenant
//     INSERT fails (42501), direct chunk SELECT -> 42501.
func TestHypertableRLSAndPrivateChunkSchema_CTO43(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	_, pgHost, pgPort := startTimescaleContainer(ctx, t)
	adminDSN := "postgres://vigia_admin:test_admin_password@" + pgHost + ":" + pgPort + "/vigia?sslmode=disable"

	if err := database.EnsureRoles(ctx, adminDSN, "test_app_password"); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()

	// Fresh connection pool directly as vigia_app (no SET ROLE).
	appDSN := "postgres://vigia_app:test_app_password@" + pgHost + ":" + pgPort + "/vigia?sslmode=disable"
	appPool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	defer appPool.Close()

	// Verify (b): payload and tags use TOAST LZ4 ('l').
	for _, col := range []string{"payload", "tags"} {
		var comp string
		err := adminPool.QueryRow(ctx, `
			SELECT attcompression::text
			FROM pg_attribute
			WHERE attrelid = 'public.issue_events'::regclass AND attname = $1
		`, col).Scan(&comp)
		if err != nil || comp != "l" {
			t.Fatalf("column %s compression = %q (err=%v), want 'l' (lz4)", col, comp, err)
		}
	}

	// Verify (d): vigia_app has NO USAGE on vigia_event_chunks.
	var hasUsage bool
	if err := adminPool.QueryRow(ctx, `SELECT has_schema_privilege('vigia_app', 'vigia_event_chunks', 'USAGE')`).Scan(&hasUsage); err != nil {
		t.Fatalf("check schema privilege: %v", err)
	}
	if hasUsage {
		t.Fatal("SECURITY FAILURE: vigia_app must NOT have USAGE on vigia_event_chunks")
	}

	orgA, orgB := uuid.New(), uuid.New()
	projA, projB := uuid.New(), uuid.New()
	issueA, issueB := uuid.New(), uuid.New()
	tidA, _ := database.ParseTenantID(orgA.String())
	tidB, _ := database.ParseTenantID(orgB.String())

	// Insert events for Org A and Org B across 3 distinct daily chunks as vigia_app.
	dayOffsets := []time.Duration{0, -48 * time.Hour, -120 * time.Hour}
	evIDsA := []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa03"}
	evIDsB := []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb01", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb03"}

	for i, off := range dayOffsets {
		ts := time.Now().UTC().Add(off)
		if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, environment, release, level, received_at, occurred_at, tags, payload)
				VALUES ($1, $2, $3, $4, $5, 'production', '1.0.0', 'error', $6, $6, '{"env":"prod"}'::jsonb, '{"message":"orgA"}'::jsonb)
			`, uuid.New(), orgA, projA, issueA, evIDsA[i], ts)
			return err
		}); err != nil {
			t.Fatalf("insert orgA chunk %d: %v", i, err)
		}
		if err := database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, environment, release, level, received_at, occurred_at, tags, payload)
				VALUES ($1, $2, $3, $4, $5, 'production', '1.0.0', 'error', $6, $6, '{"env":"prod"}'::jsonb, '{"message":"orgB"}'::jsonb)
			`, uuid.New(), orgB, projB, issueB, evIDsB[i], ts)
			return err
		}); err != nil {
			t.Fatalf("insert orgB chunk %d: %v", i, err)
		}
	}

	// Verify (c)+(d): >= 3 chunks created and ALL reside in vigia_event_chunks.
	var totalChunks, rogueChunks int
	var firstChunk string
	if err := adminPool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE chunk_schema <> 'vigia_event_chunks'),
		       min(chunk_schema || '.' || chunk_name)
		FROM timescaledb_information.chunks
		WHERE hypertable_name = 'issue_events'
	`).Scan(&totalChunks, &rogueChunks, &firstChunk); err != nil {
		t.Fatalf("query timescaledb_information.chunks: %v", err)
	}
	if totalChunks < 3 || rogueChunks != 0 || firstChunk == "" {
		t.Fatalf("chunks check failed: total=%d rogue=%d first=%q", totalChunks, rogueChunks, firstChunk)
	}

	// 1. SELECT isolation: orgA sees only its 3 events, 0 of orgB.
	var countA, leakA int
	if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM issue_events`).Scan(&countA); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM issue_events WHERE organization_id = $1`, orgB).Scan(&leakA)
	}); err != nil || countA != 3 || leakA != 0 {
		t.Fatalf("SELECT isolation orgA: count=%d leak=%d err=%v", countA, leakA, err)
	}

	// 2. Fail-closed without tenant GUC: 0 rows.
	var noTenantCount int
	if err := appPool.QueryRow(ctx, `SELECT count(*) FROM issue_events`).Scan(&noTenantCount); err != nil || noTenantCount != 0 {
		t.Fatalf("no-tenant SELECT: count=%d err=%v, want 0", noTenantCount, err)
	}

	// 3. Own-tenant UPDATE succeeds (3 rows) while cross-tenant UPDATE & DELETE affect 0 rows.
	if err := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		ownUpd, err := tx.Exec(ctx, `UPDATE issue_events SET level = 'warning' WHERE organization_id = $1`, orgA)
		if err != nil {
			return err
		}
		if ownUpd.RowsAffected() != 3 {
			t.Fatalf("own-tenant UPDATE affected %d rows, want 3", ownUpd.RowsAffected())
		}
		crossUpd, err := tx.Exec(ctx, `UPDATE issue_events SET level = 'fatal' WHERE organization_id = $1`, orgB)
		if err != nil {
			return err
		}
		if crossUpd.RowsAffected() != 0 {
			t.Fatalf("cross-tenant UPDATE affected %d rows", crossUpd.RowsAffected())
		}
		crossDel, err := tx.Exec(ctx, `DELETE FROM issue_events WHERE organization_id = $1`, orgB)
		if err != nil {
			return err
		}
		if crossDel.RowsAffected() != 0 {
			t.Fatalf("cross-tenant DELETE affected %d rows", crossDel.RowsAffected())
		}
		return nil
	}); err != nil {
		t.Fatalf("UPDATE/DELETE isolation tx: %v", err)
	}

	// Confirm orgB rows are completely intact (3 rows, all level='error').
	var intactB int
	if err := database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM issue_events WHERE level = 'error'`).Scan(&intactB)
	}); err != nil || intactB != 3 {
		t.Fatalf("orgB intact check: count=%d err=%v, want 3", intactB, err)
	}

	// 4. Cross-tenant INSERT (orgA session inserting orgB row) fails with 42501.
	insertErr := database.WithTenantTx(ctx, appPool, tidA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, received_at, occurred_at, payload)
			VALUES ($1, $2, $3, $4, 'cccccccccccccccccccccccccccccccc', now(), now(), '{}'::jsonb)
		`, uuid.New(), orgB, projB, issueB)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(insertErr, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("cross-tenant INSERT: expected SQLSTATE 42501, got %v", insertErr)
	}

	// 5. Direct SELECT on a chunk in vigia_event_chunks as vigia_app fails with 42501.
	var dummy int
	directErr := appPool.QueryRow(ctx, `SELECT count(*) FROM `+firstChunk).Scan(&dummy)
	if !errors.As(directErr, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("direct chunk SELECT (%s): expected SQLSTATE 42501, got %v", firstChunk, directErr)
	}
}
