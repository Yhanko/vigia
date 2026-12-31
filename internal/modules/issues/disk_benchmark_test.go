//go:build benchmark

package issues_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const benchmarkTimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

// TestIssueEventsDiskMeasurement_CTO52 measures real PostgreSQL/TimescaleDB
// disk usage (heap table, TOAST LZ4, and B-tree indexes separated) with
// >= 10,000 events across two realistic payload sizes (8 KiB per ADR-003 §6.2
// and 20 KiB matching the ingestion benchmark), projecting 5M events/month.
//
// Run with: go test -v -tags=benchmark -timeout=10m -run TestIssueEventsDiskMeasurement_CTO52 ./internal/modules/issues/...
func TestIssueEventsDiskMeasurement_CTO52(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	pgContainer, err := testcontainers.Run(ctx, benchmarkTimescaleImage,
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

	pgHost, _ := pgContainer.Host(ctx)
	pgPort, _ := pgContainer.MappedPort(ctx, "5432/tcp")
	adminDSN := "postgres://vigia_admin:test_admin_password@" + pgHost + ":" + pgPort.Port() + "/vigia?sslmode=disable"

	if err := database.EnsureRoles(ctx, adminDSN, "test_app_password"); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()

	appDSN := "postgres://vigia_app:test_app_password@" + pgHost + ":" + pgPort.Port() + "/vigia?sslmode=disable"
	appPool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	defer appPool.Close()

	orgID := uuid.New()
	projID := uuid.New()
	issueID := uuid.New()
	if _, err := adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'Bench Org', 'bench-org', 'active')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 9001, 'Bench API', 'bench-api', 'go', 'active')`, projID, orgID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if _, err := adminPool.Exec(ctx, `
		INSERT INTO issues (id, organization_id, project_id, fingerprint, title, first_seen, last_seen)
		VALUES ($1, $2, $3, decode(repeat('11', 32), 'hex'), 'Benchmark Issue', now(), now())
	`, issueID, orgID, projID); err != nil {
		t.Fatalf("seed issue: %v", err)
	}

	tid, err := database.ParseTenantID(orgID.String())
	if err != nil {
		t.Fatalf("parse tenant id: %v", err)
	}

	const eventCount = 10_000
	scenarios := []struct {
		name        string
		targetBytes int
	}{
		{name: "8KiB_synthetic_ADR003_6_2", targetBytes: 8 * 1024},
		{name: "20KiB_ingestion_benchmark", targetBytes: 20 * 1024},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			if _, err := adminPool.Exec(ctx, `TRUNCATE TABLE issue_events`); err != nil {
				t.Fatalf("truncate issue_events: %v", err)
			}

			baseTime := time.Now().UTC().Truncate(time.Second)
			var totalRawBytes int64
			const batchSize = 500

			for start := 0; start < eventCount; start += batchSize {
				end := min(start+batchSize, eventCount)
				if err := database.WithTenantTx(ctx, appPool, tid, func(tx pgx.Tx) error {
					batch := &pgx.Batch{}
					for i := start; i < end; i++ {
						payload := buildRealisticSentryPayload(i, sc.targetBytes)
						totalRawBytes += int64(len(payload))
						eventID := fmt.Sprintf("e%031x", i+1)
						ts := baseTime.Add(time.Duration(i) * time.Millisecond)
						tags := fmt.Sprintf(`{"runtime":"go","route":"/v1/orders","region":"ao-lua","shard":"%d"}`, i%16)
						batch.Queue(`
							INSERT INTO issue_events (
								id, organization_id, project_id, issue_id, event_id,
								environment, release, level, platform, payload_size,
								received_at, occurred_at, tags, payload
							) VALUES ($1,$2,$3,$4,$5,'production','api@2.4.0','error','go',$6,$7,$7,$8::jsonb,$9::jsonb)
						`, uuid.New(), orgID, projID, issueID, eventID, len(payload), ts, tags, payload)
					}
					br := tx.SendBatch(ctx, batch)
					for range end - start {
						if _, err := br.Exec(); err != nil {
							_ = br.Close()
							return err
						}
					}
					return br.Close()
				}); err != nil {
					t.Fatalf("insert batch %d..%d: %v", start, end, err)
				}
			}

			// Flush stats so PostgreSQL size functions reflect final disk state.
			if _, err := adminPool.Exec(ctx, `ANALYZE issue_events`); err != nil {
				t.Fatalf("analyze: %v", err)
			}

			var (
				rowCount   int64
				heapBytes  int64
				toastBytes int64
				indexBytes int64
				totalBytes int64
			)
			if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM issue_events`).Scan(&rowCount); err != nil {
				t.Fatalf("count rows: %v", err)
			}
			if rowCount != eventCount {
				t.Fatalf("expected %d rows, got %d", eventCount, rowCount)
			}

			if err := adminPool.QueryRow(ctx, `
				SELECT
					COALESCE(SUM(pg_relation_size(c.oid)), 0)::bigint AS heap_bytes,
					COALESCE(SUM(CASE WHEN c.reltoastrelid <> 0 THEN pg_total_relation_size(c.reltoastrelid) ELSE 0 END), 0)::bigint AS toast_bytes,
					COALESCE(SUM(pg_indexes_size(c.oid)), 0)::bigint AS index_bytes,
					COALESCE(SUM(pg_total_relation_size(c.oid)), 0)::bigint AS total_bytes
				FROM pg_class c
				JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = 'vigia_event_chunks'
				  AND c.relkind = 'r'
			`).Scan(&heapBytes, &toastBytes, &indexBytes, &totalBytes); err != nil {
				t.Fatalf("measure chunk sizes: %v", err)
			}

			avgRaw := float64(totalRawBytes) / float64(rowCount)
			heapPerEv := float64(heapBytes) / float64(rowCount)
			toastPerEv := float64(toastBytes) / float64(rowCount)
			indexPerEv := float64(indexBytes) / float64(rowCount)
			totalPerEv := float64(totalBytes) / float64(rowCount)
			proj5MGiB := (totalPerEv * 5_000_000.0) / (1024.0 * 1024.0 * 1024.0)

			t.Logf("CTO #52 [%s]: rows=%d avg_raw_payload=%.1f B | heap=%.1f B/ev (%.2f MiB) | toast_lz4=%.1f B/ev (%.2f MiB) | indexes=%.1f B/ev (%.2f MiB) | total=%.1f B/ev (%.2f MiB) | projected_5M_events=%.2f GiB",
				sc.name,
				rowCount,
				avgRaw,
				heapPerEv, float64(heapBytes)/(1024*1024),
				toastPerEv, float64(toastBytes)/(1024*1024),
				indexPerEv, float64(indexBytes)/(1024*1024),
				totalPerEv, float64(totalBytes)/(1024*1024),
				proj5MGiB,
			)
		})
	}
}

// buildRealisticSentryPayload constructs a realistic Sentry event JSON payload
// close to targetBytes with per-event variance (request IDs, user IDs, stack
// line numbers, breadcrumb messages) so LZ4 compression reflects real traffic.
func buildRealisticSentryPayload(idx, targetBytes int) []byte {
	type frame struct {
		Filename    string `json:"filename"`
		Function    string `json:"function"`
		Module      string `json:"module"`
		Lineno      int    `json:"lineno"`
		Colno       int    `json:"colno"`
		InApp       bool   `json:"in_app"`
		ContextLine string `json:"context_line"`
	}
	type breadcrumb struct {
		Timestamp string         `json:"timestamp"`
		Category  string         `json:"category"`
		Message   string         `json:"message"`
		Level     string         `json:"level"`
		Data      map[string]any `json:"data"`
	}

	frames := make([]frame, 0, 20)
	for f := range 20 {
		frames = append(frames, frame{
			Filename:    fmt.Sprintf("/srv/vigia/internal/modules/payments/handler_%02d.go", f),
			Function:    fmt.Sprintf("(*OrderProcessor).ExecuteStep%02d", f),
			Module:      fmt.Sprintf("github.com/acme/payments/step%02d", f),
			Lineno:      40 + (idx+f)%220,
			Colno:       12 + f%40,
			InApp:       f >= 5,
			ContextLine: fmt.Sprintf("if err := s.ledger.CommitTransfer(ctx, txID, amount_%d); err != nil { return fmt.Errorf(\"commit step %d: %%w\", err) }", idx%1000, f),
		})
	}

	crumbs := make([]breadcrumb, 0, 40)
	crumbCount := 12
	if targetBytes >= 16*1024 {
		crumbCount = 48
	}
	for c := range crumbCount {
		crumbs = append(crumbs, breadcrumb{
			Timestamp: time.Date(2026, 11, 28, 12, c%60, idx%60, 0, time.UTC).Format(time.RFC3339),
			Category:  "http.client",
			Message:   fmt.Sprintf("POST https://gateway.internal.ao/v2/transfers/%08x?attempt=%d&trace=%06x", idx*17+c, c%3+1, idx^c),
			Level:     "info",
			Data: map[string]any{
				"status_code": 200 + (c%5)*50,
				"duration_ms": 14 + (idx+c)%180,
				"request_id":  fmt.Sprintf("req-%06d-%02d", idx, c),
			},
		})
	}

	doc := map[string]any{
		"event_id":    fmt.Sprintf("e%031x", idx+1),
		"platform":    "go",
		"level":       "error",
		"environment": "production",
		"release":     "payments-api@2.4.0",
		"server_name": fmt.Sprintf("api-node-%02d.luanda.internal", idx%8),
		"user": map[string]any{
			"id": fmt.Sprintf("usr_%06d", idx%5000),
		},
		"tags": map[string]string{
			"runtime": "go1.27.4",
			"region":  "ao-lua-1",
			"route":   "/api/v2/transfers",
			"tenant":  fmt.Sprintf("org_%03d", idx%50),
		},
		"request": map[string]any{
			"url":    fmt.Sprintf("https://api.acme.ao/v2/transfers/%06d", idx),
			"method": "POST",
			"headers": map[string]string{
				"Accept":          "application/json",
				"Content-Type":    "application/json",
				"X-Request-Id":    fmt.Sprintf("req-%08x", idx),
				"X-Forwarded-For": fmt.Sprintf("10.20.%d.%d", (idx/250)%255, idx%255),
			},
		},
		"contexts": map[string]any{
			"runtime": map[string]any{"name": "go", "version": "go1.27.4", "goroutines": 48 + idx%120},
			"os":      map[string]any{"name": "linux", "kernel_version": "6.12.0-alpine"},
		},
		"exception": map[string]any{
			"values": []map[string]any{
				{
					"type":  "*pgconn.PgError",
					"value": fmt.Sprintf("ERROR: could not serialize access due to concurrent update on order %08x (SQLSTATE 40001)", idx),
					"stacktrace": map[string]any{
						"frames": frames,
					},
				},
			},
		},
		"breadcrumbs": map[string]any{
			"values": crumbs,
		},
	}

	raw, _ := json.Marshal(doc)
	if len(raw) < targetBytes {
		padNeeded := targetBytes - len(raw) - 24
		if padNeeded > 0 {
			// Realistic semi-structured extra context padding (not all zeros, so LZ4 is realistic).
			var sb strings.Builder
			sb.Grow(padNeeded)
			for i := 0; sb.Len() < padNeeded; i++ {
				fmt.Fprintf(&sb, "k%02d=val_%04x_%02d;", i%64, (idx*31+i*17)&0xffff, (idx+i)%97)
			}
			doc["extra"] = map[string]any{"diagnostic_trace": sb.String()[:padNeeded]}
			raw, _ = json.Marshal(doc)
		}
	}
	return raw
}
