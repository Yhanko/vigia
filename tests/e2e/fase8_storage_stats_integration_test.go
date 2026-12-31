//go:build integration

package e2e_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// TestStorageStatsAsRuntimeRole proves vigia_app can read the snapshot (chunk
// ages included) but cannot forge a heartbeat.
func TestStorageStatsAsRuntimeRole(t *testing.T) {
	p := platformtest.Start(t, platformtest.Options{Plan: platformtest.PlanLimits{EventsPerDay: 100, OrgPerMinute: 100, KeyPerMinute: 100}})
	ctx := context.Background()

	if _, err := p.AdminPool.Exec(ctx, `INSERT INTO platform_heartbeats VALUES ('backup', now())`); err != nil {
		t.Fatal(err)
	}
	// One row creates one chunk.
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO issue_events (id, organization_id, project_id, issue_id, event_id, received_at, occurred_at, payload)
		VALUES (gen_random_uuid(), $1, gen_random_uuid(), gen_random_uuid(), repeat('a', 32), now(), now(), '{}')`, p.OrgID); err != nil {
		t.Fatalf("seed event: %v", err)
	}

	st, err := database.StorageStatsReader{Pool: p.Pool}.StorageStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.DatabaseBytes <= 0 || st.Connections < 1 || st.MaxConnections < 1 || st.Heartbeats["backup"].IsZero() || st.OldestChunk["issue_events"].IsZero() {
		t.Errorf("incomplete snapshot: %+v", st)
	}
	_, err = p.Pool.Exec(ctx, `UPDATE platform_heartbeats SET last_success_at = now()`)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("vigia_app changed a heartbeat: %v", err)
	}
}
