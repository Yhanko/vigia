//go:build integration

package metrics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

// TestIngestLimitCountsPoints covers CTO #111: ADR-007 limits points per
// minute and ADR-016 events per minute, not requests.
func TestIngestLimitCountsPoints(t *testing.T) {
	rdb := dbtest.StartRedis(t)
	clk := clock.NewFake(time.Now().UTC())
	limiter, err := ratelimit.NewRedisLimiter(rdb, clk)
	if err != nil {
		t.Fatal(err)
	}
	org, project := uuid.NewString(), uuid.NewString()
	key := func(n int) string { return fmt.Sprintf("vg_ing_key%d_%s", n, strings.Repeat("s", 40)) }
	creds := map[string]credentials.AuthenticatedCredential{}
	for n := range 4 {
		creds[key(n)] = credentials.AuthenticatedCredential{ID: fmt.Sprintf("cred-%d", n), OrganizationID: org, ProjectID: project, Kind: credentials.KindIngest}
	}
	creds[key(9)] = credentials.AuthenticatedCredential{ID: "cred-9", OrganizationID: uuid.NewString(), ProjectID: project, Kind: credentials.KindIngest}
	svc, err := NewService(ServiceConfig{Store: &fakeStore{}, Guard: newFakeGuard(), Enqueuer: &fakeEnqueuer{}, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Auth: fakeAuth{creds: creds}, Limiter: limiter, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	h.MountIngest(r)

	send := func(t *testing.T, path, key string, n int) *httptest.ResponseRecorder {
		t.Helper()
		item, list := `{"name":"cpu","type":"gauge","value":1}`, "metrics"
		if path == "events" {
			item, list = `{"event_type":"deploy","title":"x"}`, "events"
		}
		body := `{"` + list + `":[` + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + `]}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	fill := func(t *testing.T, path, key string, total int) {
		t.Helper()
		for total > 0 {
			n := min(total, 200)
			if rec := send(t, path, key, n); rec.Code != http.StatusAccepted {
				t.Fatalf("within the limit: status %d: %s", rec.Code, rec.Body.String())
			}
			total -= n
		}
	}
	refused := func(t *testing.T, path, key string, n int) {
		t.Helper()
		rec := send(t, path, key, n)
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("over the limit: status %d, Retry-After %q, want 429", rec.Code, rec.Header().Get("Retry-After"))
		}
	}

	t.Run("points per key and per organization", func(t *testing.T) {
		fill(t, "metrics", key(0), DefaultMetricsKeyRatePerMin-10)
		refused(t, "metrics", key(0), 11)
		fill(t, "metrics", key(0), 10) // a refused batch takes nothing
		refused(t, "metrics", key(0), 1)
		fill(t, "metrics", key(1), DefaultMetricsOrgRatePerMin-DefaultMetricsKeyRatePerMin)
		refused(t, "metrics", key(2), 1)
		fill(t, "metrics", key(9), 1) // another organization
	})
	t.Run("the limit opens again", func(t *testing.T) {
		clk.Advance(2 * time.Minute)
		fill(t, "metrics", key(0), 100)
	})
	t.Run("events", func(t *testing.T) {
		fill(t, "events", key(0), DefaultEventsKeyRatePerMin)
		refused(t, "events", key(0), 1)
		fill(t, "events", key(1), DefaultEventsOrgRatePerMin-DefaultEventsKeyRatePerMin)
		refused(t, "events", key(2), 1)
	})
}
