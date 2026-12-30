//go:build integration

package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// flakyEnqueuer fails while down is set, like a database that went away.
type flakyEnqueuer struct {
	RiverEnqueuer
	down atomic.Bool
}

func (f *flakyEnqueuer) EnqueueMetricBatch(ctx context.Context, args ProcessMetricBatchArgs) error {
	if f.down.Load() {
		return errors.New("queue is down")
	}
	return f.RiverEnqueuer.EnqueueMetricBatch(ctx, args)
}

func (f *flakyEnqueuer) EnqueueTelemetryEventBatch(ctx context.Context, args ProcessTelemetryEventBatchArgs) error {
	if f.down.Load() {
		return errors.New("queue is down")
	}
	return f.RiverEnqueuer.EnqueueTelemetryEventBatch(ctx, args)
}

// TestIdempotencyKeyNeverLosesData: a key counts as used only once its batch is
// stored, and requests racing with the same key store one batch (CTO #104).
func TestIdempotencyKeyNeverLosesData(t *testing.T) {
	ctx := context.Background()
	db := dbtest.Start(t)
	client, err := jobs.NewClient(jobs.ClientOptions{Pool: db.App, Role: jobs.RoleInsertOnly})
	if err != nil {
		t.Fatal(err)
	}
	enqueuer := &flakyEnqueuer{RiverEnqueuer: RiverEnqueuer{Client: client}}
	guard := newFakeGuard()
	svc, err := NewService(ServiceConfig{Store: &fakeStore{}, Guard: guard, Enqueuer: enqueuer})
	if err != nil {
		t.Fatal(err)
	}
	org := uuid.NewString()
	h, err := NewHandler(HandlerConfig{Service: svc, Auth: fakeAuth{creds: map[string]credentials.AuthenticatedCredential{
		"vg_ing_one": {ID: "c1", Kind: "ingest", OrganizationID: org, ProjectID: uuid.NewString(), Scopes: []string{string(credentials.ScopeIngest)}},
		"vg_ing_two": {ID: "c2", Kind: "ingest", OrganizationID: org, ProjectID: uuid.NewString(), Scopes: []string{string(credentials.ScopeIngest)}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	h.MountIngest(router)

	for _, stream := range []struct{ path, kind, body string }{
		{"/api/v1/ingest/metrics", ProcessMetricBatchArgs{}.Kind(), `{"schema_version":1,"metrics":[{"event_id":"e1","name":"cpu","type":"gauge","value":1}]}`},
		{"/api/v1/ingest/events", ProcessTelemetryEventBatchArgs{}.Kind(), `{"schema_version":1,"events":[{"event_id":"e1","event_type":"deploy","severity":"info","title":"Deploy"}]}`},
	} {
		t.Run(stream.kind, func(t *testing.T) {
			send := func(credential, key, body string) (int, bool) {
				req := httptest.NewRequest(http.MethodPost, stream.path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+credential)
				req.Header.Set("Content-Type", "application/json")
				if key != "" {
					req.Header.Set("Idempotency-Key", key)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				var out struct {
					Deduplicated bool `json:"deduplicated"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &out)
				return rec.Code, out.Deduplicated
			}
			jobCount := func() (n int) {
				t.Helper()
				if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = $1`, stream.kind).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			want := func(step string, code int, dup bool, wantCode int, wantDup bool, wantJobs int) {
				t.Helper()
				if n := jobCount(); code != wantCode || dup != wantDup || n != wantJobs {
					t.Errorf("%s: status=%d deduplicated=%v jobs=%d, want %d %v %d", step, code, dup, n, wantCode, wantDup, wantJobs)
				}
			}

			code, dup := send("vg_ing_one", "k1", `{"schema_version":`)
			want("broken body", code, dup, http.StatusBadRequest, false, 0)
			enqueuer.down.Store(true)
			code, dup = send("vg_ing_one", "k1", stream.body)
			want("queue down", code, dup, http.StatusServiceUnavailable, false, 0)
			enqueuer.down.Store(false)
			used := guard.eventCount[org]
			code, dup = send("vg_ing_one", "k1", stream.body)
			want("retry", code, dup, http.StatusAccepted, false, 1)
			code, dup = send("vg_ing_one", "k1", stream.body)
			want("repeated after success", code, dup, http.StatusAccepted, true, 1)
			code, dup = send("vg_ing_two", "k1", stream.body)
			want("same key in another project", code, dup, http.StatusAccepted, false, 2)

			var fresh atomic.Int32
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					if code, dup := send("vg_ing_one", "race", stream.body); code != http.StatusAccepted {
						t.Errorf("concurrent request: status %d", code)
					} else if !dup {
						fresh.Add(1)
					}
				})
			}
			wg.Wait()
			if n := jobCount(); n != 3 || fresh.Load() != 1 {
				t.Errorf("20 concurrent requests: jobs=%d accepted=%d, want 3 and 1", n, fresh.Load())
			}
			// Only the stored batches count towards the quota.
			if got := guard.eventCount[org] - used; stream.path == "/api/v1/ingest/events" && got != 3 {
				t.Errorf("quota used by %d events, want 3", got)
			}

			_, _ = send("vg_ing_one", "", stream.body)
			_, _ = send("vg_ing_one", "", stream.body)
			if n := jobCount(); n != 5 {
				t.Errorf("requests without a key: jobs=%d, want 5", n)
			}
		})
	}
}
