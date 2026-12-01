package metrics

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func scrape(t *testing.T, r *Registry) string {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape status %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

// TestHTTPMiddlewareUsesRouteTemplates guards cardinality: IDs in the path and
// unknown paths must not create new series.
func TestHTTPMiddlewareUsesRouteTemplates(t *testing.T) {
	reg := NewRegistry("api", "test")
	r := chi.NewRouter()
	r.Use(reg.HTTPMiddleware())
	r.Get("/api/{project_id}/envelope/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})

	for _, path := range []string{"/api/1/envelope/", "/api/2/envelope/", "/random-1", "/random-2"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PROPFIND", "/x", nil))

	out := scrape(t, reg)
	for _, want := range []string{
		`vigia_http_requests_total{code="429",method="GET",route="/api/{project_id}/envelope"} 2`,
		`vigia_http_requests_total{code="404",method="GET",route="unmatched"} 2`,
		`route="unmatched"`,
		`method="OTHER"`,
		`vigia_build_info{service="api",version="test"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
	for _, leaked := range []string{"/api/1/", "random-1", "PROPFIND"} {
		if strings.Contains(out, leaked) {
			t.Errorf("raw path or method %q leaked into labels", leaked)
		}
	}
}

type fakeQueue struct {
	samples []QueueSample
	err     error
}

func (f fakeQueue) QueueSnapshot(context.Context) ([]QueueSample, error) { return f.samples, f.err }

func TestQueueCollector(t *testing.T) {
	reg := NewRegistry("api", "test")
	reg.MustRegister(QueueCollector(fakeQueue{samples: []QueueSample{
		{Queue: "ingest", State: "available", Count: 42, OldestAge: 90 * time.Second},
		{Queue: "notifications", State: "discarded", Count: 3},
	}}))
	out := scrape(t, reg)
	for _, want := range []string{
		`vigia_queue_jobs{queue="ingest",state="available"} 42`,
		`vigia_queue_oldest_available_seconds{queue="ingest"} 90`,
		`vigia_queue_jobs{queue="notifications",state="discarded"} 3`,
		`vigia_queue_snapshot_up 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("scrape missing %q", want)
		}
	}

	down := NewRegistry("api", "test")
	down.MustRegister(QueueCollector(fakeQueue{err: errors.New("db down")}))
	if out := scrape(t, down); !strings.Contains(out, "vigia_queue_snapshot_up 0") {
		t.Error("a failed snapshot must report vigia_queue_snapshot_up 0")
	}
}
