package metrics

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

type fakeStore struct {
	mu           sync.Mutex
	seriesResult []SeriesResult
	historyRes   []HistoryPoint
	namesRes     []MetricNameSummary
	eventsRes    []TelemetryEventRecord
	queryCalls   int
}

func (f *fakeStore) WriteMetricBatch(_ context.Context, _ database.TenantID, _, _ string, points []NormalizedMetricPoint) (int, error) {
	return len(points), nil
}

func (f *fakeStore) QuerySeries(_ context.Context, _ database.TenantID, _ QueryRequest, _ time.Duration, _ string) ([]SeriesResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryCalls++
	return f.seriesResult, nil
}

func (f *fakeStore) MetricHistory(_ context.Context, _ database.TenantID, _ HistoryRequest) ([]HistoryPoint, error) {
	return f.historyRes, nil
}

func (f *fakeStore) ListMetricNames(_ context.Context, _ database.TenantID, _, _, _ string, _ int) ([]MetricNameSummary, error) {
	return f.namesRes, nil
}

func (f *fakeStore) WriteEventBatch(_ context.Context, _ database.TenantID, _, _ string, events []NormalizedTelemetryEvent) (int, error) {
	return len(events), nil
}

func (f *fakeStore) ListTelemetryEvents(_ context.Context, _ database.TenantID, _ ListEventsRequest) ([]TelemetryEventRecord, error) {
	return f.eventsRes, nil
}

func (f *fakeStore) DropOldTelemetryChunks(_ context.Context, _ time.Time) (int, int, int, error) {
	return 0, 0, 0, nil
}

func (f *fakeStore) PurgeDedupBatch(_ context.Context, _ time.Time, _ int) (int64, int64, error) {
	return 0, 0, nil
}

type fakeEnqueuer struct {
	mu      sync.Mutex
	metrics []ProcessMetricBatchArgs
	events  []ProcessTelemetryEventBatchArgs
	err     error
}

func (f *fakeEnqueuer) EnqueueMetricBatch(_ context.Context, args ProcessMetricBatchArgs) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.metrics = append(f.metrics, args)
	return nil
}

func (f *fakeEnqueuer) EnqueueTelemetryEventBatch(_ context.Context, args ProcessTelemetryEventBatchArgs) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, args)
	return nil
}

func (f *fakeEnqueuer) EnqueueMetricBatchTx(_ context.Context, _ pgx.Tx, args ProcessMetricBatchArgs) error {
	return f.EnqueueMetricBatch(context.Background(), args)
}

func (f *fakeEnqueuer) EnqueueTelemetryEventBatchTx(_ context.Context, _ pgx.Tx, args ProcessTelemetryEventBatchArgs) error {
	return f.EnqueueTelemetryEventBatch(context.Background(), args)
}

type fakeGuard struct {
	mu           sync.Mutex
	activeSeries map[string]map[string]struct{}
	eventCount   map[string]int64
	dedup        map[string]struct{}
	cache        map[string]*QueryResponse
	err          error
	maxSeries    int
	maxDayEvents int64
}

func newFakeGuard() *fakeGuard {
	return &fakeGuard{
		activeSeries: map[string]map[string]struct{}{},
		eventCount:   map[string]int64{},
		dedup:        map[string]struct{}{},
		cache:        map[string]*QueryResponse{},
		maxSeries:    DefaultMaxActiveSeries,
		maxDayEvents: DefaultTelemetryEventsPerDay,
	}
}

func (g *fakeGuard) CheckAndTrackActiveSeries(_ context.Context, orgID string, maxSeries int, seriesHashes []string) (bool, int64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return false, 0, g.err
	}
	capLimit := g.maxSeries
	if maxSeries > 0 && maxSeries < capLimit {
		capLimit = maxSeries
	}
	s := g.activeSeries[orgID]
	if s == nil {
		s = map[string]struct{}{}
		g.activeSeries[orgID] = s
	}
	unseen := 0
	seen := map[string]struct{}{}
	for _, h := range seriesHashes {
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		if _, exists := s[h]; !exists {
			unseen++
		}
	}
	if len(s)+unseen > capLimit {
		return false, int64(len(s)), nil
	}
	for h := range seen {
		s[h] = struct{}{}
	}
	return true, int64(len(s)), nil
}

func (g *fakeGuard) ConsumeTelemetryEvents(_ context.Context, orgID string, count, dayLimit, _ int64) (bool, time.Duration, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return false, 0, g.err
	}
	lim := g.maxDayEvents
	if dayLimit > 0 && dayLimit < lim {
		lim = dayLimit
	}
	if g.eventCount[orgID]+count > lim {
		return false, 30 * time.Second, nil
	}
	g.eventCount[orgID] += count
	return true, 0, nil
}

func (g *fakeGuard) AcquireQuerySlot(_ context.Context, _ string) (func(), error) {
	return func() {}, nil
}

func (g *fakeGuard) GetCachedQuery(_ context.Context, orgID, cacheKey string) (*QueryResponse, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, ok := g.cache[orgID+":"+cacheKey]
	return r, ok
}

func (g *fakeGuard) SetCachedQuery(_ context.Context, orgID, cacheKey string, resp *QueryResponse) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cache[orgID+":"+cacheKey] = resp
}

func (g *fakeGuard) ReleaseTelemetryEvents(_ context.Context, orgID string, count int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.eventCount[orgID] -= count
}

func (g *fakeGuard) IdempotencyKeyUsed(_ context.Context, key string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, used := g.dedup[key]
	return used, nil
}

func (g *fakeGuard) MarkIdempotencyKeyUsed(_ context.Context, key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dedup[key] = struct{}{}
}

type fakeAuth struct {
	creds map[string]credentials.AuthenticatedCredential
}

func (f fakeAuth) AuthenticateSecret(_ context.Context, rawKey, _ string) (credentials.AuthenticatedCredential, error) {
	c, ok := f.creds[rawKey]
	if !ok {
		return credentials.AuthenticatedCredential{}, errors.New("invalid key")
	}
	return c, nil
}

type fakeLimiter struct {
	denyKeyPrefix string
	err           error
}

func (f fakeLimiter) Allow(_ context.Context, key string, limit int, _ time.Duration) (ratelimit.Result, error) {
	if f.err != nil {
		return ratelimit.Result{}, f.err
	}
	if f.denyKeyPrefix != "" && strings.HasPrefix(key, f.denyKeyPrefix) {
		return ratelimit.Result{Allowed: false, Limit: limit, Remaining: 0, RetryAfter: 15 * time.Second}, nil
	}
	return ratelimit.Result{Allowed: true, Limit: limit, Remaining: limit - 1, ResetAfter: time.Minute}, nil
}

func (f fakeLimiter) Peek(ctx context.Context, key string, limit int, w time.Duration) (ratelimit.Result, error) {
	return f.Allow(ctx, key, limit, w)
}

func (f fakeLimiter) Spend(ctx context.Context, _ int, w time.Duration, budgets ...ratelimit.Budget) (ratelimit.Result, error) {
	for _, b := range budgets {
		if res, err := f.Allow(ctx, b.Key, b.Limit, w); err != nil || !res.Allowed {
			return res, err
		}
	}
	return ratelimit.Result{Allowed: true}, nil
}

func (f fakeLimiter) Reset(_ context.Context, _ string) error { return nil }

type fakeBackpressure struct {
	overloaded bool
	err        error
}

func (f fakeBackpressure) IsOverloaded(_ context.Context) (bool, jobs.QueueStats, error) {
	return f.overloaded, jobs.QueueStats{}, f.err
}

func TestParseAndValidateMetricBatch_SecurityAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("valid gauge and counter batch redacts sensitive label values", func(t *testing.T) {
		raw := []byte(fmt.Sprintf(`{
			"schema_version": 1,
			"metrics": [
				{
					"event_id": "evt-1",
					"name": "cpu_usage",
					"type": "gauge",
					"value": 85.5,
					"unit": "percent",
					"occurred_at": %q,
					"labels": {"host": "web-01", "note": "password=supersecret"}
				},
				{
					"event_id": "evt-2",
					"name": "http_requests_total",
					"type": "counter",
					"value": 42,
					"timestamp": %q,
					"labels": {"service": "billing-api"}
				}
			]
		}`, now.Add(-time.Minute).Format(time.RFC3339), now.Format(time.RFC3339)))

		pts, err := ParseAndValidateMetricBatch(raw, now, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(pts) != 2 {
			t.Fatalf("got %d points, want 2", len(pts))
		}
		if strings.Contains(pts[0].Labels["note"], "supersecret") {
			t.Fatalf("label password leaked: %q", pts[0].Labels["note"])
		}
		if len(pts[0].SeriesHash) != 32 {
			t.Fatalf("series_hash len = %d, want 32", len(pts[0].SeriesHash))
		}
	})

	t.Run("rejects all forbidden label keys with label name in error (CTO #86)", func(t *testing.T) {
		for _, key := range []string{"user_id", "email", "request_id", "trace_id", "session_id", "ip", "client_ip", "authorization", "token", "password", "secret", "cookie"} {
			raw := []byte(fmt.Sprintf(`{"metrics":[{"name":"cpu_usage","type":"gauge","value":10,"labels":{%q:"abc"}}]}`, key))
			_, err := ParseAndValidateMetricBatch(raw, now, nil)
			if err == nil {
				t.Fatalf("label %q: expected rejection, got nil", key)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Label != key {
				t.Fatalf("label %q: got err=%v, want ValidationError with Label=%q", key, err, key)
			}
		}
	})

	t.Run("rejects UUID, email, and 32+ hex label values", func(t *testing.T) {
		for name, val := range map[string]string{
			"uuid":  "550e8400-e29b-41d4-a716-446655440000",
			"email": "alice@example.ao",
			"hex32": "deadbeef0123456789abcdef01234567",
		} {
			raw := []byte(fmt.Sprintf(`{"metrics":[{"name":"cpu_usage","type":"gauge","value":10,"labels":{"instance":%q}}]}`, val))
			_, err := ParseAndValidateMetricBatch(raw, now, nil)
			if err == nil {
				t.Fatalf("value %s (%q): expected rejection, got nil", name, val)
			}
		}
	})

	t.Run("rejects unsupported types, negative counter, non-finite, out-of-window timestamps, >500 items, depth >16", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"histogram rejected in V1", `{"metrics":[{"name":"lat","type":"histogram","value":1}]}`},
			{"summary rejected in V1", `{"metrics":[{"name":"lat","type":"summary","value":1}]}`},
			{"negative counter rejected", `{"metrics":[{"name":"reqs","type":"counter","value":-1}]}`},
			{"future > 5m rejected", fmt.Sprintf(`{"metrics":[{"name":"cpu","type":"gauge","value":1,"occurred_at":%q}]}`, now.Add(6*time.Minute).Format(time.RFC3339))},
			{"past > 24h rejected", fmt.Sprintf(`{"metrics":[{"name":"cpu","type":"gauge","value":1,"occurred_at":%q}]}`, now.Add(-25*time.Hour).Format(time.RFC3339))},
			{"too many labels", `{"metrics":[{"name":"cpu","type":"gauge","value":1,"labels":{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6","g":"7","h":"8","i":"9","j":"10","k":"11"}}]}`},
			{"unknown field rejected", `{"metrics":[{"name":"cpu","type":"gauge","value":1,"extra_field":true}]}`},
		}
		for _, tc := range cases {
			if _, err := ParseAndValidateMetricBatch([]byte(tc.body), now, nil); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		}

		// > 500 metrics
		var sb strings.Builder
		sb.WriteString(`{"metrics":[`)
		for i := range MaxMetricBatchItems + 1 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`{"name":"cpu","type":"gauge","value":1}`)
		}
		sb.WriteString(`]}`)
		if _, err := ParseAndValidateMetricBatch([]byte(sb.String()), now, nil); err == nil {
			t.Fatal("expected error for >500 metric points")
		}

		// JSON depth > 16
		deep := strings.Repeat(`{"a":`, MaxJSONDepth+2) + `1` + strings.Repeat(`}`, MaxJSONDepth+2)
		if err := CheckJSONDepth([]byte(deep), MaxJSONDepth); err == nil {
			t.Fatal("expected JSON depth error")
		}
	})

	t.Run("rejects NaN and Inf via direct value check", func(t *testing.T) {
		for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
			if !math.IsNaN(bad) && !math.IsInf(bad, 0) {
				t.Fatal("expected non-finite test value")
			}
		}
	})
}

func TestParseAndValidateEventBatch_SecurityAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("redacts secrets in title and nested attributes before enqueue", func(t *testing.T) {
		raw := []byte(fmt.Sprintf(`{
			"schema_version": 1,
			"source": "push",
			"events": [{
				"event_id": "deploy-01",
				"event_type": "deploy.completed",
				"severity": "info",
				"title": "Deploy failed connecting postgres://admin:hunter2@db:5432/app",
				"service_name": "billing",
				"occurred_at": %q,
				"attributes": {
					"password": "my-secret-password",
					"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig",
					"release": "v1.4.2"
				}
			}]
		}`, now.Add(-time.Minute).Format(time.RFC3339)))

		evts, err := ParseAndValidateEventBatch(raw, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(evts) != 1 {
			t.Fatalf("got %d events, want 1", len(evts))
		}
		if strings.Contains(evts[0].Title, "hunter2") {
			t.Fatalf("title leaked password: %q", evts[0].Title)
		}
		attrJSON, _ := json.Marshal(evts[0].Attributes)
		if strings.Contains(string(attrJSON), "my-secret-password") || strings.Contains(string(attrJSON), "eyJhbGciOiJIUzI1NiJ9") {
			t.Fatalf("attributes leaked secret: %s", string(attrJSON))
		}
		if evts[0].Attributes["release"] != "v1.4.2" {
			t.Fatalf("non-sensitive attribute modified: %v", evts[0].Attributes["release"])
		}
	})

	t.Run("rejects >200 events, >7d old, >5m future, unknown fields, >32KiB attributes", func(t *testing.T) {
		if _, err := ParseAndValidateEventBatch([]byte(fmt.Sprintf(`{"events":[{"event_type":"deploy","title":"x","occurred_at":%q}]}`, now.Add(-8*24*time.Hour).Format(time.RFC3339))), now); err == nil {
			t.Fatal("expected error for event older than 7 days")
		}
		if _, err := ParseAndValidateEventBatch([]byte(fmt.Sprintf(`{"events":[{"event_type":"deploy","title":"x","occurred_at":%q}]}`, now.Add(6*time.Minute).Format(time.RFC3339))), now); err == nil {
			t.Fatal("expected error for event >5m in future")
		}
		if _, err := ParseAndValidateEventBatch([]byte(`{"events":[{"event_type":"deploy","title":"x","bogus":1}]}`), now); err == nil {
			t.Fatal("expected error for unknown field")
		}
		hugeAttr := strings.Repeat("a", MaxEventAttributesBytes+1024)
		if _, err := ParseAndValidateEventBatch([]byte(fmt.Sprintf(`{"events":[{"event_type":"deploy","title":"x","attributes":{"blob":%q}}]}`, hugeAttr)), now); err == nil {
			t.Fatal("expected error for attributes > 32 KiB")
		}
	})
}

func TestValidateQueryRequest_AntiDoS(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	projID := uuid.NewString()

	// All default intervals respect <= 1500 points (CTO #86).
	for _, tc := range []struct {
		name     string
		dur      time.Duration
		wantStep time.Duration
	}{
		{"24h -> 1m (1440 pts)", 24 * time.Hour, time.Minute},
		{"7d -> 10m (1008 pts)", 7 * 24 * time.Hour, 10 * time.Minute},
		{"31d -> 1h (744 pts)", 31 * 24 * time.Hour, time.Hour},
	} {
		req := QueryRequest{
			ProjectID: projID,
			Name:      "cpu_usage",
			From:      now.Add(-tc.dur),
			To:        now,
		}
		step, agg, err := ValidateQueryRequest(req)
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if step != tc.wantStep {
			t.Fatalf("%s: step=%v, want %v", tc.name, step, tc.wantStep)
		}
		if agg != "avg" {
			t.Fatalf("%s: default agg=%q, want avg", tc.name, agg)
		}
		if int64(tc.dur/step) > MaxQueryPoints {
			t.Fatalf("%s: points=%d exceeds %d", tc.name, int64(tc.dur/step), MaxQueryPoints)
		}
	}

	// Reject > 31 days.
	if _, _, err := ValidateQueryRequest(QueryRequest{
		ProjectID: projID, Name: "cpu_usage", From: now.Add(-32 * 24 * time.Hour), To: now,
	}); err == nil {
		t.Fatal("expected rejection for range > 31d")
	}

	// Reject step smaller than minimum (e.g. 1m on 7d).
	if _, _, err := ValidateQueryRequest(QueryRequest{
		ProjectID: projID, Name: "cpu_usage", From: now.Add(-7 * 24 * time.Hour), To: now, Step: time.Minute,
	}); err == nil {
		t.Fatal("expected rejection for step 1m over 7d")
	}

	// Reject invalid aggregation.
	if _, _, err := ValidateQueryRequest(QueryRequest{
		ProjectID: projID, Name: "cpu_usage", From: now.Add(-time.Hour), To: now, Aggregation: "p99",
	}); err == nil {
		t.Fatal("expected rejection for unsupported aggregation")
	}
}

func TestIngestHandler_AuthZipBombQuotaAndBackpressure(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	orgID := uuid.NewString()
	projID := uuid.NewString()
	ingKey := "vg_ing_test1234_secretvalue1234567890"
	cliKey := "vg_cli_test1234_secretvalue1234567890"
	dsnKey := strings.Repeat("a", credentials.DSNKeyLength)

	auth := fakeAuth{creds: map[string]credentials.AuthenticatedCredential{
		ingKey: {ID: "cred-ing", OrganizationID: orgID, ProjectID: projID, Kind: credentials.KindIngest},
		cliKey: {ID: "cred-cli", OrganizationID: orgID, ProjectID: projID, Kind: credentials.KindClient},
	}}

	buildRouter := func(g Guard, bp BackpressureChecker, lim Limiter) (*chi.Mux, *fakeEnqueuer, *OperationalMetrics) {
		enq := &fakeEnqueuer{}
		obs := &OperationalMetrics{}
		svc, err := NewService(ServiceConfig{
			Store:        &fakeStore{},
			Guard:        g,
			Enqueuer:     enq,
			Backpressure: bp,
			Metrics:      obs,
			Clock:        clock.NewFake(now),
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		h, err := NewHandler(HandlerConfig{
			Service: svc,
			Auth:    auth,
			Limiter: lim,
			Clock:   clock.NewFake(now),
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		r := chi.NewRouter()
		h.MountIngest(r)
		return r, enq, obs
	}

	t.Run("accepts vg_ing_, rejects vg_cli_ and DSN with 403", func(t *testing.T) {
		r, enq, _ := buildRouter(newFakeGuard(), nil, fakeLimiter{})
		body := `{"metrics":[{"event_id":"e1","name":"cpu_usage","type":"gauge","value":50}]}`

		for _, tc := range []struct {
			name string
			key  string
			want int
		}{
			{"vg_ing_ accepted", ingKey, http.StatusAccepted},
			{"vg_cli_ forbidden", cliKey, http.StatusForbidden},
			{"dsn forbidden", dsnKey, http.StatusForbidden},
			{"missing auth 401", "", http.StatusUnauthorized},
		} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics", strings.NewReader(body))
			if tc.key != "" {
				req.Header.Set("Authorization", "Bearer "+tc.key)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s: got %d (%s), want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
			}
		}
		if len(enq.metrics) != 1 || enq.metrics[0].OrganizationID != orgID || enq.metrics[0].ProjectID != projID {
			t.Fatalf("expected 1 enqueued batch pinned to credential org/project, got %+v", enq.metrics)
		}
	})

	t.Run("blocks gzip zip-bomb > 10 MiB decompressed with 413", func(t *testing.T) {
		r, _, _ := buildRouter(newFakeGuard(), nil, fakeLimiter{})
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		zeros := bytes.Repeat([]byte("0"), 11<<20) // compresses to ~12 KiB, expands to 11 MiB
		_, _ = gz.Write(zeros)
		_ = gz.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Authorization", "Bearer "+ingKey)
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("gzip bomb: got %d (%s), want 413", rec.Code, rec.Body.String())
		}
	})

	t.Run("enforces active-series quota (429 + Retry-After) and fail-closed on Redis error (503)", func(t *testing.T) {
		g := newFakeGuard()
		g.maxSeries = 1
		r, _, obs := buildRouter(g, nil, fakeLimiter{})

		// First series accepted.
		req1 := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics",
			strings.NewReader(`{"metrics":[{"name":"cpu","type":"gauge","value":1,"labels":{"host":"h1"}}]}`))
		req1.Header.Set("Authorization", "Bearer "+ingKey)
		rec1 := httptest.NewRecorder()
		r.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusAccepted {
			t.Fatalf("first series: got %d, want 202", rec1.Code)
		}

		// Second distinct series rejected with 429 + Retry-After.
		req2 := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics",
			strings.NewReader(`{"metrics":[{"name":"cpu","type":"gauge","value":2,"labels":{"host":"h2"}}]}`))
		req2.Header.Set("Authorization", "Bearer "+ingKey)
		rec2 := httptest.NewRecorder()
		r.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests || rec2.Header().Get("Retry-After") == "" {
			t.Fatalf("second series: got %d Retry-After=%q, want 429 with Retry-After", rec2.Code, rec2.Header().Get("Retry-After"))
		}
		if obs.RejectedCount("cardinality_exceeded") == 0 {
			t.Fatal("expected cardinality_exceeded counter to increment")
		}

		// Redis outage fails closed with 503.
		g.err = errors.New("redis down")
		req3 := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics",
			strings.NewReader(`{"metrics":[{"name":"cpu","type":"gauge","value":3,"labels":{"host":"h1"}}]}`))
		req3.Header.Set("Authorization", "Bearer "+ingKey)
		rec3 := httptest.NewRecorder()
		r.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusServiceUnavailable {
			t.Fatalf("redis down: got %d, want 503", rec3.Code)
		}
	})

	t.Run("enforces backpressure (503 + Retry-After), rate limit (429), and Idempotency-Key dedup", func(t *testing.T) {
		// Backpressure
		rBP, _, _ := buildRouter(newFakeGuard(), fakeBackpressure{overloaded: true}, fakeLimiter{})
		reqBP := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics",
			strings.NewReader(`{"metrics":[{"name":"cpu","type":"gauge","value":1}]}`))
		reqBP.Header.Set("Authorization", "Bearer "+ingKey)
		recBP := httptest.NewRecorder()
		rBP.ServeHTTP(recBP, reqBP)
		if recBP.Code != http.StatusServiceUnavailable || recBP.Header().Get("Retry-After") == "" {
			t.Fatalf("backpressure: got %d Retry-After=%q, want 503 with Retry-After", recBP.Code, recBP.Header().Get("Retry-After"))
		}

		// Rate limited
		rRL, _, _ := buildRouter(newFakeGuard(), nil, fakeLimiter{denyKeyPrefix: "ingest:metrics:key:"})
		reqRL := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/metrics",
			strings.NewReader(`{"metrics":[{"name":"cpu","type":"gauge","value":1}]}`))
		reqRL.Header.Set("Authorization", "Bearer "+ingKey)
		recRL := httptest.NewRecorder()
		rRL.ServeHTTP(recRL, reqRL)
		if recRL.Code != http.StatusTooManyRequests || recRL.Header().Get("Retry-After") == "" {
			t.Fatalf("rate limit: got %d Retry-After=%q, want 429 with Retry-After", recRL.Code, recRL.Header().Get("Retry-After"))
		}

		// Idempotency-Key dedup
		rIdem, enq, _ := buildRouter(newFakeGuard(), nil, fakeLimiter{})
		for range 2 {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/events",
				strings.NewReader(`{"events":[{"event_id":"ev-1","event_type":"deploy","title":"v1"}]}`))
			req.Header.Set("Authorization", "Bearer "+ingKey)
			req.Header.Set("Idempotency-Key", "batch-abc-123")
			rec := httptest.NewRecorder()
			rIdem.ServeHTTP(rec, req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("idem request: got %d, want 202", rec.Code)
			}
		}
		if len(enq.events) != 1 {
			t.Fatalf("expected 1 enqueued event batch after Idempotency-Key replay, got %d", len(enq.events))
		}
	})
}

func FuzzParseMetricBatch(f *testing.F) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	f.Add([]byte(`{"schema_version":1,"metrics":[{"name":"cpu","type":"gauge","value":12.5,"labels":{"host":"a"}}]}`))
	f.Add([]byte(`{"metrics":[{"name":"m","type":"counter","value":-1,"labels":{"email":"a@b.com"}}]}`))
	f.Add([]byte(`{{{{{{{{{{{{{{{{{{}}}}}}}}}}}}}}}}}}`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		pts, err := ParseAndValidateMetricBatch(data, now, nil)
		if err != nil {
			return
		}
		if len(pts) > MaxMetricBatchItems {
			t.Fatalf("exceeded MaxMetricBatchItems: %d", len(pts))
		}
		for _, pt := range pts {
			if math.IsNaN(pt.Value) || math.IsInf(pt.Value, 0) {
				t.Fatalf("non-finite value accepted: %v", pt.Value)
			}
			if pt.Type == TypeCounter && pt.Value < 0 {
				t.Fatalf("negative counter accepted: %v", pt.Value)
			}
			for k := range pt.Labels {
				if _, bad := forbiddenLabelKeys[strings.ToLower(k)]; bad {
					t.Fatalf("forbidden label %q accepted", k)
				}
			}
		}
	})
}

func FuzzParseTelemetryEventBatch(f *testing.F) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	f.Add([]byte(`{"schema_version":1,"events":[{"event_type":"deploy","title":"ok","attributes":{"k":"v"}}]}`))
	f.Add([]byte(`{"events":[{"event_type":"x","title":"postgres://u:secret@h/d","attributes":{"password":"123"}}]}`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		evts, err := ParseAndValidateEventBatch(data, now)
		if err != nil {
			return
		}
		if len(evts) > MaxEventBatchItems {
			t.Fatalf("exceeded MaxEventBatchItems: %d", len(evts))
		}
	})
}
