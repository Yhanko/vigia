//go:build integration

package e2e_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"

	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// recordingTransport wraps the SDK's HTTP transport and records what the
// server answered, so the test sees the SDK's real behaviour on the wire.
type recordingTransport struct {
	next http.RoundTripper

	mu          sync.Mutex
	requests    int
	accepted    int
	limited     int
	afterLimit  int // requests sent after the first 429
	rateHeaders []string
	firstLimit  time.Time
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.requests++
	if !rt.firstLimit.IsZero() {
		rt.afterLimit++
	}
	rt.mu.Unlock()

	resp, err := rt.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	switch resp.StatusCode {
	case http.StatusOK:
		rt.accepted++
	case http.StatusTooManyRequests:
		rt.limited++
		rt.rateHeaders = append(rt.rateHeaders, resp.Header.Get("X-Sentry-Rate-Limits"))
		if rt.firstLimit.IsZero() {
			rt.firstLimit = time.Now()
		}
	}
	return resp, nil
}

func (rt *recordingTransport) snapshot() (requests, accepted, limited, afterLimit int, headers []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.requests, rt.accepted, rt.limited, rt.afterLimit, append([]string(nil), rt.rateHeaders...)
}

// sdkErrorLoop drives an official sentry-go client in a tight loop of errors,
// the way a crashing service floods its error tracker.
func sdkErrorLoop(t *testing.T, dsn string, n int, rt *recordingTransport) {
	t.Helper()
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:           dsn,
		Environment:   "production",
		Release:       "checkout@9.9.9",
		HTTPTransport: rt,
	})
	if err != nil {
		t.Fatalf("sentry.NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	for i := range n {
		hub.CaptureException(fmt.Errorf("payment gateway timeout #%d: %w", i, errors.New("context deadline exceeded")))
	}
	if !client.Flush(30 * time.Second) {
		t.Log("sentry-go Flush timed out (events left in the SDK buffer are dropped client-side, as in production)")
	}
}

var rateLimitHeader = regexp.MustCompile(`^\d+:[a-z;]*:(key|organization):(rate_limited|quota_exceeded|backpressure)$`)

// TestFase2IngestBackpressureUnderSDKBursts is the 2.9 ingestion load test:
// an official SDK in an error loop hits the per-key limit and the queue
// backpressure, and the platform answers 429 + X-Sentry-Rate-Limits that the
// SDK honours, without losing accepted events or starving other keys
// (ADR-004 §3.5, ADR-009 §3.1, ADR-017 §3.6).
func TestFase2IngestBackpressureUnderSDKBursts(t *testing.T) {
	const keyPerMinute = 60
	p := platformtest.Start(t, platformtest.Options{
		Plan:           platformtest.PlanLimits{EventsPerDay: 100_000, OrgPerMinute: 10_000, KeyPerMinute: keyPerMinute, WhatsAppMonth: 10},
		NoIngestWorker: true,
	})
	ctx := p.Ctx

	// 1. Queue backpressure: with no consumer and more than 50 000 jobs
	// waiting, ingestion sheds load for the whole organization.
	_, flooded := p.NewProjectDSN(t, "Flooded")
	if _, err := p.AdminPool.Exec(ctx, `
		INSERT INTO public.river_job (kind, args, max_attempts, queue, state)
		SELECT 'e2e.backpressure_filler', '{}'::jsonb, 1, 'ingest', 'available'
		FROM generate_series(1, 50001)
	`); err != nil {
		t.Fatalf("fill ingest queue: %v", err)
	}
	bp := &recordingTransport{next: http.DefaultTransport}
	sdkErrorLoop(t, flooded, 20, bp)
	_, accepted, limited, afterLimit, headers := bp.snapshot()
	if accepted != 0 || limited == 0 {
		t.Fatalf("backpressure: accepted=%d limited=%d, want 0 accepted and >=1 429", accepted, limited)
	}
	if !strings.HasSuffix(headers[0], ":organization:backpressure") || !rateLimitHeader.MatchString(headers[0]) {
		t.Fatalf("backpressure X-Sentry-Rate-Limits = %q", headers[0])
	}
	// The SDK honours the 60 s Retry-After: it stops sending, instead of
	// retrying 20 times into an overloaded queue.
	if afterLimit > 2 {
		t.Fatalf("SDK kept sending %d requests after the first 429; it must back off", afterLimit)
	}
	t.Logf("backpressure: %d SDK errors -> %d requests, %d x 429 %q, %d after the first 429",
		20, accepted+limited, limited, headers[0], afterLimit)

	if _, err := p.AdminPool.Exec(ctx, `DELETE FROM public.river_job WHERE kind = 'e2e.backpressure_filler'`); err != nil {
		t.Fatalf("drain filler jobs: %v", err)
	}
	p.StartIngestWorker(t)
	// The checker caches the queue state for 5 s (ADR-004 §3.5).
	time.Sleep(6 * time.Second)

	// 2. Per-key burst: 400 errors as fast as the SDK can send them.
	proj, burstDSN := p.NewProjectDSN(t, "Checkout")
	_, quietDSN := p.NewProjectDSN(t, "Billing")
	burst := &recordingTransport{next: http.DefaultTransport}
	start := time.Now()
	sdkErrorLoop(t, burstDSN, 400, burst)
	elapsed := time.Since(start)
	requests, accepted, limited, afterLimit, headers := burst.snapshot()
	t.Logf("burst: 400 SDK errors in %s -> %d requests, %d accepted, %d x 429, %d requests after the first 429",
		elapsed.Round(time.Millisecond), requests, accepted, limited, afterLimit)

	if accepted == 0 || accepted > keyPerMinute {
		t.Fatalf("accepted=%d, want 1..%d (the per-key limit)", accepted, keyPerMinute)
	}
	if limited == 0 {
		t.Fatal("no 429 under a burst above the per-key limit")
	}
	for _, h := range headers {
		if !rateLimitHeader.MatchString(h) || !strings.Contains(h, ":key:rate_limited") {
			t.Fatalf("X-Sentry-Rate-Limits = %q, want <seconds>:error;default:key:rate_limited", h)
		}
	}
	if afterLimit > 2 {
		t.Fatalf("SDK sent %d requests after the first 429; it must honour X-Sentry-Rate-Limits", afterLimit)
	}

	// 3. Every accepted event is durable: it reaches issue_events.
	platformtest.Eventually(t, 60*time.Second, "accepted events to be stored", func() bool {
		var stored int
		if err := p.AdminPool.QueryRow(ctx, `SELECT count(*) FROM issue_events WHERE project_id = $1`, proj.ID).Scan(&stored); err != nil {
			t.Fatalf("count issue_events: %v", err)
		}
		return stored == accepted
	})

	// 4. Isolation: another key of the same organization is not affected.
	quiet := &recordingTransport{next: http.DefaultTransport}
	sdkErrorLoop(t, quietDSN, 5, quiet)
	if _, ok, lim, _, _ := quiet.snapshot(); ok != 5 || lim != 0 {
		t.Fatalf("other key: accepted=%d limited=%d, want 5 and 0", ok, lim)
	}

	// 5. Operators see it: 429s and the reason are on /metrics.
	if n := p.IngestMetrics.EventsAccepted.Load(); int(n) != accepted+5 {
		t.Fatalf("EventsAccepted metric = %d, want %d", n, accepted+5)
	}
	reasons := map[string]int64{}
	p.IngestMetrics.RangeRateLimited(func(r string, n int64) { reasons[r] = n })
	if reasons["backpressure"] < 1 || reasons["rate_limited"] < int64(limited) {
		t.Fatalf("rate-limited metric by reason = %v", reasons)
	}
	rec := httptest.NewRecorder()
	p.Metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), `vigia_http_requests_total{code="429",method="POST",route="/api/{project_id}/envelope"}`) {
		t.Fatalf("/metrics does not show the 429s on the envelope route:\n%s", grepLines(string(body), "vigia_http_requests_total"))
	}
}

func grepLines(s, prefix string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
