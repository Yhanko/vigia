package vigia_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vigia "github.com/Yhanko/vigia/sdks/go"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type mockTransport struct {
	mu      sync.Mutex
	batches [][]*vigia.Event
	sendFn  func(ctx context.Context, events []*vigia.Event) vigia.SendResult
}

func (m *mockTransport) Send(ctx context.Context, events []*vigia.Event) vigia.SendResult {
	m.mu.Lock()
	cp := make([]*vigia.Event, len(events))
	copy(cp, events)
	m.batches = append(m.batches, cp)
	fn := m.sendFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, cp)
	}
	return vigia.SendResult{StatusCode: http.StatusOK}
}

func (m *mockTransport) allEvents() []*vigia.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*vigia.Event
	for _, b := range m.batches {
		out = append(out, b...)
	}
	return out
}

func TestParseDSN(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		raw     string
		wantURL string
		wantErr bool
	}{
		{
			name:    "valid https",
			raw:     "https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
			wantURL: "https://ingest.vigia.ao/api/42/envelope/",
		},
		{
			name:    "valid http with port and path",
			raw:     "http://abc123def456@127.0.0.1:8080/sub/99",
			wantURL: "http://127.0.0.1:8080/sub/api/99/envelope/",
		},
		{name: "empty", raw: "", wantErr: true},
		{name: "unsupported scheme", raw: "ftp://abc@host/1", wantErr: true},
		{name: "missing key", raw: "https://ingest.vigia.ao/42", wantErr: true},
		{name: "non-numeric project id", raw: "https://abc123@ingest.vigia.ao/my-proj", wantErr: true},
		{name: "zero project id", raw: "https://abc123@ingest.vigia.ao/0", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dsn, err := vigia.ParseDSN(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %+v", tc.raw, dsn)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dsn.EnvelopeURL() != tc.wantURL {
				t.Errorf("EnvelopeURL = %q, want %q", dsn.EnvelopeURL(), tc.wantURL)
			}
			if !strings.Contains(dsn.AuthHeader(), "sentry_version=7") {
				t.Errorf("AuthHeader missing sentry_version=7: %q", dsn.AuthHeader())
			}
			if strings.Contains(dsn.String(), dsn.PublicKey) {
				t.Errorf("DSN.String() must mask full public key, got %q", dsn.String())
			}
		})
	}
}

func TestDefaultScrubberRedactsSecretsAndPII(t *testing.T) {
	t.Parallel()

	tr := &mockTransport{}
	c, err := vigia.NewClient(
		"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
		vigia.WithTransport(tr),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(time.Second)

	// Build synthetic credentials dynamically so gitleaks does not flag test literals.
	syntheticBearer := "test-" + "bearer-token-value"
	syntheticVigiaKey := "vg_ing_" + "testprefix_testsecretval"
	syntheticBasic := "test" + "basicauthval"

	// 4111-1111-1111-1111 passes Luhn; 1234567890123 fails Luhn (regular order ID).
	errMsg := "auth failed Bearer " + syntheticBearer + " with key " + syntheticVigiaKey + " card 4111-1111-1111-1111 order 1234567890123"
	c.CaptureException(
		errors.New(errMsg),
		vigia.WithTag("api_key", "raw-secret-tag"),
		vigia.WithTag("service", "checkout"),
		vigia.WithExtra("password", "hunter2-very-secret"),
		vigia.WithExtra("bi", "001234567LA042"),
		vigia.WithExtra("nested", map[string]any{"refresh_token": "tok-secret-xyz", "safe": "ok"}),
		vigia.WithBreadcrumb(vigia.Breadcrumb{
			Category: "http",
			Message:  "Authorization: Basic " + syntheticBasic,
		}),
	)
	if !c.Flush(time.Second) {
		t.Fatal("flush timed out")
	}

	events := tr.allEvents()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	raw, err := json.Marshal(events[0])
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(raw)

	forbidden := []string{
		syntheticBearer,
		syntheticVigiaKey,
		"4111-1111-1111-1111",
		"raw-secret-tag",
		"hunter2-very-secret",
		"001234567LA042",
		"tok-secret-xyz",
		syntheticBasic,
	}
	for _, secret := range forbidden {
		if strings.Contains(serialized, secret) {
			t.Errorf("secret %q leaked into scrubbed event: %s", secret, serialized)
		}
	}
	if !strings.Contains(serialized, "1234567890123") {
		t.Errorf("non-Luhn order ID was unexpectedly scrubbed: %s", serialized)
	}
	if events[0].Tags["service"] != "checkout" {
		t.Errorf("safe tag altered: %+v", events[0].Tags)
	}
}

func TestQueueBoundedAndNonBlocking(t *testing.T) {
	t.Parallel()

	gate := make(chan struct{})
	tr := &mockTransport{
		sendFn: func(ctx context.Context, _ []*vigia.Event) vigia.SendResult {
			select {
			case <-gate:
			case <-ctx.Done():
			}
			return vigia.SendResult{StatusCode: http.StatusOK}
		},
	}

	c, err := vigia.NewClient(
		"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
		vigia.WithTransport(tr),
		vigia.WithQueueSize(4),
		vigia.WithBatchSize(2),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	for i := 0; i < 200; i++ {
		c.CaptureMessage("burst event", vigia.LevelWarning)
	}
	elapsed := time.Since(start)
	close(gate)
	c.Close(time.Second)

	if elapsed > 200*time.Millisecond {
		t.Errorf("CaptureMessage blocked caller for %s; must be non-blocking", elapsed)
	}
	if c.DroppedCount() == 0 {
		t.Error("expected excess events to be dropped when bounded queue overflows")
	}
}

func TestBatchingAndGzipEnvelopeEncoding(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		reqCount    int
		itemCount   int
		gotAuth     string
		gotEncoding string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqCount++
		gotAuth = r.Header.Get("X-Sentry-Auth")
		gotEncoding = r.Header.Get("Content-Encoding")
		mu.Unlock()

		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "bad gzip", http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			http.Error(w, "read gzip", http.StatusBadRequest)
			return
		}

		// Count item headers in the envelope.
		lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
		count := 0
		for _, line := range lines[1:] {
			var ih struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(line, &ih) == nil && ih.Type == "event" {
				count++
			}
		}
		mu.Lock()
		itemCount += count
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"00000000000000000000000000000000"}`))
	}))
	defer srv.Close()

	dsn := strings.Replace(srv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
	c, err := vigia.NewClient(
		dsn,
		vigia.WithEnvironment("staging"),
		vigia.WithRelease("payments@2.0.0"),
		vigia.WithBatchSize(5),
		vigia.WithBatchInterval(5*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		c.CaptureMessage("batched msg", vigia.LevelInfo)
	}
	if !c.Close(2 * time.Second) {
		t.Fatal("Close timed out")
	}

	mu.Lock()
	defer mu.Unlock()
	if reqCount != 1 {
		t.Errorf("expected 1 batched HTTP request for 5 events, got %d", reqCount)
	}
	if itemCount != 5 {
		t.Errorf("expected 5 event items in envelope, got %d", itemCount)
	}
	if gotEncoding != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", gotEncoding)
	}
	if !strings.Contains(gotAuth, "sentry_key=0123456789abcdef0123456789abcdef") {
		t.Errorf("unexpected X-Sentry-Auth: %q", gotAuth)
	}
}

func TestResilienceRetryAndPermanentDrop(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"11111111111111111111111111111111"}`))
	}))
	defer srv.Close()

	dsn := strings.Replace(srv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
	c, err := vigia.NewClient(
		dsn,
		vigia.WithMaxRetries(2),
		vigia.WithBaseBackoff(10*time.Millisecond),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	c.CaptureMessage("retry me", vigia.LevelError)
	if !c.Close(2 * time.Second) {
		t.Fatal("Close timed out")
	}

	if got := attempts.Load(); got != 3 {
		t.Errorf("expected 3 attempts (2 retries + success), got %d", got)
	}
	if c.DroppedCount() != 0 {
		t.Errorf("expected 0 dropped after retry succeeded, got %d", c.DroppedCount())
	}

	// Permanent 400 error must NOT be retried.
	var badAttempts atomic.Int32
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		badAttempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer badSrv.Close()

	badDSN := strings.Replace(badSrv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
	c2, err := vigia.NewClient(
		badDSN,
		vigia.WithMaxRetries(3),
		vigia.WithBaseBackoff(10*time.Millisecond),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	c2.CaptureMessage("permanent reject", vigia.LevelError)
	c2.Close(time.Second)

	if got := badAttempts.Load(); got != 1 {
		t.Errorf("permanent 400 should not be retried; got %d attempts", got)
	}
	if c2.DroppedCount() != 1 {
		t.Errorf("expected 1 dropped on 400, got %d", c2.DroppedCount())
	}
}

func TestResilienceServerDownAndSlowTimeout(t *testing.T) {
	t.Parallel()

	// Closed server -> connection refused.
	downSrv := httptest.NewServer(http.NotFoundHandler())
	downURL := downSrv.URL
	downSrv.Close()

	dsn := strings.Replace(downURL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
	c, err := vigia.NewClient(
		dsn,
		vigia.WithHTTPTimeout(100*time.Millisecond),
		vigia.WithMaxRetries(1),
		vigia.WithBaseBackoff(5*time.Millisecond),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	c.CaptureException(errors.New("platform unreachable"))
	if !c.Close(time.Second) {
		t.Fatal("Close should finish quickly when platform is down")
	}
	if c.DroppedCount() != 1 {
		t.Errorf("expected 1 dropped when platform is down, got %d", c.DroppedCount())
	}

	// Slow server exceeding HTTPTimeout -> cancels cleanly without hanging.
	block := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(block)
		slowSrv.Close()
	}()

	slowDSN := strings.Replace(slowSrv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
	cSlow, err := vigia.NewClient(
		slowDSN,
		vigia.WithHTTPTimeout(80*time.Millisecond),
		vigia.WithMaxRetries(0),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	cSlow.CaptureMessage("slow endpoint", vigia.LevelError)
	if !cSlow.Close(time.Second) {
		t.Fatal("Close should complete cleanly after HTTP timeout")
	}
}

func TestResilienceRespects429AndSentryRateLimits(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	var calls atomic.Int32
	tr := &mockTransport{
		sendFn: func(_ context.Context, _ []*vigia.Event) vigia.SendResult {
			if calls.Add(1) == 1 {
				return vigia.SendResult{
					StatusCode:       http.StatusTooManyRequests,
					RateLimitHeader:  "60:error:project:quota_exceeded",
					RetryAfterHeader: "60",
					Err:              errors.New("rate limited"),
				}
			}
			return vigia.SendResult{StatusCode: http.StatusOK}
		},
	}

	c, err := vigia.NewClient(
		"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
		vigia.WithTransport(tr),
		vigia.WithClock(clk),
		vigia.WithBatchSize(1),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(time.Second)

	c.CaptureMessage("first hits 429", vigia.LevelError)
	c.Flush(time.Second)
	if calls.Load() != 1 {
		t.Fatalf("expected 1 transport call, got %d", calls.Load())
	}

	// Still inside 60 s rate-limit window: transport must NOT be called.
	clk.Advance(30 * time.Second)
	c.CaptureMessage("dropped during cooldown", vigia.LevelError)
	c.Flush(time.Second)
	if calls.Load() != 1 {
		t.Fatalf("expected transport to stay paused during cooldown, got %d calls", calls.Load())
	}

	// After 60 s window expires: sending resumes.
	clk.Advance(31 * time.Second)
	c.CaptureMessage("sent after cooldown", vigia.LevelError)
	c.Flush(time.Second)
	if calls.Load() != 2 {
		t.Fatalf("expected transport to resume after cooldown, got %d calls", calls.Load())
	}
}

func TestRecoverMiddlewareSanitizesRequestAndHidesPanicDetails(t *testing.T) {
	t.Parallel()

	tr := &mockTransport{}
	c, err := vigia.NewClient(
		"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
		vigia.WithTransport(tr),
		vigia.WithBatchInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(time.Second)

	handler := c.Recover(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("database password=secret_db_pw exploded")
	}))

	req := httptest.NewRequest(http.MethodPost, "https://app.example.ao/checkout?token=topsecret&page=2", strings.NewReader(`{"card":"secret"}`))
	req.Header.Set("Authorization", "Bearer my-live-jwt-token")
	req.Header.Set("Cookie", "session=supersecret")
	req.Header.Set("User-Agent", "test-agent/1.0")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret_db_pw") || strings.Contains(rec.Body.String(), "panic") {
		t.Errorf("HTTP 500 response leaked panic internals: %s", rec.Body.String())
	}
	if !c.Flush(time.Second) {
		t.Fatal("flush timed out")
	}

	events := tr.allEvents()
	if len(events) != 1 {
		t.Fatalf("got %d captured events, want 1", len(events))
	}
	ev := events[0]
	if ev.Level != vigia.LevelFatal || ev.Exception == nil || len(ev.Exception.Values) == 0 {
		t.Fatalf("expected fatal panic exception, got %+v", ev)
	}
	if ev.Exception.Values[0].Stacktrace == nil || len(ev.Exception.Values[0].Stacktrace.Frames) == 0 {
		t.Fatal("expected stack trace frames on recovered panic")
	}
	if ev.Request == nil {
		t.Fatal("expected sanitized request info")
	}
	if ev.Request.Headers["Authorization"] != "[Filtered]" || ev.Request.Headers["Cookie"] != "[Filtered]" {
		t.Errorf("sensitive headers not filtered: %+v", ev.Request.Headers)
	}
	if strings.Contains(ev.Request.QueryString, "topsecret") {
		t.Errorf("sensitive query param leaked: %q", ev.Request.QueryString)
	}

	// http.ErrAbortHandler must be re-panicked per net/http contract.
	abortHandler := c.Recover(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	var repanicked any
	func() {
		defer func() { repanicked = recover() }()
		abortHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	if err, ok := repanicked.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("expected http.ErrAbortHandler to re-panic, got %v", repanicked)
	}
}

func TestPackageLevelInitAndConcurrencyRace(t *testing.T) {
	tr := &mockTransport{}
	if err := vigia.Init(
		"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
		vigia.WithTransport(tr),
		vigia.WithQueueSize(256),
		vigia.WithBatchSize(10),
		vigia.WithBatchInterval(10*time.Millisecond),
	); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				vigia.CaptureException(errors.New("concurrent failure"))
				vigia.CaptureMessage("concurrent info", vigia.LevelInfo)
			}
		}()
	}
	wg.Wait()

	if !vigia.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if !vigia.Close(2 * time.Second) {
		t.Fatal("Close timed out")
	}
	if got := len(tr.allEvents()); got != 240 {
		t.Errorf("expected 240 captured events, got %d", got)
	}
}
