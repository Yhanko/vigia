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

// TestSharedRedactionCases_CTO83 verifies CTO #83 using the exact same case table
// as the server (CTO #85), plus structs and http.Header inside WithExtra and
// word-boundary protection for pin/nif/bi (shipping_id, mapping, manifest, significant).
func TestSharedRedactionCases_CTO83(t *testing.T) {
	t.Parallel()

	textCases := []struct {
		name      string
		in        string
		forbidden []string
		preserved []string
	}{
		{
			name:      "postgres url without query string",
			in:        "dial tcp: postgres://vigia_app:s3cr3tDbPass@db.internal:5432/vigia failed",
			forbidden: []string{"s3cr3tDbPass"},
			preserved: []string{"db.internal:5432/vigia"},
		},
		{
			name:      "postgresql url with query string",
			in:        "connect postgresql://admin:pgAdminSecret9@10.0.0.5:5432/prod?sslmode=require",
			forbidden: []string{"pgAdminSecret9"},
			preserved: []string{"10.0.0.5:5432/prod", "sslmode=require"},
		},
		{
			name:      "redis url with password only",
			in:        "redis://:redisTopSecret77@redis:6379/0 timeout",
			forbidden: []string{"redisTopSecret77"},
			preserved: []string{"redis:6379/0"},
		},
		{
			name:      "mysql url without query string",
			in:        "mysql://root:mysqlRootPw42@127.0.0.1:3306/app",
			forbidden: []string{"mysqlRootPw42"},
			preserved: []string{"127.0.0.1:3306/app"},
		},
		{
			name:      "amqp url without query string",
			in:        "amqp://worker:rabbitPass88@broker:5672/",
			forbidden: []string{"rabbitPass88"},
			preserved: []string{"broker:5672"},
		},
		{
			name:      "free-text libpq password=",
			in:        "failed to connect: host=db port=5432 user=vigia password=superSecretDbPass99 sslmode=disable",
			forbidden: []string{"superSecretDbPass99"},
			preserved: []string{"host=db", "port=5432", "sslmode=disable"},
		},
		{
			name:      "free-text quoted passwd=",
			in:        `auth error: passwd="quoted-secret-pw" user=alice`,
			forbidden: []string{"quoted-secret-pw"},
			preserved: []string{"user=alice"},
		},
		{
			name:      "free-text pwd=",
			in:        "dial failed: pwd=short_pw_42 host=db",
			forbidden: []string{"short_pw_42"},
			preserved: []string{"host=db"},
		},
		{
			name:      "free-text relative query ?token=",
			in:        "callback failed on /reset?token=resetTok987&page=2",
			forbidden: []string{"resetTok987"},
			preserved: []string{"page=2"},
		},
		{
			name:      "free-text full url ?token=",
			in:        "GET https://api.example.ao/cb?token=urlTok456&page=2",
			forbidden: []string{"urlTok456"},
			preserved: []string{"page=2"},
		},
		{
			name:      "free-text api_key= and secret=",
			in:        "webhook failed api_key=rawKeyVal789 secret=rawSecVal321 status=500",
			forbidden: []string{"rawKeyVal789", "rawSecVal321"},
			preserved: []string{"status=500"},
		},
		{
			name:      "invalid postgres url with # in password (CTO #89)",
			in:        "connect error: postgres://user:p#ss@db:5432/x",
			forbidden: []string{"p#ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "invalid postgres url with invalid percent escape in password (CTO #89)",
			in:        "connect error: postgres://user:pa%ss@db/x",
			forbidden: []string{"pa%ss"},
			preserved: []string{"db/x"},
		},
		{
			name:      "postgres url with digits before # in password (CTO #89)",
			in:        "connect error: postgres://user:123#secret@db:5432/x",
			forbidden: []string{"123#secret"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "prefixed env keys DB_PASSWORD, POSTGRES_PASSWORD, APP_SECRET (CTO #89)",
			in:        "env dump DB_PASSWORD=dbPass123 POSTGRES_PASSWORD=pgPass456 APP_SECRET=appSec789 shipping_id=SHIP-1 mapping=m1 manifest=v2 significant=true",
			forbidden: []string{"dbPass123", "pgPass456", "appSec789"},
			preserved: []string{"shipping_id=SHIP-1", "mapping=m1", "manifest=v2", "significant=true"},
		},
		{
			name:      "benign @handle in URL path stays intact (CTO #93)",
			in:        "GET https://app.ao/@joao/posts failed",
			preserved: []string{"https://app.ao/@joao/posts"},
		},
		{
			name:      "benign npm scoped package URL stays intact (CTO #93)",
			in:        "fetch https://registry.npmjs.org/@scope/pkg?x=1 failed",
			preserved: []string{"https://registry.npmjs.org/@scope/pkg?x=1"},
		},
		{
			name:      "benign email query param preserves domain and path (CTO #93)",
			in:        "GET https://app.ao/perfil?email=a@b.com&id=5 failed",
			preserved: []string{"https://app.ao/perfil", "id=5"},
		},
		{
			name:      "postgres url with slash in base64 password (CTO #93)",
			in:        "dial failed: postgres://user:ab/cd@db:5432/x",
			forbidden: []string{"ab/cd"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "benign email query param with explicit port preserves domain and path (CTO #95)",
			in:        "GET https://app.ao:8443/x?email=a@b.com failed",
			preserved: []string{"https://app.ao:8443/x"},
		},
		{
			name:      "postgres url with question mark in password (CTO #95)",
			in:        "dial failed: postgres://user:p?ss@db:5432/x",
			forbidden: []string{"p?ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "encoded nested postgres url inside query param (CTO #93)",
			in:        "redirect https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx failed",
			forbidden: []string{"hunter2"},
			preserved: []string{"https://app.ao/go"},
		},
	}

	for _, tc := range textCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev := &vigia.Event{
				Message: tc.in,
				Exception: &vigia.ExceptionGroup{
					Values: []vigia.ExceptionValue{{Type: "error", Value: tc.in}},
				},
			}
			vigia.DefaultScrubber{}.Scrub(ev)
			for _, f := range tc.forbidden {
				if strings.Contains(ev.Message, f) || strings.Contains(ev.Exception.Values[0].Value, f) {
					t.Errorf("DefaultScrubber leaked %q in message=%q exc=%q", f, ev.Message, ev.Exception.Values[0].Value)
				}
			}
			for _, p := range tc.preserved {
				if !strings.Contains(ev.Message, p) {
					t.Errorf("DefaultScrubber lost benign text %q in message=%q", p, ev.Message)
				}
			}
		})
	}

	// Direct Request.URL checks for CTO #93 (same shared table as server ScrubURL).
	urlCases := []struct {
		name      string
		in        string
		wantExact string
		forbidden []string
		preserved []string
	}{
		{
			name:      "direct Request.URL @handle path intact (CTO #93)",
			in:        "https://app.ao/@joao/posts",
			wantExact: "https://app.ao/@joao/posts",
		},
		{
			name:      "direct Request.URL npm scope with query intact (CTO #93)",
			in:        "https://registry.npmjs.org/@scope/pkg?x=1",
			wantExact: "https://registry.npmjs.org/@scope/pkg?x=1",
		},
		{
			name:      "direct Request.URL email in query preserves domain and path (CTO #93)",
			in:        "https://app.ao/perfil?email=a@b.com&id=5",
			preserved: []string{"https://app.ao/perfil", "id=5"},
		},
		{
			name:      "direct Request.URL postgres password with slash (CTO #93)",
			in:        "postgres://user:ab/cd@db:5432/x",
			forbidden: []string{"ab/cd"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "direct Request.URL email in query with port preserves domain and path (CTO #95)",
			in:        "https://app.ao:8443/x?email=a@b.com",
			preserved: []string{"https://app.ao:8443/x"},
		},
		{
			name:      "direct Request.URL postgres password with question mark (CTO #95)",
			in:        "postgres://user:p?ss@db:5432/x",
			forbidden: []string{"p?ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "direct Request.URL encoded nested postgres credentials in query (CTO #93)",
			in:        "https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx",
			forbidden: []string{"hunter2"},
			preserved: []string{"https://app.ao/go"},
		},
	}
	for _, tc := range urlCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev := &vigia.Event{Request: &vigia.RequestInfo{URL: tc.in}}
			vigia.DefaultScrubber{}.Scrub(ev)
			got := ev.Request.URL
			if tc.wantExact != "" && got != tc.wantExact {
				t.Errorf("Request.URL(%q) = %q, want %q", tc.in, got, tc.wantExact)
			}
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Errorf("Request.URL(%q) leaked %q -> %q", tc.in, f, got)
				}
			}
			for _, p := range tc.preserved {
				if !strings.Contains(got, p) {
					t.Errorf("Request.URL(%q) lost benign text %q -> %q", tc.in, p, got)
				}
			}
		})
	}

	t.Run("structs, http.Header and word-boundary keys in WithExtra", func(t *testing.T) {
		t.Parallel()
		type extraStruct struct {
			Host        string `json:"host"`
			Password    string `json:"password"`
			UserPIN     string `json:"user_pin"`
			CompanyNIF  string `json:"company_nif"`
			DSN         string `json:"dsn"`
			ShippingID  string `json:"shipping_id"`
			Mapping     string `json:"mapping"`
			Manifest    string `json:"manifest"`
			Significant string `json:"significant"`
		}

		hdr := make(http.Header)
		hdr.Set("Authorization", "Bearer header-secret-token-xyz")
		hdr.Set("Cookie", "vigia_sess=cookie-secret-val")
		hdr.Set("X-Api-Key", "x-api-key-secret")
		hdr.Set("X-Request-Id", "req-keep-me-123")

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

		c.CaptureException(
			errors.New("postgres://app:inlineDbPw@db:5432/vigia"),
			vigia.WithExtra("cfg", extraStruct{
				Host:        "db.internal",
				Password:    "struct-pw-secret",
				UserPIN:     "998877",
				CompanyNIF:  "5417000123",
				DSN:         "postgres://u:structDsnPw@db:5432/app",
				ShippingID:  "SHIP-42",
				Mapping:     "map-v1",
				Manifest:    "manifest-v2",
				Significant: "yes-keep",
			}),
			vigia.WithExtra("headers", hdr),
			vigia.WithExtra("shipping_id", "SHIP-99"),
			vigia.WithExtra("mapping", "route-map"),
			vigia.WithExtra("manifest", "app-manifest"),
			vigia.WithExtra("significant", "important-flag"),
			vigia.WithExtra("pin", "4321"),
			vigia.WithExtra("nif", "5401000999"),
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
		s := string(raw)

		for _, forbidden := range []string{
			"inlineDbPw",
			"struct-pw-secret",
			"998877",
			"5417000123",
			"structDsnPw",
			"header-secret-token-xyz",
			"cookie-secret-val",
			"x-api-key-secret",
			"4321",
			"5401000999",
		} {
			if strings.Contains(s, forbidden) {
				t.Errorf("secret %q leaked into event: %s", forbidden, s)
			}
		}
		for _, preserved := range []string{
			"db.internal",
			"SHIP-42",
			"map-v1",
			"manifest-v2",
			"yes-keep",
			"req-keep-me-123",
			"SHIP-99",
			"route-map",
			"app-manifest",
			"important-flag",
		} {
			if !strings.Contains(s, preserved) {
				t.Errorf("benign value %q was over-redacted in event: %s", preserved, s)
			}
		}
	})
}

type customTypedNilErr struct {
	msg string
}

func (e *customTypedNilErr) Error() string {
	// Intentionally dereferences e to prove SDK handles typed-nil errors safely (CTO #82).
	return e.msg
}

type panickingScrubber struct{}

func (panickingScrubber) Scrub(*vigia.Event) {
	panic("scrubber exploded")
}

// TestSDKCrashSafety_CTO82 proves CTO #82 under -race:
//   - mutating a map passed to WithExtra immediately after CaptureException does not race or crash;
//   - passing a typed-nil error never panics;
//   - a panicking Scrubber never crashes the caller;
//   - a panicking Transport on batch 1 does not kill the background worker (batch 2 succeeds).
func TestSDKCrashSafety_CTO82(t *testing.T) {
	t.Parallel()

	t.Run("mutating map after CaptureException does not race", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"11111111111111111111111111111111"}`))
		}))
		defer srv.Close()

		dsn := strings.Replace(srv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
		c, err := vigia.NewClient(dsn, vigia.WithBatchInterval(15*time.Millisecond), vigia.WithBatchSize(5))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(2 * time.Second)

		shared := map[string]any{"order": "ord-1", "nested": map[string]any{"step": "init"}}
		c.CaptureException(errors.New("checkout error"), vigia.WithExtra("ctx", shared))

		// Mutate the original map concurrently while the worker encodes and sends.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				shared["mutated"] = i
				shared["nested"].(map[string]any)["step"] = "changed"
				delete(shared, "temp")
				shared["temp"] = "v"
			}
		}()
		c.Flush(2 * time.Second)
		wg.Wait()
	})

	t.Run("typed-nil error never panics", func(t *testing.T) {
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

		var typedNil *customTypedNilErr
		var errIface error = typedNil
		if id := c.CaptureException(errIface); id != "" {
			t.Errorf("expected empty event ID for typed-nil error, got %q", id)
		}
		c.Flush(time.Second)
		if got := len(tr.allEvents()); got != 0 {
			t.Errorf("expected 0 events for typed-nil error, got %d", got)
		}
	})

	t.Run("panicking Scrubber never crashes caller", func(t *testing.T) {
		t.Parallel()
		tr := &mockTransport{}
		c, err := vigia.NewClient(
			"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
			vigia.WithTransport(tr),
			vigia.WithScrubber(panickingScrubber{}),
			vigia.WithBatchInterval(10*time.Millisecond),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(time.Second)

		// Must not panic out of CaptureException or CaptureMessage.
		c.CaptureException(errors.New("boom"))
		c.CaptureMessage("hello", vigia.LevelInfo)
		c.Flush(time.Second)
	})

	t.Run("panicking Transport does not kill worker; subsequent batch succeeds", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		var delivered atomic.Int32
		tr := &mockTransport{
			sendFn: func(_ context.Context, events []*vigia.Event) vigia.SendResult {
				if calls.Add(1) == 1 {
					panic("transport exploded on batch 1")
				}
				delivered.Add(int32(len(events)))
				return vigia.SendResult{StatusCode: http.StatusOK}
			},
		}
		c, err := vigia.NewClient(
			"https://0123456789abcdef0123456789abcdef@ingest.vigia.ao/42",
			vigia.WithTransport(tr),
			vigia.WithBatchSize(1),
			vigia.WithBatchInterval(10*time.Millisecond),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(2 * time.Second)

		c.CaptureMessage("first causes transport panic", vigia.LevelError)
		if !c.Flush(time.Second) {
			t.Fatal("flush 1 timed out")
		}
		c.CaptureMessage("second must still be delivered", vigia.LevelError)
		if !c.Flush(time.Second) {
			t.Fatal("flush 2 timed out")
		}

		if got := delivered.Load(); got != 1 {
			t.Fatalf("expected 1 event delivered after transport panic, got %d (worker died!)", got)
		}
		if c.DroppedCount() < 1 {
			t.Errorf("expected panicked batch to be accounted in DroppedCount, got %d", c.DroppedCount())
		}
	})
}

// TestBatchSplittingOversizedDropAndRecoverAbort_CTO84 proves CTO #84:
//   - 20 large events (~70 KiB each, total > 900 KiB) are split into multiple envelopes
//     so all 20/20 are received by the server;
//   - a single oversized event (> 900 KiB) that cannot be sent increments DroppedCount;
//   - Recover middleware captures panic AND re-panics http.ErrAbortHandler if the
//     response header was already written.
func TestBatchSplittingOversizedDropAndRecoverAbort_CTO84(t *testing.T) {
	t.Parallel()

	t.Run("20 large events split across envelopes deliver 20 of 20", func(t *testing.T) {
		t.Parallel()
		var (
			mu       sync.Mutex
			reqCount int
			received int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
			cnt := 0
			for _, line := range lines[1:] {
				var ih struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(line, &ih) == nil && ih.Type == "event" {
					cnt++
				}
			}
			mu.Lock()
			reqCount++
			received += cnt
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"11111111111111111111111111111111"}`))
		}))
		defer srv.Close()

		dsn := strings.Replace(srv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
		c, err := vigia.NewClient(
			dsn,
			vigia.WithQueueSize(100),
			vigia.WithBatchSize(20),
			vigia.WithBatchInterval(5*time.Second),
		)
		if err != nil {
			t.Fatal(err)
		}

		// Each event ~70 KiB (20 * 70 KiB = ~1.4 MiB > 900 KiB single-envelope cap).
		bigPad := strings.Repeat("x", 70*1024)
		for i := 0; i < 20; i++ {
			c.CaptureMessage("large event", vigia.LevelError, vigia.WithExtra("blob", bigPad))
		}
		if !c.Close(5 * time.Second) {
			t.Fatal("Close timed out")
		}

		mu.Lock()
		defer mu.Unlock()
		if received != 20 {
			t.Fatalf("received %d of 20 large events (requests=%d, dropped=%d)", received, reqCount, c.DroppedCount())
		}
		if reqCount < 2 {
			t.Errorf("expected multiple envelopes for >900 KiB batch, got %d requests", reqCount)
		}
		if c.DroppedCount() != 0 {
			t.Errorf("expected 0 dropped events, got %d", c.DroppedCount())
		}
	})

	t.Run("oversized single event (>900 KiB) counts in DroppedCount", func(t *testing.T) {
		t.Parallel()
		var reqCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reqCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"11111111111111111111111111111111"}`))
		}))
		defer srv.Close()

		dsn := strings.Replace(srv.URL, "http://", "http://0123456789abcdef0123456789abcdef@", 1) + "/42"
		c, err := vigia.NewClient(
			dsn,
			vigia.WithBatchSize(5),
			vigia.WithBatchInterval(10*time.Millisecond),
		)
		if err != nil {
			t.Fatal(err)
		}

		// Exceeds 900 KiB raw envelope limit even as a single event (multiple keys bypass 64 KiB single-string cap).
		chunk := strings.Repeat("a", 60*1024)
		opts := make([]vigia.EventOption, 0, 20)
		for i := 0; i < 18; i++ {
			opts = append(opts, vigia.WithExtra("k"+string(rune('a'+i)), chunk))
		}
		c.CaptureMessage("too huge alone", vigia.LevelError, opts...)
		if !c.Close(2 * time.Second) {
			t.Fatal("Close timed out")
		}
		if c.DroppedCount() != 1 {
			t.Fatalf("DroppedCount = %d, want 1 for unsendable >900 KiB event (requests=%d)", c.DroppedCount(), reqCount.Load())
		}
	})

	t.Run("Recover captures panic and re-panics http.ErrAbortHandler when response already started", func(t *testing.T) {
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

		handler := c.Recover(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial body"))
			panic("mid-response explosion")
		}))

		var repanicked any
		func() {
			defer func() { repanicked = recover() }()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/stream", nil))
		}()

		errVal, ok := repanicked.(error)
		if !ok || !errors.Is(errVal, http.ErrAbortHandler) {
			t.Fatalf("expected http.ErrAbortHandler to be re-panicked after headers written, got %v", repanicked)
		}
		if !c.Flush(time.Second) {
			t.Fatal("flush timed out")
		}
		if got := len(tr.allEvents()); got != 1 {
			t.Fatalf("expected panic event to still be captured before aborting, got %d", got)
		}
	})
}

// TestInvalidURLNoStackOverflow_CTO88 reproduces CTO #88: malformed URLs
// (invalid port/fragment in credentials or invalid percent-escape) must never
// trigger infinite recursion / stack overflow in DefaultScrubber.
func TestInvalidURLNoStackOverflow_CTO88(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		in        string
		forbidden []string
	}{
		{
			name:      "postgres url with # in password",
			in:        "connect failed: postgres://user:p#ss@db:5432/x",
			forbidden: []string{"p#ss"},
		},
		{
			name:      "http url with invalid percent escape",
			in:        "GET http://example.com/%zz?x=1 failed",
			forbidden: nil,
		},
		{
			name:      "http url with invalid percent escape and token query",
			in:        "GET http://example.com/%zz?token=badUrlTok99&x=1",
			forbidden: []string{"badUrlTok99"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev := &vigia.Event{
				Message: tc.in,
				Exception: &vigia.ExceptionGroup{
					Values: []vigia.ExceptionValue{{Type: "error", Value: tc.in}},
				},
			}
			vigia.DefaultScrubber{}.Scrub(ev)
			for _, f := range tc.forbidden {
				if strings.Contains(ev.Message, f) || strings.Contains(ev.Exception.Values[0].Value, f) {
					t.Errorf("DefaultScrubber leaked %q in message=%q exc=%q", f, ev.Message, ev.Exception.Values[0].Value)
				}
			}
		})
	}
}

// FuzzScrubText ensures DefaultScrubber never panics, loops infinitely, or
// overflows the stack on arbitrary hostile text inputs (CTO #88).
func FuzzScrubText(f *testing.F) {
	seeds := []string{
		"",
		"postgres://user:p#ss@db:5432/x",
		"postgres://user:pa%ss@db/x",
		"postgres://user:123#pass@db:5432/x",
		"postgres://user:ab/cd@db:5432/x",
		"postgres://user:p?ss@db:5432/x",
		"https://app.ao/@joao/posts",
		"https://registry.npmjs.org/@scope/pkg?x=1",
		"https://app.ao/perfil?email=a@b.com&id=5",
		"https://app.ao:8443/x?email=a@b.com",
		"https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx",
		"https://app.ao/go?next=https%3A%2F%2Fapp.ao%2Fgo%3Fnext%3Dhttp%253A%252F%252Fx%252F%2525zz%253Fa%253D1",
		"http://example.com/%zz?x=1",
		"http://example.com/%zz?token=secret&x=1",
		"https://u:p@host/%zz?password=abc",
		"DB_PASSWORD=topsecret POSTGRES_PASSWORD=pgsec APP_SECRET=appsec",
		"Bearer abcdef1234567890",
		"vg_ing_0123456789ab_0123456789abcdef",
		"card 4111-1111-1111-1111",
		"://:@",
		"http://[::1]:bad/?token=1",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	scrubber := vigia.DefaultScrubber{}
	f.Fuzz(func(t *testing.T, input string) {
		ev := &vigia.Event{
			Message: input,
			Request: &vigia.RequestInfo{URL: input, QueryString: input},
		}
		scrubber.Scrub(ev)
	})
}
