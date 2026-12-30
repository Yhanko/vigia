package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func recordingTracing() (*Tracing, *tracetest.SpanRecorder) {
	rec := tracetest.NewSpanRecorder()
	return newTracing(rec, 1, "vigia-test", "v", "test"), rec
}

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadTracingConfig(t *testing.T) {
	cfg, err := LoadTracingConfig(envMap(nil))
	if err != nil || cfg.EndpointURL != "" || cfg.SampleRatio != DefaultTraceSampleRatio {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	for name, env := range map[string]map[string]string{
		"scheme":      {"OTEL_EXPORTER_OTLP_ENDPOINT": "ftp://x"},
		"credentials": {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://user:hunter2@x"},
		"ratio high":  {"OTEL_TRACES_SAMPLER_ARG": "1.1"},
		"ratio NaN":   {"OTEL_TRACES_SAMPLER_ARG": "NaN"},
	} {
		_, err := LoadTracingConfig(envMap(env))
		if err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: credentials leaked in %v", name, err)
		}
	}
}

func TestHTTPMiddlewareSpan(t *testing.T) {
	tr, rec := recordingTracing()
	var buf bytes.Buffer
	logger, err := NewLogger(&buf, "info", "s", "e")
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(tr.HTTPMiddleware())
	r.Get("/things/{id}", func(w http.ResponseWriter, req *http.Request) {
		logger.InfoContext(req.Context(), "inside")
		w.WriteHeader(http.StatusBadGateway)
	})
	req := httptest.NewRequest(http.MethodGet, "/things/secret-id?token=abc", nil)
	const forged = "0af7651916cd43dd8448eb211c80319c"
	req.Header.Set("traceparent", "00-"+forged+"-b7ad6b7169203331-01")
	r.ServeHTTP(httptest.NewRecorder(), req)

	spans := rec.Ended()
	if len(spans) != 1 || spans[0].Name() != "http /things/{id}" {
		t.Fatalf("spans = %v", spans)
	}
	if spans[0].SpanContext().TraceID().String() == forged {
		t.Error("a client-supplied trace ID must not be adopted")
	}
	for _, a := range spans[0].Attributes() {
		if strings.Contains(a.Value.String(), "secret-id") || strings.Contains(a.Value.String(), "abc") {
			t.Errorf("raw URL leaked in %s", a.Key)
		}
	}
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if line["trace_id"] != spans[0].SpanContext().TraceID().String() || line["span_id"] == nil {
		t.Errorf("log line without trace correlation: %v", line)
	}
}

func TestQueryTracerNeverRecordsSQLOrArguments(t *testing.T) {
	tr, rec := recordingTracing()
	type obs struct {
		op     string
		failed bool
	}
	var seen []obs
	q := NewQueryTracer(tr, func(op string, _ time.Duration, failed bool) { seen = append(seen, obs{op, failed}) })

	run := func(ctx context.Context, sql string, err error) {
		c := q.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: sql, Args: []any{"customer@example.com"}})
		q.TraceQueryEnd(c, nil, pgx.TraceQueryEndData{Err: err})
	}
	run(context.Background(), "select 1", nil) // no parent: metric only
	ctx, parent := tr.Tracer().Start(context.Background(), "parent")
	run(ctx, "-- name: GetUser :one\nSELECT id FROM users WHERE email = 'customer@example.com'", errors.New("dup customer@example.com"))
	run(ctx, "UPDATE x SET y = 1", pgx.ErrNoRows)
	run(ctx, "customer@example.com", nil)
	parent.End()

	want := []obs{{"select", false}, {"select", true}, {"update", false}, {"other", false}}
	if len(seen) != len(want) {
		t.Fatalf("observed %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("observation %d = %v, want %v", i, seen[i], want[i])
		}
	}
	spans := rec.Ended()
	if len(spans) != 4 || spans[0].Name() != "db GetUser" {
		t.Fatalf("got %d spans, first %q", len(spans), spans[0].Name())
	}
	for _, s := range spans {
		if dump := spanText(s); strings.Contains(dump, "customer@example.com") {
			t.Errorf("customer data leaked in span: %s", dump)
		}
	}
}

func spanText(s sdktrace.ReadOnlySpan) string {
	var b strings.Builder
	b.WriteString(s.Name() + s.Status().Description)
	for _, a := range s.Attributes() {
		b.WriteString(string(a.Key) + "=" + a.Value.String() + ";")
	}
	return b.String()
}

type captureTransport struct {
	mu     sync.Mutex
	events []*sentry.Event
}

func (*captureTransport) Configure(sentry.ClientOptions)        {}
func (*captureTransport) Flush(time.Duration) bool              { return true }
func (*captureTransport) FlushWithContext(context.Context) bool { return true }
func (*captureTransport) Close()                                {}
func (c *captureTransport) SendEvent(e *sentry.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func TestSelfReporter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := &captureTransport{}
	rep, err := newSelfReporter("http://pub@localhost/1", "vigia-worker", "v1", "test", tr, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	logger := slog.New(rep.Handler(slog.NewJSONHandler(&buf, nil))).With("role", "worker")

	logger.Info("fine")
	logger.Error("job failed", "error", errors.New("send with password=hunter2 failed"), "email", "customer@example.com")
	if len(tr.events) != 1 {
		t.Fatalf("events = %d, want only the error record", len(tr.events))
	}
	raw, err := json.Marshal(tr.events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"hunter2", "customer@example.com"} {
		if strings.Contains(string(raw), leaked) {
			t.Errorf("%q left the process: %s", leaked, raw)
		}
	}
	if tr.events[0].Tags["role"] != "worker" || !strings.Contains(string(raw), "send with") {
		t.Errorf("useful context missing: %s", raw)
	}

	// A failure loop must be cut by the budget, and recover later.
	for range 500 {
		logger.Error("loop")
	}
	if n := len(tr.events); n != selfReportBurst {
		t.Fatalf("events after loop = %d, want %d", n, selfReportBurst)
	}
	now = now.Add(time.Minute)
	logger.Error("later")
	if n := len(tr.events); n != selfReportBurst+1 {
		t.Fatalf("budget did not refill: %d", n)
	}
}

func TestSelfReporterDisabledAndInvalid(t *testing.T) {
	rep, err := NewSelfReporter("", "s", "v", "e")
	if err != nil || rep != nil {
		t.Fatalf("empty DSN: %v %v", rep, err)
	}
	h := slog.NewJSONHandler(&bytes.Buffer{}, nil)
	if rep.Handler(h) != slog.Handler(h) {
		t.Error("disabled reporter must not wrap the handler")
	}
	rep.Close(time.Second)
	if _, err := NewSelfReporter("not-a-dsn-s3cret", "s", "v", "e"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("invalid DSN error = %v", err)
	}
}
