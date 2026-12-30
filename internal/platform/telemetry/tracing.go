package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const (
	tracerName = "github.com/Yhanko/vigia"

	// DefaultTraceSampleRatio keeps the exporter cheap on a small VPS while
	// still giving a representative latency picture.
	DefaultTraceSampleRatio = 0.05

	traceExportTimeout = 5 * time.Second
	traceMaxQueueSize  = 2048
)

// TracingConfig configures the platform's own traces (README §14.1). It is
// unrelated to the OTLP data customers send (ADR-006).
type TracingConfig struct {
	// EndpointURL is the operator's OTLP/HTTP collector. Empty disables export.
	EndpointURL string
	SampleRatio float64
}

// LoadTracingConfig reads the standard OTEL_* variables the platform honours.
func LoadTracingConfig(getenv func(string) string) (TracingConfig, error) {
	cfg := TracingConfig{SampleRatio: DefaultTraceSampleRatio}
	if raw := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT")); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			// The value is not echoed: an operator may have put credentials in it.
			return TracingConfig{}, errors.New("invalid OTEL_EXPORTER_OTLP_ENDPOINT: must be an http(s) URL without credentials")
		}
		cfg.EndpointURL = strings.TrimRight(raw, "/")
	}
	if raw := strings.TrimSpace(getenv("OTEL_TRACES_SAMPLER_ARG")); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(ratio) || ratio < 0 || ratio > 1 {
			return TracingConfig{}, fmt.Errorf("invalid OTEL_TRACES_SAMPLER_ARG %q: must be between 0 and 1", raw)
		}
		cfg.SampleRatio = ratio
	}
	return cfg, nil
}

// Tracing owns the tracer provider of one process. It is injected explicitly;
// the OpenTelemetry globals are never touched.
type Tracing struct {
	tracer   trace.Tracer
	shutdown func(context.Context) error
}

// NewTracing builds the tracer provider. Without an endpoint it returns a
// no-op tracer, so callers never need to branch.
func NewTracing(ctx context.Context, cfg TracingConfig, service, version, env string) (*Tracing, error) {
	if cfg.EndpointURL == "" {
		return disabledTracing(), nil
	}
	exp, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(cfg.EndpointURL+"/v1/traces"),
		otlptracehttp.WithTimeout(traceExportTimeout),
	)
	if err != nil {
		return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
	}
	return newTracing(sdktrace.NewBatchSpanProcessor(exp,
		sdktrace.WithMaxQueueSize(traceMaxQueueSize), // full queue drops spans, never blocks requests
		sdktrace.WithExportTimeout(traceExportTimeout),
	), cfg.SampleRatio, service, version, env), nil
}

func newTracing(sp sdktrace.SpanProcessor, ratio float64, service, version, env string) *Tracing {
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(sp),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
		sdktrace.WithResource(resource.NewSchemaless(
			attribute.String("service.name", service),
			attribute.String("service.version", version),
			attribute.String("deployment.environment.name", env),
		)),
	)
	return &Tracing{tracer: tp.Tracer(tracerName), shutdown: tp.Shutdown}
}

func disabledTracing() *Tracing {
	return &Tracing{
		tracer:   noop.NewTracerProvider().Tracer(tracerName),
		shutdown: func(context.Context) error { return nil },
	}
}

// Tracer returns the process tracer.
func (t *Tracing) Tracer() trace.Tracer { return t.tracer }

// Shutdown flushes buffered spans, bounded by ctx.
func (t *Tracing) Shutdown(ctx context.Context) error { return t.shutdown(ctx) }

// HTTPMiddleware opens one server span per request, named after the route
// template. Incoming traceparent headers are ignored on purpose: the public
// edge is untrusted and a client must not force sampling or choose trace IDs.
func (t *Tracing) HTTPMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, span := t.tracer.Start(r.Context(), "http.request", trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()
			if !span.IsRecording() {
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			sw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r.WithContext(ctx))

			route := "unmatched"
			if rc := chi.RouteContext(ctx); rc != nil && rc.RoutePattern() != "" {
				route = rc.RoutePattern()
			}
			// Route template only: raw paths and queries may carry secrets.
			span.SetName("http " + route)
			span.SetAttributes(
				attribute.String("http.route", route),
				attribute.Int("http.response.status_code", sw.status),
			)
			if sw.status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, "")
			}
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status, s.wroteHeader = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.wroteHeader = true
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer (SSE).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// traceHandler adds trace_id and span_id to records logged with a context
// that carries a span (README §14.2).
type traceHandler struct{ slog.Handler }

func (h traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceHandler) WithGroup(name string) slog.Handler {
	return traceHandler{h.Handler.WithGroup(name)}
}
