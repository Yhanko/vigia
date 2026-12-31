package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/riverqueue/river/rivertype"

	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/telemetry"
)

// selfObsFlushTimeout bounds each final flush (spans, error reports) so an
// unreachable collector cannot eat the container's stop_grace_period.
const selfObsFlushTimeout = time.Second

// selfObservability bundles what one process needs to observe itself:
// traces, query latency, job metrics and error reports (README §14).
type selfObservability struct {
	tracing     *telemetry.Tracing
	reporter    *telemetry.SelfReporter
	queryTracer *telemetry.QueryTracer
	jobMetrics  *metrics.JobMetrics
}

// newSelfObservability reads OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_TRACES_SAMPLER_ARG
// and VIGIA_SELF_DSN_FILE. All are optional; an invalid value stops the start-up.
// It returns the logger to use from here on.
func newSelfObservability(getenv func(string) string, service string, cfg config.Config, reg *metrics.Registry, logger *slog.Logger) (*selfObservability, *slog.Logger, error) {
	tcfg, err := telemetry.LoadTracingConfig(getenv)
	if err != nil {
		return nil, nil, err
	}
	dsn, err := config.ReadSecretFile(getenv, "VIGIA_SELF_DSN_FILE")
	if err != nil {
		return nil, nil, err
	}
	reporter, err := telemetry.NewSelfReporter(dsn.Value(), service, version, cfg.AppEnv)
	if err != nil {
		return nil, nil, err
	}
	tracing, err := telemetry.NewTracing(context.Background(), tcfg, service, version, cfg.AppEnv)
	if err != nil {
		return nil, nil, err
	}
	o := &selfObservability{
		tracing:     tracing,
		reporter:    reporter,
		queryTracer: telemetry.NewQueryTracer(tracing, reg.QueryObserver()),
		jobMetrics:  reg.NewJobMetrics(),
	}
	if reporter != nil {
		logger = slog.New(reporter.Handler(logger.Handler()))
	}
	logger.Info("self-observability configured",
		"traces", tcfg.EndpointURL != "", "trace_sample_ratio", tcfg.SampleRatio, "error_reports", reporter != nil)
	return o, logger, nil
}

// newSelfObservabilityFromEnv is newSelfObservability over the process environment.
func newSelfObservabilityFromEnv(service string, cfg config.Config, reg *metrics.Registry, logger *slog.Logger) (*selfObservability, *slog.Logger, error) {
	return newSelfObservability(os.Getenv, service, cfg, reg, logger)
}

// ObserveAttempt implements jobs.AttemptObserver.
func (o *selfObservability) ObserveAttempt(kind, queue string, outcome jobs.Outcome, redelivery bool, wait, run time.Duration) {
	o.jobMetrics.Observe(kind, queue, string(outcome), redelivery, outcome == jobs.OutcomeOK, wait, run)
}

func (o *selfObservability) riverMiddleware() []rivertype.Middleware {
	return jobs.ObservabilityMiddleware(o.tracing.Tracer(), o)
}

// httpMiddleware measures and traces every public request.
func (o *selfObservability) httpMiddleware(reg *metrics.Registry) func(http.Handler) http.Handler {
	measure, traced := reg.HTTPMiddleware(), o.tracing.HTTPMiddleware()
	return func(next http.Handler) http.Handler { return measure(traced(next)) }
}

func (o *selfObservability) close(logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), selfObsFlushTimeout)
	defer cancel()
	if err := o.tracing.Shutdown(ctx); err != nil {
		logger.Warn("trace flush incomplete at shutdown", "error", err)
	}
	o.reporter.Close(selfObsFlushTimeout)
}
