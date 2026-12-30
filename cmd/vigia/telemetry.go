package main

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	modtelemetry "github.com/Yhanko/vigia/internal/modules/telemetry"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

// telemetryMetrics counts logs and spans for /metrics.
type telemetryMetrics struct {
	records *prometheus.CounterVec
	refused *prometheus.CounterVec
}

func newTelemetryMetrics() telemetryMetrics {
	return telemetryMetrics{
		records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vigia_telemetry_records_total", Help: "Logs and spans received, by outcome.",
		}, []string{"signal", "outcome"}),
		refused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vigia_telemetry_requests_refused_total", Help: "Log and span requests refused, by reason.",
		}, []string{"reason"}),
	}
}

// Records implements telemetry.Observer.
func (m telemetryMetrics) Records(signal, outcome string, n int) {
	if n > 0 {
		m.records.WithLabelValues(signal, outcome).Add(float64(n))
	}
}

// Refused implements telemetry.Observer.
func (m telemetryMetrics) Refused(reason string) { m.refused.WithLabelValues(reason).Inc() }

func newTelemetryIngest(cfg config.Config, pool *pgxpool.Pool, rdb *redis.Client, client *river.Client[pgx.Tx], creds *credentials.Service,
	limits *quotas.Service, limiter ratelimit.Limiter, reg *metrics.Registry, clk clock.Clock, logger *slog.Logger,
) (*modtelemetry.Ingest, error) {
	m := newTelemetryMetrics()
	reg.MustRegister(m.records, m.refused)
	return modtelemetry.NewIngest(modtelemetry.IngestConfig{
		Auth: creds, Quotas: limits, Limiter: limiter, Observer: m,
		Backpressure:  jobs.NewBackpressureChecker(pool, jobs.QueueTelemetry),
		Requests:      modtelemetry.RedisRequestLog{Client: rdb, Logger: logger},
		Enqueuer:      modtelemetry.RiverEnqueuer{Client: client},
		Sampler:       modtelemetry.NewProjectSampler(pool, clk),
		MaxBatchItems: cfg.OTLPMaxBatchItems, TrustedProxies: cfg.TrustedProxies, Clock: clk, Logger: logger,
	})
}

func newTelemetryHandler(cfg config.Config, pool *pgxpool.Pool, rdb *redis.Client, orgs *organizations.Service, clk clock.Clock, logger *slog.Logger) *modtelemetry.Handler {
	return modtelemetry.NewHandler(modtelemetry.NewService(pool, orgs, rdb, clk, logger), cfg.TrustedProxies, logger)
}

// addTelemetryWorkers registers, in the worker, the jobs that store logs and
// spans and the one that drops old ones.
func addTelemetryWorkers(workers *river.Workers, pool *pgxpool.Pool) *river.PeriodicJob {
	writer := modtelemetry.Writer{Pool: pool}
	river.AddWorker(workers, &modtelemetry.LogsWorker{Writer: writer})
	river.AddWorker(workers, &modtelemetry.SpansWorker{Writer: writer})
	river.AddWorker(workers, &modtelemetry.RetentionWorker{Pool: pool})
	// Hourly, so a restart never leaves a day without it. Dropping is idempotent.
	return river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
		func() (river.JobArgs, *river.InsertOpts) { return modtelemetry.TelemetryRetentionArgs{}, nil }, nil)
}

func (s compositeAPIServer) SearchProjectLogs(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.SearchProjectLogsParams) {
	if s.telemetry == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.telemetry.SearchProjectLogs(w, r, orgId, projectId, p)
}

func (s compositeAPIServer) ListProjectTraces(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.ListProjectTracesParams) {
	if s.telemetry == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.telemetry.ListProjectTraces(w, r, orgId, projectId, p)
}

func (s compositeAPIServer) GetProjectServiceMap(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.GetProjectServiceMapParams) {
	if s.telemetry == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.telemetry.GetProjectServiceMap(w, r, orgId, projectId, p)
}

func (s compositeAPIServer) GetOrganizationTrace(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, traceId api.TraceIDPath) {
	if s.telemetry == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.telemetry.GetOrganizationTrace(w, r, orgId, traceId)
}
