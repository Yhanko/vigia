package main

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	modmetrics "github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	platmetrics "github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

var (
	telemetryPointsAcceptedDesc = prometheus.NewDesc(
		"vigia_metrics_points_accepted_total",
		"Total metric points accepted for asynchronous ingestion.",
		nil, nil,
	)
	telemetryEventsAcceptedDesc = prometheus.NewDesc(
		"vigia_telemetry_events_accepted_total",
		"Total generic telemetry events accepted for asynchronous ingestion.",
		nil, nil,
	)
	telemetryPointsRejectedDesc = prometheus.NewDesc(
		"vigia_metrics_point_rejected_total",
		"Metric points and telemetry batches rejected by bounded reason (ADR-007 §3.3).",
		[]string{"reason"}, nil,
	)
)

type telemetryMetricsCollector struct {
	m *modmetrics.OperationalMetrics
}

func (c telemetryMetricsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- telemetryPointsAcceptedDesc
	ch <- telemetryEventsAcceptedDesc
	ch <- telemetryPointsRejectedDesc
}

func (c telemetryMetricsCollector) Collect(ch chan<- prometheus.Metric) {
	counter := prometheus.CounterValue
	ch <- prometheus.MustNewConstMetric(telemetryPointsAcceptedDesc, counter, float64(c.m.MetricPointsAccepted.Load()))
	ch <- prometheus.MustNewConstMetric(telemetryEventsAcceptedDesc, counter, float64(c.m.TelemetryEventsAccepted.Load()))
	c.m.RangeRejected(func(reason string, n int64) {
		ch <- prometheus.MustNewConstMetric(telemetryPointsRejectedDesc, counter, float64(n), reason)
	})
}

func initMetricsAPI(
	pool *pgxpool.Pool,
	rdb *redis.Client,
	riverInsertClient *river.Client[pgx.Tx],
	authorizer modmetrics.Authorizer,
	credSvc *credentials.Service,
	limiter ratelimit.Limiter,
	trustedProxies []netip.Prefix,
	reg *platmetrics.Registry,
	clk clock.Clock,
	logger *slog.Logger,
) (*modmetrics.Handler, func(chi.Router), error) {
	store := modmetrics.NewPostgresTelemetryStore(pool)
	guard := modmetrics.NewRedisGuard(rdb, clk)
	obs := &modmetrics.OperationalMetrics{}
	if reg != nil {
		reg.MustRegister(telemetryMetricsCollector{m: obs})
	}
	svc, err := modmetrics.NewService(modmetrics.ServiceConfig{
		Store:        store,
		Guard:        guard,
		Enqueuer:     modmetrics.RiverEnqueuer{Client: riverInsertClient},
		Authorizer:   authorizer,
		PlanLimits:   modmetrics.NewPostgresPlanLimitsProvider(pool),
		Backpressure: jobs.NewBackpressureChecker(pool, jobs.QueueIngest),
		Metrics:      obs,
		Clock:        clk,
		Logger:       logger,
	})
	if err != nil {
		return nil, nil, err
	}
	h, err := modmetrics.NewHandler(modmetrics.HandlerConfig{
		Service:        svc,
		Auth:           credSvc,
		Limiter:        limiter,
		TrustedProxies: trustedProxies,
		Clock:          clk,
		Logger:         logger,
	})
	if err != nil {
		return nil, nil, err
	}
	return h, h.MountIngest, nil
}

// registerMetricsWorkers wires Phase 3 River workers and daily retention sweep
// into the vigia worker process.
func registerMetricsWorkers(
	workers *river.Workers,
	periodicJobs *[]*river.PeriodicJob,
	pool *pgxpool.Pool,
	logger *slog.Logger,
) error {
	store := modmetrics.NewPostgresTelemetryStore(pool)
	svc, err := modmetrics.NewService(modmetrics.ServiceConfig{
		Store:  store,
		Clock:  clock.System{},
		Logger: logger,
	})
	if err != nil {
		return err
	}
	river.AddWorker(workers, modmetrics.NewProcessMetricBatchWorker(svc))
	river.AddWorker(workers, modmetrics.NewProcessTelemetryEventBatchWorker(svc))
	river.AddWorker(workers, modmetrics.NewTelemetryRetentionSweepWorker(svc, logger))
	*periodicJobs = append(*periodicJobs, river.NewPeriodicJob(
		river.PeriodicInterval(24*time.Hour),
		func() (river.JobArgs, *river.InsertOpts) {
			return modmetrics.TelemetryRetentionSweepArgs{}, nil
		},
		&river.PeriodicJobOpts{RunOnStart: false},
	))
	return nil
}

// wrapReadCredentialAuth allows vg_cli_ Bearer tokens on read-only telemetry
// query endpoints (/api/v1/metrics/* and /api/v1/events) while delegating all
// cookie-session and state-changing requests to baseAuth (ADR-005 §3.2).
func wrapReadCredentialAuth(
	baseAuth func(http.Handler) http.Handler,
	credSvc credentials.Authenticator,
	trustedProxies []netip.Prefix,
) func(http.Handler) http.Handler {
	if baseAuth == nil || credSvc == nil {
		return baseAuth
	}
	cliAuth := credentials.AuthMiddleware(credSvc, credentials.ScopeRead, trustedProxies)
	return func(next http.Handler) http.Handler {
		cookieChain := baseAuth(next)
		cliChain := cliAuth(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet &&
				strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") &&
				(strings.HasPrefix(r.URL.Path, "/api/v1/metrics/") || r.URL.Path == "/api/v1/events") {
				cliChain.ServeHTTP(w, r)
				return
			}
			cookieChain.ServeHTTP(w, r)
		})
	}
}

func (s compositeAPIServer) QueryMetrics(w http.ResponseWriter, r *http.Request, params api.QueryMetricsParams) {
	if s.metrics == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.metrics.QueryMetrics(w, r, params)
}

func (s compositeAPIServer) GetMetricHistory(w http.ResponseWriter, r *http.Request, params api.GetMetricHistoryParams) {
	if s.metrics == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.metrics.GetMetricHistory(w, r, params)
}

func (s compositeAPIServer) ListMetricNames(w http.ResponseWriter, r *http.Request, params api.ListMetricNamesParams) {
	if s.metrics == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.metrics.ListMetricNames(w, r, params)
}

func (s compositeAPIServer) ListTelemetryEvents(w http.ResponseWriter, r *http.Request, params api.ListTelemetryEventsParams) {
	if s.metrics == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.metrics.ListTelemetryEvents(w, r, params)
}
