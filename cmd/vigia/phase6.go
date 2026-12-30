package main

import (
	"log/slog"
	"net/netip"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/collectors"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

var (
	collectorFailuresDesc = prometheus.NewDesc(
		"vigia_collector_failures_total",
		"Total pull collector failures by bounded error code (ADR-012 §3.7).",
		[]string{"code"}, nil,
	)
	collectorRunsSucceededDesc = prometheus.NewDesc(
		"vigia_collector_runs_succeeded_total",
		"Total pull collector runs completed successfully.",
		nil, nil,
	)
	collectorAutoDisabledDesc = prometheus.NewDesc(
		"vigia_collector_auto_disabled_total",
		"Total pull collectors auto-disabled after consecutive failures.",
		nil, nil,
	)
	collectorCursorLagDesc = prometheus.NewDesc(
		"vigia_collector_cursor_lag_seconds",
		"Most recent observed temporal cursor lag in seconds across pull collectors.",
		nil, nil,
	)
)

type collectorsMetricsCollector struct {
	m *collectors.OperationalMetrics
}

func (c collectorsMetricsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- collectorFailuresDesc
	ch <- collectorRunsSucceededDesc
	ch <- collectorAutoDisabledDesc
	ch <- collectorCursorLagDesc
}

func (c collectorsMetricsCollector) Collect(ch chan<- prometheus.Metric) {
	if c.m == nil {
		return
	}
	c.m.RangeFailures(func(code string, n int64) {
		ch <- prometheus.MustNewConstMetric(collectorFailuresDesc, prometheus.CounterValue, float64(n), code)
	})
	ch <- prometheus.MustNewConstMetric(collectorRunsSucceededDesc, prometheus.CounterValue, float64(c.m.RunsSucceeded.Load()))
	ch <- prometheus.MustNewConstMetric(collectorAutoDisabledDesc, prometheus.CounterValue, float64(c.m.AutoDisabled.Load()))
	ch <- prometheus.MustNewConstMetric(collectorCursorLagDesc, prometheus.GaugeValue, float64(c.m.CursorLagSeconds.Load()))
}

func initPhase6API(
	cfg config.Config,
	pool *pgxpool.Pool,
	rdb *redis.Client,
	riverInsertClient *river.Client[pgx.Tx],
	orgSvc *organizations.Service,
	cipher collectors.SecretCipher,
	limiter ratelimit.Limiter,
	trustedProxies []netip.Prefix,
	clk clock.Clock,
	logger *slog.Logger,
) (func(chi.Router), error) {
	if pool == nil || cipher == nil {
		return nil, nil
	}
	var enq collectors.JobEnqueuer
	if riverInsertClient != nil {
		enq = collectors.RiverEnqueuer{Client: riverInsertClient}
	}
	svc, err := collectors.NewService(collectors.ServiceConfig{
		Pool:         pool,
		Redis:        rdb,
		Authorizer:   orgSvc,
		Cipher:       cipher,
		Enqueuer:     enq,
		PGXDialer:    ssrf.NewPGXDialer(ssrf.PGXDialerOptions{MaxReadBytes: collectors.MaxDBReadBytes}),
		RequireHTTPS: !cfg.IsDevelopment(),
		Clock:        clk,
		Logger:       logger,
	})
	if err != nil {
		return nil, err
	}
	h, err := collectors.NewHandler(svc, limiter, trustedProxies, logger)
	if err != nil {
		return nil, err
	}
	return h.Mount, nil
}
