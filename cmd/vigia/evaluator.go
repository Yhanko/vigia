package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/oncall"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/stream"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/features"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	platmetrics "github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/queue"
	"github.com/Yhanko/vigia/internal/platform/telemetry"
)

type incidentStreamAdapter struct {
	broker *stream.Broker
	logger *slog.Logger
}

func (a incidentStreamAdapter) PublishIncidentEvent(ctx context.Context, ev incidents.StreamEvent) {
	if a.broker == nil {
		return
	}
	if _, err := a.broker.Publish(ctx, stream.Event{
		Organization:  ev.OrganizationID,
		Type:          ev.Type,
		ResourceID:    ev.ResourceID,
		ProjectID:     ev.ProjectID,
		EnvironmentID: ev.EnvironmentID,
		Severity:      ev.Severity,
		Status:        ev.Status,
		OccurredAt:    ev.OccurredAt,
	}); err != nil && a.logger != nil {
		a.logger.Warn("failed to publish incident SSE event", "error", err)
	}
}

type alertStreamAdapter struct {
	broker *stream.Broker
	logger *slog.Logger
}

func (a alertStreamAdapter) PublishStreamEvent(ctx context.Context, ev alerts.MetricAlertStreamEvent) {
	if a.broker == nil {
		return
	}
	if _, err := a.broker.Publish(ctx, stream.Event{
		Organization:  ev.OrganizationID,
		TargetUserID:  ev.UserID,
		Type:          ev.Type,
		ResourceID:    ev.ResourceID,
		ProjectID:     ev.ProjectID,
		EnvironmentID: ev.EnvironmentID,
		Severity:      ev.Severity,
		Status:        ev.Status,
		OccurredAt:    ev.OccurredAt,
	}); err != nil && a.logger != nil {
		a.logger.Warn("failed to publish metric alert SSE event", "error", err)
	}
}

type phase4APIBundle struct {
	mountStream func(chi.Router)
	mountV1     func(chi.Router)
	shutdown    func()
}

func initPhase4API(
	pool *pgxpool.Pool,
	rdb *redis.Client,
	orgSvc *organizations.Service,
	alertHandler *alerts.Handler,
	credSvc *credentials.Service,
	trustedProxies []netip.Prefix,
	clk clock.Clock,
	logger *slog.Logger,
) (*phase4APIBundle, error) {
	broker := stream.NewBroker(rdb, clk, logger)

	incSvc, err := incidents.NewService(incidents.ServiceConfig{
		Pool:       pool,
		Authorizer: orgSvc,
		Publisher:  incidentStreamAdapter{broker: broker, logger: logger},
		Clock:      clk,
		Logger:     logger,
	})
	if err != nil {
		return nil, err
	}
	incHandler, err := incidents.NewHandler(incSvc, trustedProxies, logger)
	if err != nil {
		return nil, err
	}

	onCallSvc, err := oncall.NewService(pool, orgSvc, clk)
	if err != nil {
		return nil, err
	}
	onCallHandler := oncall.NewHandler(onCallSvc, trustedProxies, logger)

	var credAuth credentials.Authenticator
	if credSvc != nil {
		credAuth = credSvc
	}
	streamHandler, err := stream.NewHandler(stream.HandlerConfig{
		Broker:         broker,
		Pool:           pool,
		Authorizer:     orgSvc,
		CredAuth:       credAuth,
		TrustedProxies: trustedProxies,
		Clock:          clk,
		Logger:         logger,
	})
	if err != nil {
		return nil, err
	}

	return &phase4APIBundle{
		mountStream: streamHandler.MountStream,
		mountV1: func(v1 chi.Router) {
			incHandler.Mount(v1)
			onCallHandler.Mount(v1)
			streamHandler.MountAuthenticated(v1)
			if alertHandler != nil {
				alertHandler.MountMetricRuleRoutes(v1)
			}
		},
		shutdown: broker.Shutdown,
	}, nil
}

var (
	evalRulesDesc = prometheus.NewDesc("vigia_evaluator_rules_evaluated_total",
		"Total metric alert rule scopes evaluated.", nil, nil)
	evalErrorsDesc = prometheus.NewDesc("vigia_evaluator_errors_total",
		"Total metric alert rule evaluation errors.", nil, nil)
	evalMissedDesc = prometheus.NewDesc("vigia_evaluator_missed_schedules_total",
		"Detected missed metric alert evaluation schedules.", nil, nil)
	evalMetaAlertsDesc = prometheus.NewDesc("vigia_evaluator_meta_alerts_total",
		"Meta-alerts triggered on repeated alert engine evaluation failures.", nil, nil)
)

type evaluatorMetricsCollector struct {
	m *alerts.EvaluatorMetrics
}

func (c evaluatorMetricsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- evalRulesDesc
	ch <- evalErrorsDesc
	ch <- evalMissedDesc
	ch <- evalMetaAlertsDesc
}

func (c evaluatorMetricsCollector) Collect(ch chan<- prometheus.Metric) {
	counter := prometheus.CounterValue
	ch <- prometheus.MustNewConstMetric(evalRulesDesc, counter, float64(c.m.RulesEvaluated.Load()))
	ch <- prometheus.MustNewConstMetric(evalErrorsDesc, counter, float64(c.m.EvaluationErrors.Load()))
	ch <- prometheus.MustNewConstMetric(evalMissedDesc, counter, float64(c.m.MissedSchedules.Load()))
	ch <- prometheus.MustNewConstMetric(evalMetaAlertsDesc, counter, float64(c.m.MetaAlertsTriggered.Load()))
}

// runEvaluator runs the `vigia evaluator` subcommand evaluating active metric
// alert rules when they are due, with missed-schedule detection,
// incident lifecycle updates, SSE publishing, and meta-alerting (README §4.4, §7.5).
func runEvaluator() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, "vigia-evaluator", cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	reg := platmetrics.NewRegistry("evaluator", version)
	obs, logger, err := newSelfObservabilityFromEnv("vigia-evaluator", cfg, reg, logger)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	defer obs.close(logger)

	if cfg.DatabaseURL == "" {
		return errors.New("vigia-evaluator: DATABASE_URL is required")
	}
	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := database.NewPool(ctx, dsn, database.PoolOptions{
		MaxConns:         cfg.DatabaseMaxConns,
		StatementTimeout: cfg.DatabaseStatementTimeout,
		Tracer:           obs.queryTracer,
	})
	if err != nil {
		return err
	}
	defer pool.Close()
	reg.MustRegister(platmetrics.PoolCollector(pool))

	if err := enforceRuntimeDBRole(cfg.AppEnv, database.VerifyNonPrivilegedRole(ctx, pool), logger); err != nil {
		return err
	}

	var rdb *redis.Client
	if cfg.RedisAddr != "" {
		rdb, err = queue.NewRedisClient(ctx, cfg.RedisAddr, cfg.RedisPassword.Value())
		if err != nil {
			return err
		}
		defer rdb.Close()
	}

	var riverInsertClient *river.Client[pgx.Tx]
	riverInsertClient, err = jobs.NewClient(jobs.ClientOptions{
		Pool:       pool,
		Role:       jobs.RoleInsertOnly,
		Logger:     logger,
		Middleware: obs.riverMiddleware(),
	})
	if err != nil {
		return err
	}

	broker := stream.NewBroker(rdb, clock.System{}, logger)
	defer broker.Shutdown()

	incSvc, err := incidents.NewService(incidents.ServiceConfig{
		Pool:      pool,
		Publisher: incidentStreamAdapter{broker: broker, logger: logger},
		Clock:     clock.System{},
		Logger:    logger,
	})
	if err != nil {
		return err
	}

	evalMetrics := &alerts.EvaluatorMetrics{}
	reg.MustRegister(evaluatorMetricsCollector{m: evalMetrics})

	evaluator, err := alerts.NewMetricEvaluator(alerts.MetricEvaluatorConfig{
		Pool:      pool,
		Incidents: incSvc,
		Enqueuer:  alerts.RiverTxEnqueuer{Client: riverInsertClient},
		Publisher: alertStreamAdapter{broker: broker, logger: logger},
		Clock:     clock.System{},
		Logger:    logger,
		Metrics:   evalMetrics,
	})
	if err != nil {
		return err
	}

	checks := []httpserver.ReadinessCheck{{
		Name:  "postgres",
		Check: func(c context.Context) error { return pool.Ping(c) },
	}}
	if rdb != nil {
		checks = append(checks, httpserver.ReadinessCheck{
			Name:  "redis",
			Check: func(c context.Context) error { return rdb.Ping(c).Err() },
		})
	}
	adminSrv := httpserver.NewAdmin(httpserver.AdminOptions{
		Port:            cfg.AdminPort,
		Logger:          logger,
		ReadinessChecks: checks,
		Metrics:         reg.Handler(),
	})
	adminErr := make(chan error, 1)
	go func() {
		logger.Info("admin server listening", "addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			adminErr <- fmt.Errorf("vigia-evaluator admin server: %w", err)
		}
	}()

	// Each rule has its own interval, 15 s at least. A cycle only takes the ones
	// that are due, and what does not fit in it goes first in the next.
	const cycleEvery, cycleLimit = 5 * time.Second, 60 * time.Second
	logger.Info("metric alert evaluator started", "cycle", cycleEvery.String())
	ticker := time.NewTicker(cycleEvery)
	defer ticker.Stop()

	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case runErr = <-adminErr:
			logger.Error("admin server failed, stopping evaluator", "error", runErr)
			break loop
		case <-ticker.C:
			if !cfg.Features.Enabled(features.MetricAlerts) {
				continue
			}
			cycleCtx, cancel := context.WithTimeout(ctx, cycleLimit)
			if _, cErr := evaluator.RunCycle(cycleCtx); cErr != nil && !errors.Is(cErr, context.Canceled) {
				logger.Error("evaluator cycle failed", "error", cErr)
			}
			cancel()
		}
	}

	adminCtx, adminCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer adminCancel()
	stopErr := adminSrv.Shutdown(adminCtx)
	if stopErr == nil && runErr == nil {
		logger.Info("metric alert evaluator stopped cleanly",
			"evaluated", evalMetrics.RulesEvaluated.Load(),
			"errors", evalMetrics.EvaluationErrors.Load(),
		)
	}
	return errors.Join(runErr, stopErr)
}
