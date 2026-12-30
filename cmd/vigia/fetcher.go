package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/queue"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/internal/platform/telemetry"
)

// fetcherDeps groups the runtime dependencies shared by collector (Phase 6)
// and uptime monitor check (Phase 7) workers inside `vigia fetcher` (ADR-012 §3.1).
type fetcherDeps struct {
	cfg        config.Config
	pool       *pgxpool.Pool
	rdb        *redis.Client
	httpClient *ssrf.Client
	logger     *slog.Logger
	reg        *metrics.Registry
}

// fetcherNoopArgs / fetcherNoopWorker satisfy River's requirement that a client
// with configured queues has at least one registered worker even before Phases
// 6 (collectors) and 7 (monitors) wire their domain workers.
type fetcherNoopArgs struct{}

func (fetcherNoopArgs) Kind() string { return "fetcher_noop" }

type fetcherNoopWorker struct {
	river.WorkerDefaults[fetcherNoopArgs]
}

func (fetcherNoopWorker) Work(_ context.Context, _ *river.Job[fetcherNoopArgs]) error {
	return nil
}

// registerFetcherWorkers wires River workers for the `collectors` and `checks`
// queues. Keeping registration isolated in cmd/vigia/fetcher.go avoids
// conflicts in cmd/vigia/main.go while Phases 6 and 7 proceed in parallel.
func registerFetcherWorkers(d fetcherDeps, workers *river.Workers) ([]*river.PeriodicJob, error) {
	river.AddWorker(workers, fetcherNoopWorker{})
	return nil, addCheckWorker(d, workers)
}

// runFetcher starts the isolated outbound River processor (`vigia fetcher`,
// ADR-012 §3.1) consuming only the `collectors` and `checks` queues so the
// telemetry `worker` remains strictly isolated on the internal `backend` network.
func runFetcher() error {
	const serviceName = "vigia-fetcher"

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, serviceName, cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	reg := metrics.NewRegistry(string(jobs.RoleFetcher), version)
	obs, logger, err := newSelfObservabilityFromEnv(serviceName, cfg, reg, logger)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	defer obs.close(logger)

	if cfg.DatabaseURL == "" {
		return fmt.Errorf("%s: DATABASE_URL is required", serviceName)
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
	reg.MustRegister(metrics.PoolCollector(pool))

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

	httpClient, err := ssrf.NewClient(ssrf.Options{
		Timeout:          ssrf.DefaultTimeout,
		DialTimeout:      ssrf.DefaultDialTimeout,
		MaxResponseBytes: ssrf.DefaultMaxResponseBytes,
	})
	if err != nil {
		return fmt.Errorf("%s init ssrf client: %w", serviceName, err)
	}

	workers := river.NewWorkers()
	periodicJobs, err := registerFetcherWorkers(fetcherDeps{
		cfg:        cfg,
		pool:       pool,
		rdb:        rdb,
		httpClient: httpClient,
		logger:     logger,
		reg:        reg,
	}, workers)
	if err != nil {
		return fmt.Errorf("%s register workers: %w", serviceName, err)
	}

	var jobMetrics jobs.Metrics
	reg.MustRegister(jobsCollector{role: string(jobs.RoleFetcher), m: &jobMetrics})
	client, err := jobs.NewClient(jobs.ClientOptions{
		Pool:         pool,
		Role:         jobs.RoleFetcher,
		Workers:      workers,
		PeriodicJobs: periodicJobs,
		Logger:       logger,
		Metrics:      &jobMetrics,
		Middleware:   obs.riverMiddleware(),
	})
	if err != nil {
		return err
	}

	adminChecks := []httpserver.ReadinessCheck{{
		Name:  "postgres",
		Check: func(c context.Context) error { return pool.Ping(c) },
	}}
	if rdb != nil {
		adminChecks = append(adminChecks, httpserver.ReadinessCheck{
			Name:  "redis",
			Check: func(c context.Context) error { return rdb.Ping(c).Err() },
		})
	}
	adminSrv := httpserver.NewAdmin(httpserver.AdminOptions{
		Port:            cfg.AdminPort,
		Logger:          logger,
		ReadinessChecks: adminChecks,
		Metrics:         reg.Handler(),
	})
	defer startPprof(os.Getenv, logger)()
	adminErr := make(chan error, 1)
	go func() {
		logger.Info("admin server listening", "addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			adminErr <- fmt.Errorf("%s admin server: %w", serviceName, err)
		}
	}()

	if err := client.Start(ctx); err != nil {
		return fmt.Errorf("%s start river: %w", serviceName, err)
	}
	logger.Info("river processor started", "role", string(jobs.RoleFetcher))

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-adminErr:
		logger.Error("admin server failed, stopping fetcher", "error", runErr)
	}
	stopErr := stopRiverGracefully(client, cfg.WorkerShutdownTimeout, logger, jobs.RoleFetcher)
	adminCtx, adminCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer adminCancel()
	if err := adminSrv.Shutdown(adminCtx); err != nil {
		stopErr = errors.Join(stopErr, fmt.Errorf("%s admin shutdown: %w", serviceName, err))
	}
	if stopErr == nil && runErr == nil {
		logger.Info("river processor stopped cleanly", "role", string(jobs.RoleFetcher),
			"completed", jobMetrics.Completed.Load(), "failed", jobMetrics.Failed.Load())
	}
	return errors.Join(runErr, stopErr)
}
