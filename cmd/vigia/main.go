// Command vigia: single static binary with one subcommand per runtime role (README §4.4).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/audit"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/dashboards"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/identity/password"
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	modmetrics "github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/oncall"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/privacy"
	"github.com/Yhanko/vigia/internal/modules/projects"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/modules/sourcemaps"
	"github.com/Yhanko/vigia/internal/modules/stream"
	modtelemetry "github.com/Yhanko/vigia/internal/modules/telemetry"
	"github.com/Yhanko/vigia/internal/platform/background"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/features"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/mailer"
	"github.com/Yhanko/vigia/internal/platform/metrics"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
	"github.com/Yhanko/vigia/internal/platform/objectstore/disk"
	"github.com/Yhanko/vigia/internal/platform/queue"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/telemetry"
	"github.com/Yhanko/vigia/migrations"
)

// Injected at build time via -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "none"
)

const usage = `Usage: vigia <command>

Commands:
  api                            Start the HTTP API server
  worker                         Start the River background worker (ingest, alerts, maintenance + periodic jobs)
  dispatcher                     Start the River notification dispatcher (notifications queue)
  fetcher                        Start the River outbound fetcher (collectors and checks queues)
  evaluator                      Start the metric alert rule evaluator (ADR-011 / Phase 4)
  migrate [up|down|status|version]  Run embedded SQL database migrations (default: up)
  db ensure-roles                Create/update PostgreSQL runtime roles (vigia_app, vigia_definer) without running migrations
  db rewrap-keys                 Move all encrypted data to the first key of ENCRYPTION_KEY_FILE
  discord register-commands      Register the commands of the Discord bot (safe to repeat)
  healthcheck                    Check local /health/live (for container HEALTHCHECK)
  version                        Print binary version`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "api":
		err = runAPI()
	case "worker":
		err = runRiverRole(jobs.RoleWorker, "vigia-worker")
	case "dispatcher":
		err = runRiverRole(jobs.RoleDispatcher, "vigia-dispatcher")
	case "fetcher":
		err = runFetcher()
	case "evaluator":
		err = runEvaluator()
	case "migrate":
		action := "up"
		if len(os.Args) >= 3 {
			action = os.Args[2]
		}
		err = runMigrate(action)
	case "db":
		switch {
		case len(os.Args) >= 3 && os.Args[2] == "ensure-roles":
			err = runEnsureRoles()
		case len(os.Args) >= 3 && os.Args[2] == "rewrap-keys":
			err = runRewrapKeys()
		default:
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
	case "discord":
		if len(os.Args) < 3 || os.Args[2] != "register-commands" {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		err = runRegisterDiscordCommands()
	case "healthcheck":
		err = runHealthcheck()
	case "version":
		fmt.Printf("vigia %s (commit %s)\n", version, commit)
		return
	case "-h", "--help", "help":
		fmt.Println(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n\n%s\n", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		slog.Error("process exited with error", "error", err)
		os.Exit(1)
	}
}

func runAPI() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	providerRegistry := defaultProviderRegistry()
	if err := providerRegistry.ValidateConfig(cfg); err != nil {
		return err
	}

	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, "vigia-api", cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	reg := metrics.NewRegistry("api", version)
	obs, logger, err := newSelfObservabilityFromEnv("vigia-api", cfg, reg, logger)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	defer obs.close(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var encrypter *crypto.EnvelopeEncrypter
	if !cfg.EncryptionKey.IsEmpty() {
		kr, err := crypto.ParseKeyring([]byte(cfg.EncryptionKey.Value()))
		if err != nil {
			return fmt.Errorf("load ENCRYPTION_KEY_FILE: %w", err)
		}
		encrypter, err = crypto.NewEnvelopeEncrypter(kr)
		if err != nil {
			return fmt.Errorf("init envelope encrypter: %w", err)
		}
		logger.Info("encryption keyring loaded", "active_key_id", kr.ActiveKeyID())
	} else {
		logger.Warn("ENCRYPTION_KEY_FILE not set; running without envelope encryption")
	}

	var (
		checks []httpserver.ReadinessCheck
		pool   *pgxpool.Pool
		rdb    *redis.Client
	)

	if cfg.DatabaseURL != "" {
		dsn, err := cfg.DatabaseDSN()
		if err != nil {
			return err
		}
		pool, err = database.NewPool(ctx, dsn, database.PoolOptions{
			MaxConns:         cfg.DatabaseMaxConns,
			StatementTimeout: cfg.DatabaseStatementTimeout,
			Tracer:           obs.queryTracer,
		})
		if err != nil {
			return err
		}
		defer pool.Close()
		logger.Info("connected to PostgreSQL")

		if err := enforceRuntimeDBRole(cfg.AppEnv, database.VerifyNonPrivilegedRole(ctx, pool), logger); err != nil {
			return err
		}

		checks = append(checks, httpserver.ReadinessCheck{
			Name:  "postgres",
			Check: func(c context.Context) error { return pool.Ping(c) },
		})
		// The api owns the queue snapshot: it must stay visible when the
		// worker is down, which is exactly when the backlog grows.
		reg.MustRegister(metrics.PoolCollector(pool), metrics.QueueCollector(jobs.QueueSnapshotter{Pool: pool}),
			metrics.StorageCollector(database.StorageStatsReader{Pool: pool}))
	} else {
		logger.Warn("DATABASE_URL not set; running without database connection")
	}

	if cfg.RedisAddr != "" {
		rdb, err = queue.NewRedisClient(ctx, cfg.RedisAddr, cfg.RedisPassword.Value())
		if err != nil {
			return err
		}
		defer rdb.Close()
		logger.Info("connected to Redis", "addr", cfg.RedisAddr)
		reg.MustRegister(metrics.RedisCollector(rdb))

		checks = append(checks, httpserver.ReadinessCheck{
			Name:  "redis",
			Check: func(c context.Context) error { return rdb.Ping(c).Err() },
		})
	} else {
		logger.Warn("REDIS_ADDR not set; running without Redis connection")
	}

	clk := clock.System{}
	var (
		limiter          *ratelimit.RedisLimiter
		apiRateLimitMW   func(http.Handler) http.Handler
		apiSessionRateMW func(http.Handler) http.Handler
	)
	if rdb != nil {
		limiter, err = ratelimit.NewRedisLimiter(rdb, clk)
		if err != nil {
			return err
		}
		// Before authentication, a high limit per address protects the session
		// lookup. After it, each session has its own count, and public routes
		// have the same low limit per address (CTO #118).
		apiRateLimitMW = ratelimit.Middleware(ratelimit.MiddlewareOptions{
			Limiter:        limiter,
			KeyPrefix:      "api:address",
			Limit:          1200,
			Window:         time.Minute,
			TrustedProxies: cfg.TrustedProxies,
			Logger:         logger,
		})
		apiSessionRateMW = ratelimit.Middleware(ratelimit.MiddlewareOptions{
			Limiter:   limiter,
			KeyPrefix: "api",
			Key:       identity.RateLimitKey(cfg.TrustedProxies),
			Limit:     120,
			Window:    time.Minute,
			Logger:    logger,
		})
	}

	var (
		idHandler         *identity.Handler
		orgHandler        *organizations.Handler
		audHandler        *audit.Handler
		privHandler       *privacy.Handler
		phase7            phase7API
		telemetryHandler  *modtelemetry.Handler
		projHandler       *projects.Handler
		credHandler       *credentials.Handler
		quotaHandler      *quotas.Handler
		issueHandler      *issues.Handler
		alertHandler      *alerts.Handler
		notifHandler      *notifications.Handler
		metricsHandler    *modmetrics.Handler
		mountIngestion    func(r chi.Router)
		mountIntegrations func(r chi.Router)
		mountV1           func(v1 chi.Router)
		phase4Shutdown    func()
		apiAuthMW         func(http.Handler) http.Handler
		apiIdempotencyMW  func(http.Handler) http.Handler
		credSvc           *credentials.Service
	)
	allowedOrigins := buildAllowedOrigins(cfg)

	providerEnv := OSProviderEnv()
	mailSender, err := newAccountMailer(cfg)
	if err != nil {
		return err
	}

	if pool != nil && limiter != nil && !cfg.SessionSecret.IsEmpty() {
		idStore, err := identity.NewPostgresStore(pool)
		if err != nil {
			return err
		}
		idHasher, err := password.NewHasher(password.Options{})
		if err != nil {
			return err
		}
		idSessions, err := session.NewCodec([]byte(cfg.SessionSecret.Value()), cfg.AppEnv)
		if err != nil {
			return err
		}
		var idMailer identity.Mailer
		if mailSender != nil {
			idMailer = mailSender
		}
		var idEnc identity.SecretEncrypter
		if encrypter != nil {
			idEnc = encrypter
		}
		runner := background.NewRunner(logger)
		defer func() {
			waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer waitCancel()
			runner.Close(waitCtx)
		}()
		idSvc, err := identity.NewService(identity.ServiceConfig{
			Store:           idStore,
			Hasher:          idHasher,
			Sessions:        idSessions,
			Limiter:         limiter,
			RateLimitSecret: []byte(cfg.SessionSecret.Value()),
			Encrypter:       idEnc,
			Mailer:          idMailer,
			AppURL:          cfg.AppURL,
			Clock:           clk,
			Logger:          logger,
			Background:      runner.Go,
		})
		if err != nil {
			return err
		}
		idHandler, err = identity.NewHandler(idSvc, idSessions, allowedOrigins, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}
		apiAuthMW = identity.SessionAndCSRFMiddleware(idSvc, idSessions, allowedOrigins)
		if rdb != nil {
			idemStore, err := queue.NewRedisIdempotencyStore(rdb)
			if err != nil {
				return err
			}
			apiIdempotencyMW = httpserver.IdempotencyMiddleware(httpserver.IdempotencyOptions{
				Store: idemStore,
				Principal: func(r *http.Request) (string, bool) {
					if active, ok := identity.ActiveSessionFromContext(r.Context()); ok {
						return "user:" + active.UserID, true
					}
					if cred, ok := credentials.CredentialFromContext(r.Context()); ok {
						return "cred:" + cred.ID, true
					}
					return "", false
				},
			})
		}

		var (
			credInvalidator    projects.CredentialCacheInvalidator
			orgCredInvalidator organizations.CredentialCacheInvalidator
		)
		if !cfg.APIKeyPepper.IsEmpty() {
			var credCache credentials.Cache
			if rdb != nil {
				credCache = credentials.NewRedisCache(rdb)
			}
			ingestHost := "ingest.vigia.local"
			rawIngestURL := cfg.IngestPublicURL
			if rawIngestURL == "" {
				rawIngestURL = cfg.AppURL
			}
			if u, uErr := url.Parse(rawIngestURL); uErr == nil && u.Host != "" {
				ingestHost = u.Host
			}
			credSvc, err = credentials.NewService(credentials.ServiceConfig{
				Pool:                     pool,
				Cache:                    credCache,
				Pepper:                   []byte(cfg.APIKeyPepper.Value()),
				SecondaryPepper:          []byte(cfg.APIKeyPepperSecondary.Value()),
				IngestHost:               ingestHost,
				MFARequiredForPrivileged: cfg.MFARequiredForPrivileged,
				Clock:                    clk,
				Logger:                   logger,
			})
			if err != nil {
				return err
			}
			defer func() {
				flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer flushCancel()
				credSvc.Close(flushCtx)
			}()
			credInvalidator = credSvc
			orgCredInvalidator = credSvc
			credHandler, err = credentials.NewHandler(credSvc, cfg.TrustedProxies, logger)
			if err != nil {
				return err
			}
		}

		var orgMailer organizations.Mailer
		var quotaMailer quotas.Mailer
		if mailSender != nil {
			orgMailer = mailSender
			quotaMailer = mailSender
		}

		// Create quota service first (authorizer set after orgSvc is created, or via two-step).
		// Pass quotaSvc into orgSvc and projSvc for hard plan limits (ADR-009 §3.1).
		quotaCheckerSvc, err := quotas.NewService(quotas.ServiceConfig{
			Pool:   pool,
			Redis:  rdb,
			Mailer: quotaMailer,
			Clock:  clk,
			Logger: logger,
		})
		if err != nil {
			return err
		}

		orgSvc, err := organizations.NewService(organizations.ServiceConfig{
			Pool:                     pool,
			Mailer:                   orgMailer,
			CredentialInvalidator:    orgCredInvalidator,
			QuotaChecker:             quotaCheckerSvc,
			AppURL:                   cfg.AppURL,
			MFARequiredForPrivileged: cfg.MFARequiredForPrivileged,
			Clock:                    clk,
		})
		if err != nil {
			return err
		}
		orgHandler, err = organizations.NewHandler(orgSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		quotaSvc, err := quotas.NewService(quotas.ServiceConfig{
			Pool:       pool,
			Redis:      rdb,
			Mailer:     quotaMailer,
			Authorizer: orgSvc,
			Clock:      clk,
			Logger:     logger,
		})
		if err != nil {
			return err
		}
		quotaHandler, err = quotas.NewHandler(quotaSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		audSvc, err := audit.NewService(pool)
		if err != nil {
			return err
		}
		audHandler, err = audit.NewHandler(audSvc, orgSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		riverInsertClient, err := jobs.NewClient(jobs.ClientOptions{
			Pool:       pool,
			Role:       jobs.RoleInsertOnly,
			Logger:     logger,
			Middleware: obs.riverMiddleware(),
		})
		if err != nil {
			return err
		}

		alertSvc, err := alerts.NewService(alerts.ServiceConfig{
			Pool:       pool,
			Authorizer: orgSvc,
			Limiter:    quotaCheckerSvc,
			Enqueuer:   alerts.RiverTxEnqueuer{Client: riverInsertClient},
			Clock:      clk,
			Logger:     logger,
		})
		if err != nil {
			return err
		}
		alertHandler, err = alerts.NewHandler(alertSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		var notifHandlerCipher notifications.SecretCipher
		if encrypter != nil {
			notifHandlerCipher = encrypter
		}
		notifAddrPepper := []byte(cfg.APIKeyPepper.Value())
		if len(notifAddrPepper) == 0 {
			notifAddrPepper = []byte(cfg.SessionSecret.Value())
		}
		activeSendersForCaps, _ := providerRegistry.BuildSenders(cfg, providerEnv)
		receiptsByChannel := make(map[port.Channel]bool, len(activeSendersForCaps))
		for _, s := range activeSendersForCaps {
			receiptsByChannel[s.Channel()] = s.Capabilities().DeliveryReceipts
		}
		notifHandler, err = notifications.NewHandler(notifications.HandlerConfig{
			Pool:                 pool,
			Authorizer:           orgSvc,
			Limiter:              quotaCheckerSvc,
			Cipher:               notifHandlerCipher,
			AddressPepper:        notifAddrPepper,
			DeliveryReceipts:     receiptsByChannel,
			WhatsAppSenderNumber: os.Getenv("WHATSAPP_SENDER_NUMBER"),
			TrustedProxies:       cfg.TrustedProxies,
			Clock:                clk,
			Logger:               logger,
		})
		if err != nil {
			return err
		}

		projSvc, err := projects.NewService(projects.ServiceConfig{
			Pool:                     pool,
			CredentialInvalidator:    credInvalidator,
			QuotaChecker:             quotaSvc,
			DefaultAlertRules:        alertSvc,
			MFARequiredForPrivileged: cfg.MFARequiredForPrivileged,
			Clock:                    clk,
		})
		if err != nil {
			return err
		}
		projHandler, err = projects.NewHandler(projSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		issueSvc, err := issues.NewService(issues.ServiceConfig{
			Pool:           pool,
			Authorizer:     orgSvc,
			AlertEvaluator: alerts.NewIssuesAdapter(alertSvc),
			Clock:          clk,
			Logger:         logger,
		})
		if err != nil {
			return err
		}
		issueHandler, err = issues.NewHandler(issueSvc, cfg.TrustedProxies, logger)
		if err != nil {
			return err
		}

		if cfg.Features.Enabled(features.Monitors) {
			phase7.monitors, err = newMonitorsHandler(pool, orgSvc, quotaCheckerSvc, riverInsertClient, clk, cfg.TrustedProxies, logger)
			if err != nil {
				return err
			}
		}
		phase7.dashboards = dashboards.NewHandler(dashboards.NewService(pool, orgSvc, clk), cfg.TrustedProxies, logger)

		telemetryHandler = newTelemetryHandler(cfg, pool, rdb, orgSvc, clk, logger)

		privHandler, err = newPrivacyHandler(cfg, pool, encrypter, orgSvc, riverInsertClient, clk, logger)
		if err != nil {
			return err
		}

		if credSvc != nil {
			ingestMetrics := &ingestion.Metrics{}
			ingestEnqueuer := ingestion.NewBatchingRiverEnqueuer(riverInsertClient)
			reg.MustRegister(ingestionCollector{m: ingestMetrics, enqueuer: ingestEnqueuer})
			ingestHandler, err := ingestion.NewHandler(ingestion.HandlerOptions{
				DSNAuth:              credSvc,
				Quotas:               quotaSvc,
				Limiter:              limiter,
				Redis:                rdb,
				Metrics:              ingestMetrics,
				Enqueuer:             ingestEnqueuer,
				Backpressure:         jobs.NewBackpressureChecker(pool, jobs.QueueIngest),
				AdvertiseUnsupported: cfg.IngestAdvertiseUnsupported,
				Clock:                clk,
				Logger:               logger,
			})
			if err != nil {
				return err
			}
			telemetryIngest, err := newTelemetryIngest(cfg, pool, rdb, riverInsertClient, credSvc, quotaSvc, limiter, reg, clk, logger)
			if err != nil {
				return err
			}
			mountIngestion = func(r chi.Router) {
				ingestHandler.Mount(r)
				cfg.Features.Gate(features.OTLPIngest, writeServiceUnavailable, telemetryIngest.Mount)(r)
			}

			// Mount source maps /api/0/ chunk-upload & assemble + /api/v1/.../sourcemaps (TASKS 2.4, ADR-017 §7, CTO #79).
			if encrypter != nil {
				objStore, oErr := openArtifactStore(cfg, os.Getenv, logger)
				if oErr != nil {
					return oErr
				}
				if objStore != nil {
					smSvc, smErr := sourcemaps.NewService(sourcemaps.ServiceConfig{
						Pool:     pool,
						Store:    objStore,
						Cipher:   encrypter,
						Enqueuer: sourcemaps.RiverBundleEnqueuer{Client: riverInsertClient},
						Clock:    clk,
						Logger:   logger,
					})
					if smErr != nil {
						if !cfg.IsDevelopment() {
							return fmt.Errorf("init sourcemaps service: %w", smErr)
						}
						logger.Warn("sourcemaps service disabled in development", "error", smErr)
					} else {
						smHandler, hErr := sourcemaps.NewHandler(sourcemaps.HandlerConfig{
							Service:        smSvc,
							Auth:           credSvc,
							Limiter:        limiter,
							PublicBaseURL:  cfg.AppURL,
							TrustedProxies: cfg.TrustedProxies,
							Logger:         logger,
						})
						if hErr != nil {
							if !cfg.IsDevelopment() {
								return fmt.Errorf("init sourcemaps handler: %w", hErr)
							}
							logger.Warn("sourcemaps handler disabled in development", "error", hErr)
						} else {
							prevMount := mountIngestion
							mountIngestion = func(r chi.Router) {
								prevMount(r)
								smHandler.MountSentryAPI0(r)
							}
						}
					}
				}
			}
		}

		// Phase 3: Metrics & generic telemetry events (ADR-007, ADR-016).
		var mountMetricsIngest func(chi.Router)
		metricsHandler, mountMetricsIngest, err = initMetricsAPI(pool, rdb, riverInsertClient, orgSvc, credSvc, limiter, cfg.TrustedProxies, reg, clk, logger)
		if err != nil {
			return err
		}
		if mountMetricsIngest != nil {
			prevMount := mountIngestion
			mountIngestion = func(r chi.Router) {
				if prevMount != nil {
					prevMount(r)
				}
				mountMetricsIngest(r)
			}
		}
		apiAuthMW = wrapReadCredentialAuth(apiAuthMW, credSvc, cfg.TrustedProxies)

		// Phase 4: Incidents, silences, maintenance windows, metric rules, and SSE stream (ADR-011).
		phase4, err := initPhase4API(pool, rdb, orgSvc, alertHandler, credSvc, cfg.TrustedProxies, clk, logger)
		if err != nil {
			return err
		}
		if phase4 != nil {
			prevMount := mountIngestion
			mountIngestion = func(r chi.Router) {
				if prevMount != nil {
					prevMount(r)
				}
				phase4.mountStream(r)
			}
			mountV1 = phase4.mountV1
			phase4Shutdown = phase4.shutdown
		}

		// Phase 5: Outbound Webhooks (SSRF + HMAC + Challenge-Echo) and Web Push (VAPID).
		if encrypter != nil {
			mountPhase5, p5Err := initPhase5API(cfg, pool, orgSvc, encrypter, limiter, quotaCheckerSvc, cfg.TrustedProxies, clk, logger)
			if p5Err != nil {
				return p5Err
			}
			if mountPhase5 != nil {
				prevV1 := mountV1
				mountV1 = func(v1 chi.Router) {
					if prevV1 != nil {
						prevV1(v1)
					}
					mountPhase5(v1)
				}
			}
			mountPhase6, p6Err := initPhase6API(cfg, pool, rdb, riverInsertClient, orgSvc, encrypter, limiter, cfg.TrustedProxies, clk, logger)
			if p6Err != nil {
				return p6Err
			}
			if mountPhase6 != nil {
				mountPhase6 = cfg.Features.Gate(features.Collectors, writeServiceUnavailable, mountPhase6)
				prevV1 := mountV1
				mountV1 = func(v1 chi.Router) {
					if prevV1 != nil {
						prevV1(v1)
					}
					mountPhase6(v1)
				}
			}
			mountPhase10, p10Err := initPhase10API(pool, orgSvc, encrypter, limiter, quotaCheckerSvc, cfg.TrustedProxies, clk, logger)
			if p10Err != nil {
				return p10Err
			}
			if mountPhase10 != nil {
				prevV1 := mountV1
				mountV1 = func(v1 chi.Router) {
					if prevV1 != nil {
						prevV1(v1)
					}
					mountPhase10(v1)
				}
			}
			mountDiscord, dErr := initDiscordAPI(cfg, providerEnv, notifications.DiscordHandlerConfig{
				Pool: pool, Authorizer: orgSvc, Cipher: encrypter, Limiter: limiter, Targets: quotaCheckerSvc,
				AddressPepper: notifAddrPepper, SecondPepper: []byte(cfg.APIKeyPepperSecondary.Value()),
				TrustedProxies: cfg.TrustedProxies, Clock: clk, Logger: logger,
			})
			if dErr != nil {
				return dErr
			}
			prevDiscord := mountV1
			mountV1 = func(v1 chi.Router) {
				if prevDiscord != nil {
					prevDiscord(v1)
				}
				mountDiscord(v1)
			}
			if rdb != nil && idHandler != nil {
				ssoHandler, err := newSSOHandler(ssoDeps{
					cfg: cfg, pool: pool, rdb: rdb, orgs: orgSvc, sessions: idSvc, hasher: idHasher, login: idHandler,
					cipher: encrypter, quota: quotaCheckerSvc, limiter: limiter, mailer: mailSender, clock: clk, logger: logger,
				})
				if err != nil {
					return err
				}
				prevV1, prevMount := mountV1, mountIngestion
				mountV1 = func(v1 chi.Router) {
					if prevV1 != nil {
						prevV1(v1)
					}
					ssoHandler.Mount(v1)
				}
				mountIngestion = func(r chi.Router) {
					if prevMount != nil {
						prevMount(r)
					}
					ssoHandler.MountPublic(r)
				}
			}
		}

		inboundHandlers, err := providerRegistry.BuildInboundHandlers(cfg, providerEnv)
		if err != nil {
			return err
		}
		if len(inboundHandlers) > 0 {
			var notifCipher notifications.SecretCipher
			if encrypter != nil {
				notifCipher = encrypter
			}
			addrPepper := []byte(cfg.APIKeyPepper.Value())
			if len(addrPepper) == 0 {
				addrPepper = []byte(cfg.SessionSecret.Value())
			}
			inboundSenders, _ := providerRegistry.BuildSenders(cfg, providerEnv)
			httpInbound := make([]*notifications.InboundHTTPHandler, 0, len(inboundHandlers))
			for _, ih := range inboundHandlers {
				h, hErr := notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
					Handler:                ih,
					Pool:                   pool,
					Cipher:                 notifCipher,
					AddressPepper:          addrPepper,
					SecondaryAddressPepper: []byte(cfg.APIKeyPepperSecondary.Value()),
					Senders:                inboundSenders,
					Limiter:                limiter,
					Authorizer:             orgSvc,
					Targets:                quotaCheckerSvc,
					TrustedProxies:         cfg.TrustedProxies,
					Clock:                  clk,
					Logger:                 logger,
				})
				if hErr != nil {
					return hErr
				}
				httpInbound = append(httpInbound, h)
			}
			mountIntegrations = func(r chi.Router) {
				for _, h := range httpInbound {
					r.Post(h.Route(), h.ServeHTTP)
				}
			}
		}
	} else {
		logger.Warn("identity endpoints disabled (requires DATABASE_URL, REDIS_ADDR, and SESSION_SECRET_FILE)")
	}

	composedAPI := compositeAPIServer{
		version:       version,
		commit:        commit,
		identity:      idHandler,
		orgs:          orgHandler,
		audit:         audHandler,
		privacy:       privHandler,
		phase7:        phase7,
		telemetry:     telemetryHandler,
		projects:      projHandler,
		credentials:   credHandler,
		quotas:        quotaHandler,
		issues:        issueHandler,
		alerts:        alertHandler,
		notifications: notifHandler,
		metrics:       metricsHandler,
	}

	srv := httpserver.New(httpserver.Options{
		Port:                  cfg.Port,
		Version:               version,
		Commit:                commit,
		Logger:                logger,
		CORSOrigins:           cfg.CORSOrigins,
		MaxBodyBytes:          cfg.APIMaxBodyBytes,
		HSTS:                  cfg.AppEnv == "production",
		APIRateLimit:          apiRateLimitMW,
		APIPrincipalRateLimit: apiSessionRateMW,
		APIAuth:               apiAuthMW,
		APIIdempotency:        apiIdempotencyMW,
		APIServer:             composedAPI,
		MountIngestion:        mountIngestion,
		MountIntegrations:     mountIntegrations,
		MountV1:               mountV1,
		Metrics:               obs.httpMiddleware(reg),
	})
	drain := &httpserver.Drain{}
	adminSrv := httpserver.NewAdmin(httpserver.AdminOptions{
		Port:            cfg.AdminPort,
		Logger:          logger,
		HSTS:            cfg.AppEnv == "production",
		ReadinessChecks: checks,
		Metrics:         reg.Handler(),
		Drain:           drain,
	})

	defer startPprof(os.Getenv, logger)()

	errCh := make(chan error, 2)
	go func() {
		logger.Info("API listening", "addr", srv.Addr, "version", version, "commit", commit)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public api server: %w", err)
		}
	}()
	go func() {
		logger.Info("admin server listening", "addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	var runErr error
	select {
	case err := <-errCh:
		runErr = err
		logger.Error("server failed, shutting down both listeners", "error", err)
	case <-ctx.Done():
		logger.Info("shutting down API and admin listeners",
			"drain_delay", cfg.ShutdownDrainDelay, "timeout", cfg.APIShutdownTimeout)
	}

	// A second SIGTERM/SIGINT during the drain skips the remaining wait.
	stop()
	// ADR-011 §3.4: immediately send `event: reconnect` and close open SSE streams on SIGTERM.
	if phase4Shutdown != nil {
		phase4Shutdown()
	}
	secondSignal, stopSecond := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSecond()
	shutdownErr := httpserver.ShutdownPlan{
		Drain:      drain,
		DrainDelay: cfg.ShutdownDrainDelay,
		Timeout:    cfg.APIShutdownTimeout,
		Public:     []*http.Server{srv},
		Admin:      adminSrv,
	}.Run(secondSignal)
	if shutdownErr == nil {
		logger.Info("API stopped cleanly")
	}
	return errors.Join(runErr, shutdownErr)
}

// compositeAPIServer composes domain handlers with the infrastructure /status
// endpoint to satisfy api.ServerInterface (CTO #6, #18).
type compositeAPIServer struct {
	version       string
	commit        string
	identity      *identity.Handler
	orgs          *organizations.Handler
	audit         *audit.Handler
	privacy       *privacy.Handler
	projects      *projects.Handler
	credentials   *credentials.Handler
	quotas        *quotas.Handler
	issues        *issues.Handler
	alerts        *alerts.Handler
	notifications *notifications.Handler
	phase7        phase7API
	telemetry     *modtelemetry.Handler
	metrics       *modmetrics.Handler
}

func (s compositeAPIServer) GetStatus(w http.ResponseWriter, _ *http.Request) {
	httpserver.WriteJSON(w, http.StatusOK, api.StatusResponse{
		Service: "vigia",
		Status:  "ok",
		Version: s.version,
		Commit:  s.commit,
	})
}

func (s compositeAPIServer) AuthRegister(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthRegister(w, r)
}

func (s compositeAPIServer) AuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthLogin(w, r)
}

func (s compositeAPIServer) AuthLogout(w http.ResponseWriter, r *http.Request, params api.AuthLogoutParams) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthLogout(w, r, params)
}

func (s compositeAPIServer) AuthCSRF(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthCSRF(w, r)
}

func (s compositeAPIServer) AuthRefresh(w http.ResponseWriter, r *http.Request, params api.AuthRefreshParams) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthRefresh(w, r, params)
}

func (s compositeAPIServer) AuthVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthVerifyEmail(w, r)
}

func (s compositeAPIServer) AuthPasswordForgot(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthPasswordForgot(w, r)
}

func (s compositeAPIServer) AuthPasswordReset(w http.ResponseWriter, r *http.Request) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthPasswordReset(w, r)
}

func (s compositeAPIServer) AuthMFASetup(w http.ResponseWriter, r *http.Request, params api.AuthMFASetupParams) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthMFASetup(w, r, params)
}

func (s compositeAPIServer) AuthMFAVerify(w http.ResponseWriter, r *http.Request, params api.AuthMFAVerifyParams) {
	if s.identity == nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication service unavailable.")
		return
	}
	s.identity.AuthMFAVerify(w, r, params)
}

func (s compositeAPIServer) AuthReauth(w http.ResponseWriter, r *http.Request, params api.AuthReauthParams) {
	if s.identity == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.identity.AuthReauth(w, r, params)
}

func (s compositeAPIServer) ListOrganizations(w http.ResponseWriter, r *http.Request) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.ListOrganizations(w, r)
}

func (s compositeAPIServer) CreateOrganization(w http.ResponseWriter, r *http.Request, params api.CreateOrganizationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.CreateOrganization(w, r, params)
}

func (s compositeAPIServer) GetOrganization(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.GetOrganization(w, r, orgId)
}

func (s compositeAPIServer) UpdateOrganization(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.UpdateOrganizationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.UpdateOrganization(w, r, orgId, params)
}

func (s compositeAPIServer) DeleteOrganization(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.DeleteOrganizationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.DeleteOrganization(w, r, orgId, params)
}

func (s compositeAPIServer) TransferOrganizationOwnership(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.TransferOrganizationOwnershipParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.TransferOrganizationOwnership(w, r, orgId, params)
}

func (s compositeAPIServer) ListOrganizationMembers(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.ListOrganizationMembers(w, r, orgId)
}

func (s compositeAPIServer) UpdateOrganizationMember(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, memberId api.MemberIDPath, params api.UpdateOrganizationMemberParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.UpdateOrganizationMember(w, r, orgId, memberId, params)
}

func (s compositeAPIServer) RemoveOrganizationMember(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, memberId api.MemberIDPath, params api.RemoveOrganizationMemberParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.RemoveOrganizationMember(w, r, orgId, memberId, params)
}

func (s compositeAPIServer) ListOrganizationInvitations(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.ListOrganizationInvitations(w, r, orgId)
}

func (s compositeAPIServer) CreateOrganizationInvitation(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.CreateOrganizationInvitationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.CreateOrganizationInvitation(w, r, orgId, params)
}

func (s compositeAPIServer) RevokeOrganizationInvitation(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, invitationId api.InvitationIDPath, params api.RevokeOrganizationInvitationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.RevokeOrganizationInvitation(w, r, orgId, invitationId, params)
}

func (s compositeAPIServer) AcceptOrganizationInvitation(w http.ResponseWriter, r *http.Request, params api.AcceptOrganizationInvitationParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.AcceptOrganizationInvitation(w, r, params)
}

func (s compositeAPIServer) ListOrganizationTeams(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.ListOrganizationTeams(w, r, orgId)
}

func (s compositeAPIServer) CreateOrganizationTeam(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.CreateOrganizationTeamParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.CreateOrganizationTeam(w, r, orgId, params)
}

func (s compositeAPIServer) DeleteOrganizationTeam(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, teamId api.TeamIDPath, params api.DeleteOrganizationTeamParams) {
	if s.orgs == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.orgs.DeleteOrganizationTeam(w, r, orgId, teamId, params)
}

func (s compositeAPIServer) ListOrganizationAuditLogs(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.ListOrganizationAuditLogsParams) {
	if s.audit == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.audit.ListOrganizationAuditLogs(w, r, orgId, params)
}

func (s compositeAPIServer) ListOrganizationProjects(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.ListOrganizationProjectsParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.ListOrganizationProjects(w, r, orgId, params)
}

func (s compositeAPIServer) CreateOrganizationProject(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.CreateOrganizationProjectParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.CreateOrganizationProject(w, r, orgId, params)
}

func (s compositeAPIServer) GetOrganizationProject(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.GetOrganizationProject(w, r, orgId, projectId)
}

func (s compositeAPIServer) UpdateOrganizationProject(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.UpdateOrganizationProjectParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.UpdateOrganizationProject(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) UpdateProjectPrivacy(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.UpdateProjectPrivacyParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.UpdateProjectPrivacy(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) DeleteOrganizationProject(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.DeleteOrganizationProjectParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.DeleteOrganizationProject(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) ListProjectEnvironments(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.ListProjectEnvironments(w, r, orgId, projectId)
}

func (s compositeAPIServer) CreateProjectEnvironment(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.CreateProjectEnvironmentParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.CreateProjectEnvironment(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) DeleteProjectEnvironment(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, environmentId api.EnvironmentIDPath, params api.DeleteProjectEnvironmentParams) {
	if s.projects == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.projects.DeleteProjectEnvironment(w, r, orgId, environmentId, params)
}

func (s compositeAPIServer) ListProjectCredentials(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	if s.credentials == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.credentials.ListProjectCredentials(w, r, orgId, projectId)
}

func (s compositeAPIServer) CreateProjectCredential(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.CreateProjectCredentialParams) {
	if s.credentials == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.credentials.CreateProjectCredential(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) RevokeOrganizationCredential(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, credentialId api.CredentialIDPath, params api.RevokeOrganizationCredentialParams) {
	if s.credentials == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.credentials.RevokeOrganizationCredential(w, r, orgId, credentialId, params)
}

func (s compositeAPIServer) RotateOrganizationCredential(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, credentialId api.CredentialIDPath, params api.RotateOrganizationCredentialParams) {
	if s.credentials == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.credentials.RotateOrganizationCredential(w, r, orgId, credentialId, params)
}

func (s compositeAPIServer) GetOrganizationUsage(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.quotas == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.quotas.GetOrganizationUsage(w, r, orgId)
}

func (s compositeAPIServer) GetOrganizationQuotas(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.quotas == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.quotas.GetOrganizationQuotas(w, r, orgId)
}

func (s compositeAPIServer) GetIssueOccurrences(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.GetIssueOccurrencesParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.GetIssueOccurrences(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) ListProjectReleases(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.ListProjectReleasesParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.ListProjectReleases(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) ListProjectIssues(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.ListProjectIssuesParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.ListProjectIssues(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) GetOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.GetOrganizationIssue(w, r, orgId, issueId)
}

func (s compositeAPIServer) DeleteOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.DeleteOrganizationIssueParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.DeleteOrganizationIssue(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) ListIssueEvents(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.ListIssueEventsParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.ListIssueEvents(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) ResolveOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.ResolveOrganizationIssueParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.ResolveOrganizationIssue(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) IgnoreOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.IgnoreOrganizationIssueParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.IgnoreOrganizationIssue(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) UnresolveOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.UnresolveOrganizationIssueParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.UnresolveOrganizationIssue(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) AssignOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.AssignOrganizationIssueParams) {
	if s.issues == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.issues.AssignOrganizationIssue(w, r, orgId, issueId, params)
}

func (s compositeAPIServer) ListProjectAlertRules(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.ListProjectAlertRules(w, r, orgId, projectId)
}

func (s compositeAPIServer) CreateProjectAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.CreateProjectAlertRuleParams) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.CreateProjectAlertRule(w, r, orgId, projectId, params)
}

func (s compositeAPIServer) GetOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.GetOrganizationAlertRule(w, r, orgId, ruleId)
}

func (s compositeAPIServer) UpdateOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, params api.UpdateOrganizationAlertRuleParams) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.UpdateOrganizationAlertRule(w, r, orgId, ruleId, params)
}

func (s compositeAPIServer) DeleteOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, params api.DeleteOrganizationAlertRuleParams) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.DeleteOrganizationAlertRule(w, r, orgId, ruleId, params)
}

func (s compositeAPIServer) TestOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, params api.TestOrganizationAlertRuleParams) {
	if s.alerts == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.alerts.TestOrganizationAlertRule(w, r, orgId, ruleId, params)
}

func (s compositeAPIServer) ListNotificationDestinations(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.ListNotificationDestinations(w, r, orgId)
}

func (s compositeAPIServer) CreateEmailNotificationDestination(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.CreateEmailNotificationDestinationParams) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.CreateEmailNotificationDestination(w, r, orgId, params)
}

func (s compositeAPIServer) DeleteNotificationDestination(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, destinationId api.DestinationIDPath, params api.DeleteNotificationDestinationParams) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.DeleteNotificationDestination(w, r, orgId, destinationId, params)
}

func (s compositeAPIServer) StartWhatsAppOptIn(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.StartWhatsAppOptInParams) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.StartWhatsAppOptIn(w, r, orgId, params)
}

func (s compositeAPIServer) GetWhatsAppOptInStatus(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.GetWhatsAppOptInStatus(w, r, orgId)
}

func (s compositeAPIServer) ListNotificationSubscriptions(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.ListNotificationSubscriptions(w, r, orgId)
}

func (s compositeAPIServer) UpsertNotificationSubscription(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, destinationId api.DestinationIDPath, params api.UpsertNotificationSubscriptionParams) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.UpsertNotificationSubscription(w, r, orgId, destinationId, params)
}

func (s compositeAPIServer) ListOrganizationNotifications(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.ListOrganizationNotificationsParams) {
	if s.notifications == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.notifications.ListOrganizationNotifications(w, r, orgId, params)
}

func writeServiceUnavailable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Service temporarily unavailable.")
}

func buildAllowedOrigins(cfg config.Config) []string {
	origins := make([]string, 0, len(cfg.CORSOrigins)+1)
	origins = append(origins, cfg.CORSOrigins...)
	if u, err := url.Parse(cfg.AppURL); err == nil && u.Scheme != "" && u.Host != "" {
		origins = append(origins, u.Scheme+"://"+u.Host)
	}
	return origins
}

// enforceRuntimeDBRole applies the ADR-008 runtime role policy by environment:
// staging and production refuse to start with a privileged role (rolsuper or
// rolbypassrls), while development logs a warning and continues.
func enforceRuntimeDBRole(appEnv string, verifyErr error, logger *slog.Logger) error {
	if verifyErr == nil {
		return nil
	}
	if errors.Is(verifyErr, database.ErrPrivilegedRole) && appEnv == "development" {
		logger.Warn("database runtime role is privileged; RLS may be bypassed in development", "error", verifyErr)
		return nil
	}
	return verifyErr
}

func runMigrate(action string) error {
	cfg, err := config.LoadDatabaseOnly()
	if err != nil {
		return err
	}

	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, "vigia-migrate", cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if action == "up" && !cfg.DatabaseAppPassword.IsEmpty() {
		logger.Info("ensuring PostgreSQL runtime roles")
		if err := database.EnsureRoles(ctx, dsn, cfg.DatabaseAppPassword.Value()); err != nil {
			return err
		}
	}

	logger.Info("running database migrations", "action", action)
	if err := database.Migrate(ctx, dsn, migrations.FS, action); err != nil {
		return err
	}
	logger.Info("database migrations completed", "action", action)
	return nil
}

// runEnsureRoles creates/updates cluster-global runtime roles (vigia_app, vigia_definer)
// without executing schema migrations (required before pg_restore on a clean instance, CTO #31).
func runEnsureRoles() error {
	cfg, err := config.LoadDatabaseOnly()
	if err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, "vigia-db", cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	if cfg.DatabaseAppPassword.IsEmpty() {
		return errors.New("DATABASE_APP_PASSWORD_FILE is required to ensure runtime roles")
	}
	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("ensuring PostgreSQL runtime roles")
	if err := database.EnsureRoles(ctx, dsn, cfg.DatabaseAppPassword.Value()); err != nil {
		return err
	}
	logger.Info("PostgreSQL runtime roles ensured")
	return nil
}

// runRiverRole runs a River job processor (worker or dispatcher) with graceful
// shutdown bounded by WORKER_SHUTDOWN_TIMEOUT (ADR-004 §3.2, TASKS 2.0).
// newAccountMailer builds the SMTP mailer used for account and quota emails,
// or nil when email is disabled ("none") or SMTP is not configured outside development.
func newAccountMailer(cfg config.Config) (*mailer.SMTPMailer, error) {
	return newAccountMailerWithEnv(cfg, OSProviderEnv())
}

func newAccountMailerWithEnv(cfg config.Config, env ProviderEnv) (*mailer.SMTPMailer, error) {
	if isDisabledProvider(cfg.EmailProvider) {
		return nil, nil
	}
	env = normalizeProviderEnv(env)
	smtpURL := strings.TrimSpace(env.Getenv("SMTP_URL"))
	if smtpURL == "" && !cfg.IsDevelopment() {
		return nil, nil
	}
	if smtpURL == "" {
		smtpURL = "smtp://mailpit:1025"
	}
	if pass, err := env.ReadSecret("SMTP_PASSWORD_FILE"); err != nil {
		return nil, fmt.Errorf("account mailer: %w", err)
	} else if pass != "" {
		u, uErr := url.Parse(smtpURL)
		if uErr != nil {
			return nil, fmt.Errorf("account mailer: parse SMTP_URL: %w", uErr)
		}
		user := strings.TrimSpace(env.Getenv("SMTP_USER"))
		if user == "" && u.User != nil {
			user = u.User.Username()
		}
		if user != "" {
			u.User = url.UserPassword(user, pass)
			smtpURL = u.String()
		}
	}
	fromAddr := strings.TrimSpace(env.Getenv("SMTP_FROM_ACCOUNT"))
	if fromAddr == "" {
		fromAddr = strings.TrimSpace(env.Getenv("SMTP_FROM"))
	}
	if fromAddr == "" {
		fromAddr = "no-reply@vigia.ao"
	}
	m, err := mailer.NewSMTPMailer(smtpURL, fromAddr)
	if err != nil {
		return nil, err
	}
	requireTLS := !cfg.IsDevelopment()
	switch strings.ToLower(strings.TrimSpace(env.Getenv("SMTP_REQUIRE_STARTTLS"))) {
	case "": // encrypted, except in development
	case "true", "1", "yes":
		requireTLS = true
	case "false", "0", "no":
		requireTLS = false
	default:
		return nil, errors.New("account mailer: SMTP_REQUIRE_STARTTLS must be true or false")
	}
	if requireTLS {
		m.RequireTLS()
	}
	return m, nil
}

// whatsAppMessageQuota serves notifications.MessageQuota with the quotas
// module. The beta plan only meters WhatsApp (ADR-018 §3.7, CTO #70); a future
// metered channel gets its own resource here, never inside the dispatcher.
type whatsAppMessageQuota struct {
	svc *quotas.Service
}

func (q whatsAppMessageQuota) ReserveMessage(ctx context.Context, tid database.TenantID, channel port.Channel) (bool, error) {
	if channel != port.ChannelWhatsApp {
		return false, fmt.Errorf("no monthly quota configured for metered channel %q", channel)
	}
	dec, err := q.svc.ReserveWhatsAppMessage(ctx, tid)
	if err != nil {
		return false, err
	}
	return dec.Allowed, nil
}

func (q whatsAppMessageQuota) ReleaseMessage(ctx context.Context, tid database.TenantID, channel port.Channel) {
	if channel == port.ChannelWhatsApp {
		q.svc.ReleaseWhatsAppMessage(ctx, tid)
	}
}

func runRiverRole(role jobs.Role, serviceName string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	providerRegistry := defaultProviderRegistry()
	if err := providerRegistry.ValidateConfig(cfg); err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, serviceName, cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)
	reg := metrics.NewRegistry(string(role), version)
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

	var (
		workers      *river.Workers
		periodicJobs []*river.PeriodicJob
		rdb          *redis.Client
	)
	switch role {
	case jobs.RoleWorker:
		workers = river.NewWorkers()
		addRescueOnlyWorkers(workers)

		workerInsertClient, err := jobs.NewClient(jobs.ClientOptions{
			Pool:       pool,
			Role:       jobs.RoleInsertOnly,
			Logger:     logger,
			Middleware: obs.riverMiddleware(),
		})
		if err != nil {
			return err
		}
		alertSvc, err := alerts.NewService(alerts.ServiceConfig{
			Pool:     pool,
			Enqueuer: alerts.RiverTxEnqueuer{Client: workerInsertClient},
			Clock:    clock.System{},
			Logger:   logger,
		})
		if err != nil {
			return err
		}
		river.AddWorker(workers, alerts.NewSpikeEvaluatorWorker(alertSvc))
		periodicJobs = append(periodicJobs, river.NewPeriodicJob(
			river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) {
				return alerts.EvaluateSpikesArgs{}, nil
			},
			&river.PeriodicJobOpts{RunOnStart: false},
		))

		// Source maps deminifier + async bundle assembler in worker (TASKS 2.4, ADR-017 §7, CTO #79).
		// Outside development, storage/crypto errors fail startup instead of silently disabling deminification.
		var deminifier issues.EventDeminifier
		if !cfg.EncryptionKey.IsEmpty() {
			kr, kErr := crypto.ParseKeyring([]byte(cfg.EncryptionKey.Value()))
			if kErr != nil {
				if !cfg.IsDevelopment() {
					return fmt.Errorf("%s parse encryption keyring: %w", serviceName, kErr)
				}
				logger.Warn("worker encryption keyring invalid in development; sourcemaps disabled", "error", kErr)
			} else {
				enc, eErr := crypto.NewEnvelopeEncrypter(kr)
				if eErr != nil {
					if !cfg.IsDevelopment() {
						return fmt.Errorf("%s create envelope encrypter: %w", serviceName, eErr)
					}
					logger.Warn("worker envelope encrypter failed in development; sourcemaps disabled", "error", eErr)
				} else {
					objStore, oErr := openArtifactStore(cfg, os.Getenv, logger)
					if oErr != nil {
						return fmt.Errorf("%s: %w", serviceName, oErr)
					}
					if objStore != nil {
						smSvc, smErr := sourcemaps.NewService(sourcemaps.ServiceConfig{
							Pool:   pool,
							Store:  objStore,
							Cipher: enc,
							Clock:  clock.System{},
							Logger: logger,
						})
						if smErr != nil {
							if !cfg.IsDevelopment() {
								return fmt.Errorf("%s init sourcemaps service: %w", serviceName, smErr)
							}
							logger.Warn("worker sourcemaps service disabled in development", "error", smErr)
						} else {
							deminifier = smSvc
							river.AddWorker(workers, sourcemaps.NewAssembleBundleWorker(smSvc))
						}
					}
				}
			}
		}

		// Register error event processor (CTO #42, TASKS 2.3/2.5) and hourly retention sweep (ADR-009 §3.5).
		issueSvc, err := issues.NewService(issues.ServiceConfig{
			Pool:           pool,
			AlertEvaluator: alerts.NewIssuesAdapter(alertSvc),
			Deminifier:     deminifier,
			Clock:          clock.System{},
			Logger:         logger,
		})
		if err != nil {
			return err
		}
		river.AddWorker(workers, issues.NewProcessErrorEventWorker(issueSvc))
		river.AddWorker(workers, issues.NewRetentionSweepWorker(issueSvc))
		privacyJobs, err := addPrivacyWorkers(workers, cfg, pool, logger)
		if err != nil {
			return fmt.Errorf("%s: %w", serviceName, err)
		}
		periodicJobs = append(periodicJobs, privacyJobs...)
		periodicJobs = append(periodicJobs, addMonitorWorkers(cfg.Features, workers, pool, workerInsertClient)...)
		periodicJobs = append(periodicJobs, addTelemetryWorkers(workers, pool))
		periodicJobs = append(periodicJobs, ssoDomainSchedule())
		if cfg.Features.Enabled(features.Collectors) {
			periodicJobs = append(periodicJobs, collectorSchedule())
		}
		periodicJobs = append(periodicJobs, river.NewPeriodicJob(
			river.PeriodicInterval(time.Hour),
			func() (river.JobArgs, *river.InsertOpts) {
				return issues.RetentionSweepArgs{}, nil
			},
			&river.PeriodicJobOpts{RunOnStart: false},
		))
		if err := registerMetricsWorkers(workers, &periodicJobs, pool, logger); err != nil {
			return err
		}

		if cfg.RedisAddr != "" {
			rdb, err = queue.NewRedisClient(ctx, cfg.RedisAddr, cfg.RedisPassword.Value())
			if err != nil {
				return err
			}
			defer rdb.Close()

			quotaSvc, err := quotas.NewService(quotas.ServiceConfig{
				Pool:   pool,
				Redis:  rdb,
				Clock:  clock.System{},
				Logger: logger,
			})
			if err != nil {
				return err
			}
			river.AddWorker(workers, quotas.NewFlushUsageWorker(quotaSvc))
			periodicJobs = append(periodicJobs, river.NewPeriodicJob(
				river.PeriodicInterval(time.Minute),
				func() (river.JobArgs, *river.InsertOpts) {
					return quotas.FlushUsageArgs{}, nil
				},
				&river.PeriodicJobOpts{RunOnStart: false},
			))
		}
		var live oncall.Publisher
		if rdb != nil { // the broker only publishes here: it has nothing to shut down
			live = alertStreamAdapter{broker: stream.NewBroker(rdb, clock.System{}, logger), logger: logger}
		}
		escalation, err := addEscalationWorker(workers, pool, workerInsertClient, live, logger)
		if err != nil {
			return fmt.Errorf("%s: %w", serviceName, err)
		}
		periodicJobs = append(periodicJobs, escalation)
	case jobs.RoleDispatcher:
		workers = river.NewWorkers()
		senders, sErr := defaultProviderRegistry().BuildSenders(cfg, OSProviderEnv())
		if sErr != nil {
			return sErr
		}
		if p5Senders, p5Err := buildPhase5DispatcherSenders(OSProviderEnv(), clock.System{}, logger); p5Err != nil {
			return p5Err
		} else {
			senders = append(senders, p5Senders...)
		}
		if p10Senders, p10Err := buildPhase10DispatcherSenders(); p10Err != nil {
			return p10Err
		} else {
			senders = append(senders, p10Senders...)
		}
		var notifCipher notifications.SecretCipher
		if !cfg.EncryptionKey.IsEmpty() {
			kr, kErr := crypto.ParseKeyring([]byte(cfg.EncryptionKey.Value()))
			if kErr != nil {
				return fmt.Errorf("%s parse encryption keyring: %w", serviceName, kErr)
			}
			enc, eErr := crypto.NewEnvelopeEncrypter(kr)
			if eErr != nil {
				return fmt.Errorf("%s create envelope encrypter: %w", serviceName, eErr)
			}
			notifCipher = enc
		}
		healthMon := notifications.NewHealthMonitor(senders, 2*time.Minute, clock.System{}, logger)

		// Metered channels need the monthly quota; without Redis it cannot be
		// enforced, so the dispatcher refuses to start (fail-closed, CTO #70).
		var msgQuota notifications.MessageQuota
		hasMetered := false
		for _, snd := range senders {
			if snd.Capabilities().MeteredMessages {
				hasMetered = true
			}
		}
		if hasMetered {
			if cfg.RedisAddr == "" {
				return fmt.Errorf("%s: REDIS_ADDR is required when a metered channel (WhatsApp) is enabled (CTO #70)", serviceName)
			}
			qrdb, qErr := queue.NewRedisClient(ctx, cfg.RedisAddr, cfg.RedisPassword.Value())
			if qErr != nil {
				return qErr
			}
			defer qrdb.Close()
			quotaMailer, mErr := newAccountMailer(cfg)
			if mErr != nil {
				return mErr
			}
			qcfg := quotas.ServiceConfig{Pool: pool, Redis: qrdb, Clock: clock.System{}, Logger: logger}
			if quotaMailer != nil {
				qcfg.Mailer = quotaMailer
			}
			quotaSvc, qsErr := quotas.NewService(qcfg)
			if qsErr != nil {
				return qsErr
			}
			msgQuota = whatsAppMessageQuota{svc: quotaSvc}
		}

		deliveries := newDeliveryMetrics()
		reg.MustRegister(deliveries.collectors()...)
		disp, dErr := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool:     pool,
			Senders:  senders,
			Health:   healthMon,
			Quota:    msgQuota,
			Cipher:   notifCipher,
			AppURL:   cfg.AppURL,
			Clock:    clock.System{},
			Logger:   logger,
			Observer: deliveries,
		})
		if dErr != nil {
			return dErr
		}
		river.AddWorker(workers, notifications.NewAlertNotificationWorker(disp))
		if healthMon.HasCheckers() {
			// The state lives in this process, so each dispatcher probes for itself.
			go probeProviders(ctx, healthMon.ProbeAll, time.Minute)
		}
	}

	var jobMetrics jobs.Metrics
	reg.MustRegister(jobsCollector{role: string(role), m: &jobMetrics})
	client, err := jobs.NewClient(jobs.ClientOptions{
		Pool:         pool,
		Role:         role,
		Workers:      workers,
		PeriodicJobs: periodicJobs,
		Logger:       logger,
		Metrics:      &jobMetrics,
		Middleware:   obs.riverMiddleware(),
	})
	if err != nil {
		return err
	}

	// Internal admin listener: health for the container HEALTHCHECK and
	// /metrics for monitoring; never published (README §9.3, §14.1).
	adminSrv := httpserver.NewAdmin(httpserver.AdminOptions{
		Port:   cfg.AdminPort,
		Logger: logger,
		ReadinessChecks: []httpserver.ReadinessCheck{{
			Name:  "postgres",
			Check: func(c context.Context) error { return pool.Ping(c) },
		}},
		Metrics: reg.Handler(),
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
	logger.Info("river processor started", "role", string(role))

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-adminErr:
		logger.Error("admin server failed, stopping river processor", "error", runErr)
	}
	stopErr := stopRiverGracefully(client, cfg.WorkerShutdownTimeout, logger, role)
	adminCtx, adminCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer adminCancel()
	if err := adminSrv.Shutdown(adminCtx); err != nil {
		stopErr = errors.Join(stopErr, fmt.Errorf("%s admin shutdown: %w", serviceName, err))
	}
	if stopErr == nil && runErr == nil {
		logger.Info("river processor stopped cleanly", "role", string(role),
			"completed", jobMetrics.Completed.Load(), "failed", jobMetrics.Failed.Load())
	}
	return errors.Join(runErr, stopErr)
}

// riverStopper is the part of the River client the shutdown sequence uses.
type riverStopper interface {
	Stop(ctx context.Context) error
	StopAndCancel(ctx context.Context) error
}

// riverCancelGrace bounds the second phase of the River shutdown: after the
// soft timeout, running jobs get their context cancelled and this long to
// return. Cancelled jobs are retried by another process (at-least-once,
// ADR-004), so cutting them is safe; SIGKILL mid-transaction is not.
const riverCancelGrace = 3 * time.Second

// stopRiverGracefully stops fetching new jobs and waits for running ones up to
// timeout; if they are still running it cancels them (README §22). The
// compose stop_grace_period (35 s) covers timeout (30 s) + riverCancelGrace.
func stopRiverGracefully(client riverStopper, timeout time.Duration, logger *slog.Logger, role jobs.Role) error {
	logger.Info("shutting down river processor", "role", string(role), "timeout", timeout)
	softCtx, softCancel := context.WithTimeout(context.Background(), timeout)
	defer softCancel()
	err := client.Stop(softCtx)
	if err == nil {
		return nil
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("river graceful stop: %w", err)
	}
	logger.Warn("river jobs still running after the shutdown timeout; cancelling them", "role", string(role))
	hardCtx, hardCancel := context.WithTimeout(context.Background(), riverCancelGrace)
	defer hardCancel()
	if err := client.StopAndCancel(hardCtx); err != nil {
		return fmt.Errorf("river stop and cancel: %w", err)
	}
	return nil
}

// runHealthcheck probes /health/live inside the container without logging on success.
func runHealthcheck() error {
	adminPort := 9090
	if raw := strings.TrimSpace(os.Getenv("ADMIN_PORT")); raw != "" {
		var p int
		if _, err := fmt.Sscanf(raw, "%d", &p); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid ADMIN_PORT %q", raw)
		}
		adminPort = p
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/health/live", adminPort), nil)
	if err != nil {
		return fmt.Errorf("healthcheck request: %w", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck failed: status %d", resp.StatusCode)
	}
	return nil
}

// openArtifactStore initializes the configured artifact store. Outside
// development, any initialization failure prevents startup so source maps
// cannot be silently disabled in staging or production (CTO #79).
func openArtifactStore(cfg config.Config, getenv func(string) string, logger *slog.Logger) (objectstore.ObjectStore, error) {
	if isDisabledProvider(cfg.ArtifactStore) {
		return nil, nil
	}
	store, err := buildArtifactStoreWithEnv(cfg, getenv)
	if err != nil {
		if !cfg.IsDevelopment() {
			return nil, fmt.Errorf("init ARTIFACT_STORE=%q: %w", cfg.ArtifactStore, err)
		}
		if logger != nil {
			logger.Warn("artifact store disabled in development", "artifact_store", cfg.ArtifactStore, "error", err)
		}
		return nil, nil
	}
	return store, nil
}

func buildArtifactStoreWithEnv(cfg config.Config, getenv func(string) string) (objectstore.ObjectStore, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.ArtifactStore)) {
	case "", "disk":
		return disk.New(disk.LoadConfig(getenv))
	default:
		return nil, fmt.Errorf("unknown ARTIFACT_STORE=%q (registered: [disk])", cfg.ArtifactStore)
	}
}
