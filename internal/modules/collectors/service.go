package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

// Authorizer validates RBAC permissions (collector:manage = owner/admin).
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// SecretCipher encrypts/decrypts collector credentials bound to org+collector.
type SecretCipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, ciphertext []byte) ([]byte, error)
}

// TelemetryIngester enqueues normalized pull collector batches inside a pgx.Tx.
type TelemetryIngester interface {
	IngestNormalizedMetricsTx(ctx context.Context, tx pgx.Tx, orgID, projectID, envID, source string, points []metrics.NormalizedMetricPoint) (int, error)
	IngestNormalizedEventsTx(ctx context.Context, tx pgx.Tx, orgID, projectID, envID, source string, events []metrics.NormalizedTelemetryEvent) (int, error)
}

// JobEnqueuer enqueues RunCollectorArgs on the River `collectors` queue.
type JobEnqueuer interface {
	EnqueueCollectorRun(ctx context.Context, orgID, collectorID string) error
}

// CreateInput holds validated fields for creating a collector.
type CreateInput struct {
	ProjectID       string              `json:"project_id"`
	EnvironmentID   *string             `json:"environment_id,omitempty"`
	Name            string              `json:"name"`
	Kind            string              `json:"kind"`        // http_get_json | db_readonly
	OutputKind      string              `json:"output_kind"` // metrics | events
	IntervalSeconds int                 `json:"interval_seconds"`
	TimeoutSeconds  int                 `json:"timeout_seconds"`
	Config          json.RawMessage     `json:"config"`
	Credentials     *CredentialsPayload `json:"credentials,omitempty"`
	Enabled         *bool               `json:"enabled,omitempty"`
}

// UpdateInput holds fields for updating an existing collector.
type UpdateInput struct {
	Name            *string             `json:"name,omitempty"`
	Enabled         *bool               `json:"enabled,omitempty"`
	IntervalSeconds *int                `json:"interval_seconds,omitempty"`
	TimeoutSeconds  *int                `json:"timeout_seconds,omitempty"`
	Config          json.RawMessage     `json:"config,omitempty"`
	Credentials     *CredentialsPayload `json:"credentials,omitempty"`
}

// ServiceConfig wires dependencies for collectors.Service.
type ServiceConfig struct {
	Pool               *pgxpool.Pool
	Redis              *redis.Client
	Authorizer         Authorizer
	Cipher             SecretCipher
	Ingester           TelemetryIngester
	Incidents          incidents.Contract
	Enqueuer           JobEnqueuer
	HTTPClient         *ssrf.Client
	PGXDialer          PGXDialFunc
	RequireHTTPS       bool
	DisableDBTLSForTst bool // ONLY for local integration tests against testcontainers Postgres
	Metrics            *OperationalMetrics
	Clock              clock.Clock
	Logger             *slog.Logger
}

// Service manages pull collector lifecycle, credential encryption, dry-run
// tests, and fetcher execution (ADR-012).
type Service struct {
	pool               *pgxpool.Pool
	rdb                *redis.Client
	authz              Authorizer
	cipher             SecretCipher
	ingester           TelemetryIngester
	incidents          incidents.Contract
	enqueuer           JobEnqueuer
	httpClient         *ssrf.Client
	pgxDialer          PGXDialFunc
	requireHTTPS       bool
	disableDBTLSForTst bool
	obs                *OperationalMetrics
	clk                clock.Clock
	logger             *slog.Logger
}

// NewService constructs a collectors Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("collectors: pool is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("collectors: cipher is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	obs := cfg.Metrics
	if obs == nil {
		obs = &OperationalMetrics{}
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		var err error
		httpClient, err = ssrf.NewClient(ssrf.Options{
			Timeout:          DefaultTimeoutSeconds * time.Second,
			AllowRedirects:   false,
			MaxResponseBytes: MaxHTTPResponseBytes,
			RequireHTTPS:     cfg.RequireHTTPS,
		})
		if err != nil {
			return nil, fmt.Errorf("collectors: init ssrf client: %w", err)
		}
	}
	pgxDialer := cfg.PGXDialer
	if pgxDialer == nil {
		pgxDialer = ssrf.NewPGXDialer(ssrf.PGXDialerOptions{
			MaxReadBytes: MaxDBReadBytes,
		})
	}
	return &Service{
		pool:               cfg.Pool,
		rdb:                cfg.Redis,
		authz:              cfg.Authorizer,
		cipher:             cfg.Cipher,
		ingester:           cfg.Ingester,
		incidents:          cfg.Incidents,
		enqueuer:           cfg.Enqueuer,
		httpClient:         httpClient,
		pgxDialer:          pgxDialer,
		requireHTTPS:       cfg.RequireHTTPS,
		disableDBTLSForTst: cfg.DisableDBTLSForTst,
		obs:                obs,
		clk:                clk,
		logger:             logger,
	}, nil
}

// OperationalMetrics returns the collector Prometheus metrics bundle.
func (s *Service) OperationalMetrics() *OperationalMetrics { return s.obs }

func collectorCredScope(orgID, collectorID string) crypto.Scope {
	return crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgID,
		Table:     "collectors",
		Column:    "credentials_encrypted",
		RecordID:  collectorID,
	}
}

func (s *Service) authorize(ctx context.Context, tid database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if s.authz == nil {
		return nil
	}
	_, err := s.authz.Authorize(ctx, tid, actor, perm)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, organizations.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, organizations.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, organizations.ErrMFASetupRequired):
		return ErrMFARequired
	default:
		return fmt.Errorf("%w: authorize: %w", ErrServiceUnavailable, err)
	}
}

func (s *Service) authorizeManage(ctx context.Context, tid database.TenantID, actor organizations.Actor, requireReauth bool) error {
	if err := s.authorize(ctx, tid, actor, organizations.PermCollectorManage); err != nil {
		return err
	}
	if requireReauth && (actor.LastAuthAt.IsZero() || s.clk.Now().UTC().Sub(actor.LastAuthAt) > organizations.ReauthWindow) {
		return ErrReauthRequired
	}
	return nil
}

// Create validates config, enforces 10-collector org quota, encrypts credentials,
// persists the collector, and writes a secret-free audit log entry.
func (s *Service) Create(ctx context.Context, tid database.TenantID, actor organizations.Actor, in CreateInput) (Collector, error) {
	if err := s.authorizeManage(ctx, tid, actor, true); err != nil {
		return Collector{}, err
	}
	in.Name = strings.TrimSpace(redaction.ScrubString(in.Name))
	if in.Name == "" || len(in.Name) > 120 {
		return Collector{}, fmt.Errorf("%w: name must be 1..120 chars", ErrInvalidInput)
	}
	if in.Kind != KindHTTPGetJSON && in.Kind != KindDBReadOnly {
		return Collector{}, fmt.Errorf("%w: invalid kind %q", ErrInvalidInput, in.Kind)
	}
	if in.OutputKind == "" {
		in.OutputKind = OutputEvents
	}
	if in.OutputKind != OutputMetrics && in.OutputKind != OutputEvents {
		return Collector{}, fmt.Errorf("%w: invalid output_kind %q", ErrInvalidInput, in.OutputKind)
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = 300
	}
	if in.IntervalSeconds < MinIntervalSeconds || in.IntervalSeconds > MaxIntervalSeconds {
		return Collector{}, fmt.Errorf("%w: interval_seconds must be %d..%d", ErrInvalidInput, MinIntervalSeconds, MaxIntervalSeconds)
	}
	if in.TimeoutSeconds == 0 {
		in.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if in.TimeoutSeconds < 1 || in.TimeoutSeconds > MaxTimeoutSeconds {
		return Collector{}, fmt.Errorf("%w: timeout_seconds must be 1..%d", ErrInvalidInput, MaxTimeoutSeconds)
	}
	hasCreds := in.Credentials != nil && (strings.TrimSpace(in.Credentials.AuthHeader) != "" || strings.TrimSpace(in.Credentials.DBPass) != "")
	if err := s.validateKindConfig(in.Kind, in.Config, hasCreds); err != nil {
		return Collector{}, err
	}

	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return Collector{}, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(in.ProjectID)
	if err != nil {
		return Collector{}, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if in.EnvironmentID != nil && strings.TrimSpace(*in.EnvironmentID) != "" {
		u, pErr := uuid.Parse(strings.TrimSpace(*in.EnvironmentID))
		if pErr != nil {
			return Collector{}, ErrInvalidInput
		}
		envUUID = &u
	}

	colID, err := uuid.NewV7()
	if err != nil {
		return Collector{}, err
	}
	var encCreds []byte
	if hasCreds {
		plain, _ := json.Marshal(in.Credentials)
		encCreds, err = s.cipher.Encrypt(collectorCredScope(orgUUID.String(), colID.String()), plain)
		if err != nil {
			return Collector{}, err
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var out Collector
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		// Enforce Beta quota: max 10 collectors per organization (ADR-012 §3.7).
		if lErr := sqlcgen.New(tx).LockOrganizationQuota(ctx, sqlcgen.LockOrganizationQuotaParams{
			Resource: "collectors", OrganizationID: pgtype.UUID{Bytes: orgUUID, Valid: true},
		}); lErr != nil {
			return lErr
		}
		var count int
		if qErr := tx.QueryRow(ctx, `SELECT count(*) FROM collectors WHERE organization_id = $1`, orgUUID).Scan(&count); qErr != nil {
			return qErr
		}
		if count >= MaxCollectorsPerOrg {
			return ErrQuotaExceeded
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO collectors (
				id, organization_id, project_id, environment_id, name,
				kind, output_kind, enabled, interval_seconds, timeout_seconds,
				config, credentials_encrypted, next_run_at, created_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now(), $13)
			RETURNING id, organization_id, project_id, environment_id, name, kind, output_kind,
			          enabled, interval_seconds, timeout_seconds, config,
			          (credentials_encrypted IS NOT NULL), cursor_value, cursor_tiebreaker,
			          cursor_updated_at, consecutive_failures, last_error_code, last_run_at,
			          next_run_at, disabled_reason, created_at, updated_at
		`, colID, orgUUID, projUUID, envUUID, in.Name,
			in.Kind, in.OutputKind, enabled, in.IntervalSeconds, in.TimeoutSeconds,
			[]byte(in.Config), encCreds, actorPtr)
		c, sErr := scanCollector(row)
		var pgErr *pgconn.PgError
		if errors.As(sErr, &pgErr) && pgErr.Code == "23503" {
			return ErrNotFound // no such project or environment in this organization
		}
		if sErr != nil {
			return sErr
		}
		out = c
		return writeCollectorAuditTx(ctx, tx, orgUUID, actor, "collector.created", colID.String(), map[string]any{
			"kind":            in.Kind,
			"output_kind":     in.OutputKind,
			"has_credentials": hasCreds,
		})
	})
	return out, err
}

// ListByProject returns all collectors in a project (never exposing credentials).
func (s *Service) ListByProject(ctx context.Context, tid database.TenantID, actor organizations.Actor, projectID string) ([]Collector, error) {
	if err := s.authorize(ctx, tid, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(projectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var out []Collector
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, organization_id, project_id, environment_id, name, kind, output_kind,
			       enabled, interval_seconds, timeout_seconds, config,
			       (credentials_encrypted IS NOT NULL), cursor_value, cursor_tiebreaker,
			       cursor_updated_at, consecutive_failures, last_error_code, last_run_at,
			       next_run_at, disabled_reason, created_at, updated_at
			FROM collectors
			WHERE organization_id = $1 AND project_id = $2
			ORDER BY created_at DESC
		`, orgUUID, projUUID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		out = make([]Collector, 0)
		for rows.Next() {
			c, sErr := scanCollector(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Get retrieves a single collector without exposing credentials.
func (s *Service) Get(ctx context.Context, tid database.TenantID, actor organizations.Actor, collectorID string) (Collector, error) {
	if err := s.authorize(ctx, tid, actor, organizations.PermProjectRead); err != nil {
		return Collector{}, err
	}
	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return Collector{}, ErrInvalidInput
	}
	colUUID, err := uuid.Parse(collectorID)
	if err != nil {
		return Collector{}, ErrInvalidInput
	}
	var out Collector
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		c, sErr := scanCollector(tx.QueryRow(ctx, `
			SELECT id, organization_id, project_id, environment_id, name, kind, output_kind,
			       enabled, interval_seconds, timeout_seconds, config,
			       (credentials_encrypted IS NOT NULL), cursor_value, cursor_tiebreaker,
			       cursor_updated_at, consecutive_failures, last_error_code, last_run_at,
			       next_run_at, disabled_reason, created_at, updated_at
			FROM collectors
			WHERE organization_id = $1 AND id = $2
		`, orgUUID, colUUID))
		if errors.Is(sErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		out = c
		return sErr
	})
	return out, err
}

// Update modifies a collector. Changing target host or port forces re-entering
// credentials so stored credentials cannot be redirected to an attacker host
// (ADR-012 §3.6).
func (s *Service) Update(ctx context.Context, tid database.TenantID, actor organizations.Actor, collectorID string, in UpdateInput) (Collector, error) {
	needsReauth := len(in.Config) > 0 || in.Credentials != nil
	if err := s.authorizeManage(ctx, tid, actor, needsReauth); err != nil {
		return Collector{}, err
	}
	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return Collector{}, ErrInvalidInput
	}
	colUUID, err := uuid.Parse(collectorID)
	if err != nil {
		return Collector{}, ErrInvalidInput
	}

	var out Collector
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		var (
			curKind      string
			curConfigRaw []byte
			curEncCreds  []byte
			curName      string
			curEnabled   bool
			curInterval  int
			curTimeout   int
		)
		if qErr := tx.QueryRow(ctx, `
			SELECT kind, config, credentials_encrypted, name, enabled, interval_seconds, timeout_seconds
			FROM collectors
			WHERE organization_id = $1 AND id = $2
			FOR UPDATE
		`, orgUUID, colUUID).Scan(&curKind, &curConfigRaw, &curEncCreds, &curName, &curEnabled, &curInterval, &curTimeout); qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return qErr
		}

		newName := curName
		if in.Name != nil {
			newName = strings.TrimSpace(redaction.ScrubString(*in.Name))
			if newName == "" || len(newName) > 120 {
				return fmt.Errorf("%w: invalid name", ErrInvalidInput)
			}
		}
		newEnabled := curEnabled
		if in.Enabled != nil {
			newEnabled = *in.Enabled
		}
		newInterval := curInterval
		if in.IntervalSeconds != nil {
			if *in.IntervalSeconds < MinIntervalSeconds || *in.IntervalSeconds > MaxIntervalSeconds {
				return fmt.Errorf("%w: interval_seconds must be %d..%d", ErrInvalidInput, MinIntervalSeconds, MaxIntervalSeconds)
			}
			newInterval = *in.IntervalSeconds
		}
		newTimeout := curTimeout
		if in.TimeoutSeconds != nil {
			if *in.TimeoutSeconds < 1 || *in.TimeoutSeconds > MaxTimeoutSeconds {
				return fmt.Errorf("%w: timeout_seconds must be 1..%d", ErrInvalidInput, MaxTimeoutSeconds)
			}
			newTimeout = *in.TimeoutSeconds
		}

		newConfigRaw := curConfigRaw
		newEncCreds := curEncCreds
		reenteredCreds := in.Credentials != nil && (strings.TrimSpace(in.Credentials.AuthHeader) != "" || strings.TrimSpace(in.Credentials.DBPass) != "")
		if len(in.Config) > 0 {
			if len(curEncCreds) > 0 && !reenteredCreds && targetHostOrPortChanged(curKind, curConfigRaw, in.Config) {
				return ErrReenterCredentials
			}
			if vErr := s.validateKindConfig(curKind, in.Config, len(curEncCreds) > 0 || reenteredCreds); vErr != nil {
				return vErr
			}
			newConfigRaw = in.Config
		}
		// The cursor only makes sense for the source it was read from.
		sourceChanged := sourceKey(curKind, curConfigRaw) != sourceKey(curKind, newConfigRaw)
		if reenteredCreds {
			plain, _ := json.Marshal(in.Credentials)
			enc, eErr := s.cipher.Encrypt(collectorCredScope(orgUUID.String(), colUUID.String()), plain)
			if eErr != nil {
				return eErr
			}
			newEncCreds = enc
		}

		c, sErr := scanCollector(tx.QueryRow(ctx, `
			UPDATE collectors
			SET name = $3, enabled = $4, interval_seconds = $5, timeout_seconds = $6,
			    config = $7, credentials_encrypted = $8,
			    consecutive_failures = CASE WHEN $4 = true AND enabled = false THEN 0 ELSE consecutive_failures END,
			    disabled_reason = CASE WHEN $4 = true THEN NULL ELSE disabled_reason END,
			    cursor_value = CASE WHEN $9 THEN '' ELSE cursor_value END,
			    cursor_tiebreaker = CASE WHEN $9 THEN '' ELSE cursor_tiebreaker END,
			    cursor_updated_at = CASE WHEN $9 THEN NULL ELSE cursor_updated_at END,
			    next_run_at = CASE WHEN $9 THEN now() ELSE next_run_at END,
			    updated_at = now()
			WHERE organization_id = $1 AND id = $2
			RETURNING id, organization_id, project_id, environment_id, name, kind, output_kind,
			          enabled, interval_seconds, timeout_seconds, config,
			          (credentials_encrypted IS NOT NULL), cursor_value, cursor_tiebreaker,
			          cursor_updated_at, consecutive_failures, last_error_code, last_run_at,
			          next_run_at, disabled_reason, created_at, updated_at
		`, orgUUID, colUUID, newName, newEnabled, newInterval, newTimeout, newConfigRaw, newEncCreds, sourceChanged))
		if sErr != nil {
			return sErr
		}
		out = c
		return writeCollectorAuditTx(ctx, tx, orgUUID, actor, "collector.updated", colUUID.String(), map[string]any{
			"enabled":             newEnabled,
			"credentials_updated": reenteredCreds,
			"cursor_reset":        sourceChanged,
		})
	})
	return out, err
}

// Delete removes a collector and audits the deletion.
func (s *Service) Delete(ctx context.Context, tid database.TenantID, actor organizations.Actor, collectorID string) error {
	if err := s.authorizeManage(ctx, tid, actor, false); err != nil {
		return err
	}
	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return ErrInvalidInput
	}
	colUUID, err := uuid.Parse(collectorID)
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		tag, dErr := tx.Exec(ctx, `DELETE FROM collectors WHERE organization_id = $1 AND id = $2`, orgUUID, colUUID)
		if dErr != nil {
			return dErr
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return writeCollectorAuditTx(ctx, tx, orgUUID, actor, "collector.deleted", colUUID.String(), nil)
	})
}

// TestCollector runs an external dry-run pull OUTSIDE any Vigia DB transaction,
// verifying least-privilege DB role rules for `db_readonly`, and returns at
// most 3 mapped and redacted preview items (NEVER raw upstream response — ADR-012 §3.6).
func (s *Service) TestCollector(ctx context.Context, tid database.TenantID, actor organizations.Actor, collectorID string) ([]map[string]any, error) {
	if err := s.authorizeManage(ctx, tid, actor, false); err != nil {
		return nil, err
	}
	// A test runs in the api process, with the same limit as the other runs.
	release, ok := s.acquireOrgConcurrencySlot(ctx, tid.String())
	if !ok {
		return nil, ErrBusy
	}
	defer release()
	loaded, err := s.loadForExecution(ctx, tid, collectorID)
	if err != nil {
		return nil, err
	}

	// External call runs strictly OUTSIDE any Vigia transaction (ADR-012 §3.1).
	res, errCode, pullErr := s.performExternalPull(ctx, loaded)
	// Audit test execution without secrets.
	_ = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		return writeCollectorAuditTx(ctx, tx, loaded.orgUUID, actor, "collector.tested", collectorID, map[string]any{
			"success":    pullErr == nil,
			"error_code": errCode,
		})
	})
	if pullErr != nil {
		return nil, &PullError{Code: errCode, Err: pullErr}
	}
	if len(res.Items) > MaxTestPreviewItems {
		return res.Items[:MaxTestPreviewItems], nil
	}
	return res.Items, nil
}

// TriggerRun enqueues an immediate collector execution on the River `collectors` queue.
func (s *Service) TriggerRun(ctx context.Context, tid database.TenantID, actor organizations.Actor, collectorID string) error {
	if err := s.authorizeManage(ctx, tid, actor, false); err != nil {
		return err
	}
	if _, err := s.Get(ctx, tid, actor, collectorID); err != nil {
		return err
	}
	if s.enqueuer == nil {
		return ErrServiceUnavailable
	}
	if err := s.enqueuer.EnqueueCollectorRun(ctx, tid.String(), collectorID); err != nil {
		return err
	}
	orgUUID, _ := uuid.Parse(tid.String())
	_ = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		return writeCollectorAuditTx(ctx, tx, orgUUID, actor, "collector.run_triggered", collectorID, nil)
	})
	return nil
}

// ExecuteCollector executes one pull cycle inside `vigia fetcher` (ADR-012 §3.1, §3.5, §3.7):
//  1. Acquire per-org concurrency slot (max 2 concurrent/org).
//  2. Read config & decrypt credentials in short tx1 -> CLOSE tx1.
//  3. Perform external HTTP/PostgreSQL pull OUTSIDE any Vigia DB tx.
//  4. Open tx2: advance cursor AND enqueue normalized batch to `ingest` queue
//     ATOMICALLY in the SAME transaction! On failure, backoff exponentially
//     up to 1h and auto-disable after 20 consecutive failures + alert owners.
func (s *Service) ExecuteCollector(ctx context.Context, tid database.TenantID, collectorID string) error {
	releaseSlot, ok := s.acquireOrgConcurrencySlot(ctx, tid.String())
	if !ok {
		return ErrBusy
	}
	defer releaseSlot()

	loaded, err := s.loadForExecution(ctx, tid, collectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if !loaded.enabled {
		return nil
	}

	// Step 2 (OUTSIDE any Vigia DB tx): execute external HTTP or PostgreSQL pull.
	res, errCode, pullErr := s.performExternalPull(ctx, loaded)
	now := s.clk.Now().UTC()

	if pullErr != nil {
		s.obs.IncFailure(errCode)
		return s.recordFailureTx(ctx, tid, loaded, errCode, now)
	}

	if res.Rejected > 0 || res.Truncated || res.OverlapSkipped {
		s.logger.Warn("collector run left items out", "collector_id", collectorID,
			"rejected", res.Rejected, "truncated", res.Truncated, "overlap_skipped", res.OverlapSkipped)
	}
	if res.CursorLagSeconds > 0 {
		s.obs.CursorLagSeconds.Store(int64(res.CursorLagSeconds))
	}

	// Step 3 (Atomic tx2): advance cursor AND enqueue normalized items to `ingest` in ONE tx!
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		// Another run or a change of configuration may have come first. This
		// result then belongs to an old cursor or source and is discarded.
		var current bool
		if qErr := tx.QueryRow(ctx, `
			SELECT config = $3::jsonb AND cursor_value = $4 AND cursor_tiebreaker = $5
			FROM collectors WHERE organization_id = $1 AND id = $2 FOR UPDATE
		`, loaded.orgUUID, loaded.colUUID, loaded.configRaw, loaded.cursorValue, loaded.cursorTiebreaker).Scan(&current); qErr != nil && !errors.Is(qErr, pgx.ErrNoRows) {
			return qErr
		}
		if !current {
			return nil
		}
		if iErr := s.ingestTx(ctx, tx, loaded, res.Items, now); iErr != nil {
			return iErr
		}

		nextRun := now.Add(time.Duration(loaded.intervalSec) * time.Second)
		newCur := loaded.cursorValue
		newTie := loaded.cursorTiebreaker
		if res.HasNewCursor {
			newCur = res.NextCursor
			newTie = res.NextTiebreaker
		}
		_, uErr := tx.Exec(ctx, `
			UPDATE collectors
			SET cursor_value = $3,
			    cursor_tiebreaker = $4,
			    cursor_updated_at = CASE WHEN $5 THEN $6 ELSE cursor_updated_at END,
			    consecutive_failures = 0,
			    last_error_code = '',
			    last_run_at = $6,
			    next_run_at = $7,
			    updated_at = now()
			WHERE organization_id = $1 AND id = $2
		`, loaded.orgUUID, loaded.colUUID, newCur, newTie, res.HasNewCursor, now, nextRun)
		return uErr
	})
	if err != nil {
		s.obs.IncFailure("INTERNAL_ERROR")
		return err
	}
	s.obs.RunsSucceeded.Add(1)
	return nil
}

// ingestTx sends the items that were not stored before to the `ingest` queue.
func (s *Service) ingestTx(ctx context.Context, tx pgx.Tx, lc loadedCollector, items []map[string]any, now time.Time) error {
	if len(items) == 0 || s.ingester == nil {
		return nil
	}
	table := "telemetry_event_ids"
	if lc.outputKind == OutputMetrics {
		table = "metric_event_ids"
	}
	// The overlap reads the same rows many times. The worker would drop the
	// repeated ones, but only after they had used the organization's quota.
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i], _ = it["event_id"].(string)
	}
	rows, err := tx.Query(ctx, `SELECT event_id FROM `+table+` WHERE organization_id = $1 AND project_id = $2 AND event_id = ANY($3)`, lc.orgUUID, lc.projUUID, ids)
	if err != nil {
		return err
	}
	stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(stored))
	for _, id := range stored {
		known[id] = struct{}{}
	}
	fresh := make([]map[string]any, 0, len(items))
	for i, it := range items {
		if _, ok := known[ids[i]]; !ok {
			fresh = append(fresh, it)
		}
	}

	envStr := ""
	if lc.envUUID != nil {
		envStr = lc.envUUID.String()
	}
	kept := 0
	if lc.outputKind == OutputMetrics {
		pts := mapItemsToMetrics(fresh, now)
		if kept = len(pts); kept > 0 {
			_, err = s.ingester.IngestNormalizedMetricsTx(ctx, tx, lc.orgUUID.String(), lc.projUUID.String(), envStr, metrics.SourcePull, pts)
		}
	} else {
		evts := mapItemsToEvents(lc.name, fresh, now)
		if kept = len(evts); kept > 0 {
			_, err = s.ingester.IngestNormalizedEventsTx(ctx, tx, lc.orgUUID.String(), lc.projUUID.String(), envStr, metrics.SourcePull, evts)
		}
	}
	if err == nil && kept < len(fresh) {
		s.logger.Warn("collector items are not valid telemetry", "collector_id", lc.colUUID.String(), "dropped", len(fresh)-kept)
	}
	return err
}

func (s *Service) recordFailureTx(ctx context.Context, tid database.TenantID, loaded loadedCollector, errCode string, now time.Time) error {
	return database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		nextFailures := loaded.consecutiveFailures + 1
		// Exponential backoff capped at 1h (ADR-012 §3.7).
		backoff := min(
			MaxBackoffDuration,
			time.Duration(loaded.intervalSec)*time.Second*time.Duration(1<<min(nextFailures-1, 6)),
		)
		nextRun := now.Add(backoff)
		autoDisable := nextFailures >= MaxConsecutiveFailures
		var disabledReason *string
		if autoDisable {
			r := "max_consecutive_failures"
			disabledReason = &r
		}

		if _, err := tx.Exec(ctx, `
			UPDATE collectors
			SET consecutive_failures = $3,
			    last_error_code = $4,
			    last_run_at = $5,
			    next_run_at = $6,
			    enabled = CASE WHEN $7 THEN false ELSE enabled END,
			    disabled_reason = COALESCE($8, disabled_reason),
			    updated_at = now()
			WHERE organization_id = $1 AND id = $2
		`, loaded.orgUUID, loaded.colUUID, nextFailures, errCode, now, nextRun, autoDisable, disabledReason); err != nil {
			return err
		}

		if autoDisable {
			s.obs.AutoDisabled.Add(1)
			if s.incidents != nil {
				_, _, _ = s.incidents.Open(ctx, tx, incidents.OpenInput{
					OrganizationID: loaded.orgUUID,
					ProjectID:      loaded.projUUID,
					EnvironmentID:  loaded.envUUID,
					SourceType:     incidents.SourcePlatform,
					SourceID:       loaded.colUUID,
					DedupKey:       fmt.Sprintf("collector:disabled:%s", loaded.colUUID.String()),
					Title:          fmt.Sprintf("Collector %q auto-disabled after %d consecutive failures (%s)", loaded.name, nextFailures, errCode),
					Severity:       incidents.SeverityWarning,
					OccurredAt:     now,
				})
			}
		}
		return nil
	})
}

type loadedCollector struct {
	orgUUID             uuid.UUID
	projUUID            uuid.UUID
	envUUID             *uuid.UUID
	colUUID             uuid.UUID
	name                string
	kind                string
	outputKind          string
	enabled             bool
	intervalSec         int
	timeoutSec          int
	configRaw           []byte
	creds               *CredentialsPayload
	cursorValue         string
	cursorTiebreaker    string
	consecutiveFailures int
}

func (s *Service) loadForExecution(ctx context.Context, tid database.TenantID, collectorID string) (loadedCollector, error) {
	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return loadedCollector{}, ErrInvalidInput
	}
	colUUID, err := uuid.Parse(collectorID)
	if err != nil {
		return loadedCollector{}, ErrInvalidInput
	}
	var lc loadedCollector
	var encCreds []byte
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT organization_id, project_id, environment_id, id, name, kind, output_kind,
			       enabled, interval_seconds, timeout_seconds, config, credentials_encrypted,
			       cursor_value, cursor_tiebreaker, consecutive_failures
			FROM collectors
			WHERE organization_id = $1 AND id = $2
		`, orgUUID, colUUID).Scan(
			&lc.orgUUID, &lc.projUUID, &lc.envUUID, &lc.colUUID, &lc.name, &lc.kind, &lc.outputKind,
			&lc.enabled, &lc.intervalSec, &lc.timeoutSec, &lc.configRaw, &encCreds,
			&lc.cursorValue, &lc.cursorTiebreaker, &lc.consecutiveFailures,
		)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return qErr
	})
	if err != nil {
		return loadedCollector{}, err
	}
	if len(encCreds) > 0 {
		plain, dErr := s.cipher.Decrypt(collectorCredScope(orgUUID.String(), colUUID.String()), encCreds)
		if dErr != nil {
			return loadedCollector{}, dErr
		}
		var cp CredentialsPayload
		if uErr := json.Unmarshal(plain, &cp); uErr != nil {
			return loadedCollector{}, uErr
		}
		lc.creds = &cp
	}
	return lc, nil
}

func (s *Service) performExternalPull(ctx context.Context, lc loadedCollector) (PullResult, string, error) {
	timeout := time.Duration(lc.timeoutSec) * time.Second
	if timeout <= 0 || timeout > MaxTimeoutSeconds*time.Second {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	switch lc.kind {
	case KindHTTPGetJSON:
		var cfg HTTPGetJSONConfig
		if err := json.Unmarshal(lc.configRaw, &cfg); err != nil {
			return PullResult{}, "JSON_INVALID", err
		}
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return PullHTTPGetJSON(runCtx, s.httpClient, lc.colUUID.String(), cfg, lc.creds, lc.cursorValue, lc.cursorTiebreaker)
	case KindDBReadOnly:
		var cfg DBReadOnlyConfig
		if err := json.Unmarshal(lc.configRaw, &cfg); err != nil {
			return PullResult{}, "DB_ERROR", err
		}
		dbPass := ""
		if lc.creds != nil {
			dbPass = lc.creds.DBPass
		}
		return PullDBReadOnly(ctx, lc.colUUID.String(), cfg, dbPass, s.pgxDialer, timeout, lc.cursorValue, lc.cursorTiebreaker, s.disableDBTLSForTst)
	default:
		return PullResult{}, "INTERNAL_ERROR", fmt.Errorf("unknown collector kind %q", lc.kind)
	}
}

func (s *Service) validateKindConfig(kind string, raw json.RawMessage, hasCreds bool) error {
	switch kind {
	case KindHTTPGetJSON:
		var cfg HTTPGetJSONConfig
		if err := decodeKnown(raw, &cfg); err != nil {
			return fmt.Errorf("%w: invalid http_get_json config", ErrInvalidInput)
		}
		return ValidateHTTPGetJSONConfig(cfg, hasCreds, s.requireHTTPS)
	case KindDBReadOnly:
		var cfg DBReadOnlyConfig
		if err := decodeKnown(raw, &cfg); err != nil {
			return fmt.Errorf("%w: invalid db_readonly config", ErrInvalidInput)
		}
		return ValidateDBReadOnlyConfig(cfg)
	default:
		return fmt.Errorf("%w: unknown kind", ErrInvalidInput)
	}
}

// decodeKnown refuses fields that do not exist: what is stored can be read by
// every member, and a password in the wrong place would be stored too.
func decodeKnown(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func targetHostOrPortChanged(kind string, oldRaw, newRaw []byte) bool {
	switch kind {
	case KindHTTPGetJSON:
		var a, b HTTPGetJSONConfig
		_ = json.Unmarshal(oldRaw, &a)
		_ = json.Unmarshal(newRaw, &b)
		ua, ea := url.Parse(a.URL)
		ub, eb := url.Parse(b.URL)
		if ea != nil || eb != nil {
			return true
		}
		return !strings.EqualFold(ua.Hostname(), ub.Hostname()) || ua.Port() != ub.Port()
	case KindDBReadOnly:
		var a, b DBReadOnlyConfig
		_ = json.Unmarshal(oldRaw, &a)
		_ = json.Unmarshal(newRaw, &b)
		return !strings.EqualFold(strings.TrimSpace(a.Host), strings.TrimSpace(b.Host)) || a.Port != b.Port
	default:
		return false
	}
}

func (s *Service) acquireOrgConcurrencySlot(ctx context.Context, orgID string) (func(), bool) {
	if s.rdb == nil {
		return func() {}, true
	}
	tok, err := uuid.NewV7()
	if err != nil {
		return func() {}, true
	}
	key := "collectors:conc:" + orgID
	nowMs := s.clk.Now().UTC().UnixMilli()
	expMs := nowMs + int64(60*time.Second/time.Millisecond)
	script := redis.NewScript(`
		redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[1]))
		if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return 0 end
		redis.call('ZADD', KEYS[1], tonumber(ARGV[2]), ARGV[4])
		redis.call('PEXPIRE', KEYS[1], 120000)
		return 1
	`)
	ok, err := script.Run(ctx, s.rdb, []string{key}, nowMs, expMs, MaxConcurrentPerOrg, tok.String()).Int64()
	if err != nil {
		return func() {}, true
	}
	if ok != 1 {
		return func() {}, false
	}
	return func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = s.rdb.ZRem(relCtx, key, tok.String()).Err()
	}, true
}

// maxMetricAge is the retention of raw metrics (migration 00022).
const maxMetricAge = 30 * 24 * time.Hour

// itemTime is when the item happened. A date in the future is a wrong clock,
// and is replaced by the time of the pull.
func itemTime(it map[string]any, now time.Time) time.Time {
	at, ok := it[occurredAtField].(time.Time)
	if !ok || at.After(now.Add(metrics.MaxFutureSkew)) {
		return now
	}
	return at
}

func mapItemsToMetrics(items []map[string]any, now time.Time) []metrics.NormalizedMetricPoint {
	out := make([]metrics.NormalizedMetricPoint, 0, len(items))
	for _, it := range items {
		name := strings.TrimSpace(fmt.Sprint(it["name"]))
		if !metrics.ValidMetricName(name) {
			continue
		}
		val, ok := numericValue(it["value"])
		if !ok || math.IsNaN(val) || math.IsInf(val, 0) {
			continue
		}
		at := itemTime(it, now)
		if now.Sub(at) > maxMetricAge {
			continue // retention would delete it on the same day
		}
		mType := strings.TrimSpace(fmt.Sprint(it["type"]))
		if mType != metrics.TypeCounter {
			mType = metrics.TypeGauge
		}
		if mType == metrics.TypeCounter && val < 0 {
			continue
		}
		eid := fmt.Sprint(it["event_id"])
		labels := map[string]string{}
		if rawLbls, ok := it["labels"].(map[string]any); ok {
			for k, v := range rawLbls {
				labels[k] = fmt.Sprint(v)
			}
		}
		cleanLabels, err := metrics.ValidateAndScrubLabels(labels, nil)
		if err != nil {
			continue // drop points violating forbidden-label policy
		}
		out = append(out, metrics.NormalizedMetricPoint{
			EventID:    eid,
			Name:       name,
			Type:       mType,
			Value:      val,
			Labels:     cleanLabels,
			SeriesHash: metrics.ComputeSeriesHash(name, mType, cleanLabels),
			OccurredAt: at,
			ReceivedAt: now,
		})
	}
	return out
}

func mapItemsToEvents(collectorName string, items []map[string]any, now time.Time) []metrics.NormalizedTelemetryEvent {
	out := make([]metrics.NormalizedTelemetryEvent, 0, len(items))
	for _, it := range items {
		eid := fmt.Sprint(it["event_id"])
		title := strings.TrimSpace(redaction.ScrubString(fmt.Sprint(it["title"])))
		if title == "" || title == "<nil>" {
			title = "Pulled event from " + collectorName
		}
		title = textutil.Truncate(title, 256)
		evType := strings.TrimSpace(fmt.Sprint(it["event_type"]))
		if !metrics.ValidEventType(evType) {
			evType = "collector.pull"
		}
		sev := strings.ToLower(strings.TrimSpace(fmt.Sprint(it["severity"])))
		switch sev {
		case "debug", "info", "warning", "error", "critical":
		default:
			sev = "info"
		}
		attrs := make(map[string]any, len(it))
		for k, v := range it {
			if k == "event_id" || k == "title" || k == "event_type" || k == "severity" || k == occurredAtField {
				continue
			}
			attrs[k] = scrubField(k, v)
		}
		out = append(out, metrics.NormalizedTelemetryEvent{
			EventID:       eid,
			SchemaVersion: 1,
			Source:        metrics.SourcePull,
			EventType:     evType,
			Severity:      sev,
			Title:         title,
			OccurredAt:    itemTime(it, now),
			ReceivedAt:    now,
			Attributes:    attrs,
		})
	}
	return out
}

func writeCollectorAuditTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, actor organizations.Actor, action, resourceID string, meta map[string]any) error {
	aid, err := uuid.NewV7()
	if err != nil {
		return err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}
	reqID := strings.TrimSpace(actor.RequestID)
	if reqID == "" {
		reqID = "req_internal"
	}
	if meta == nil {
		meta = map[string]any{}
	}
	metaBytes, _ := json.Marshal(meta)
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			id, organization_id, actor_type, actor_id, action,
			resource_type, resource_id, result, ip_prefix, user_agent, request_id, changes
		) VALUES ($1, $2, 'user', $3, $4, 'collector', $5, 'success', $6, $7, $8, $9)
	`, aid, orgID, actorPtr, action, resourceID, actor.IPPrefix, actor.UserAgent, reqID, metaBytes)
	return err
}

type collectorScanner interface {
	Scan(dest ...any) error
}

func scanCollector(row collectorScanner) (Collector, error) {
	var (
		c            Collector
		id, oid, pid uuid.UUID
		eid          *uuid.UUID
		cfgBytes     []byte
	)
	if err := row.Scan(
		&id, &oid, &pid, &eid, &c.Name, &c.Kind, &c.OutputKind,
		&c.Enabled, &c.IntervalSeconds, &c.TimeoutSeconds, &cfgBytes,
		&c.HasCredentials, &c.CursorValue, &c.CursorTiebreaker,
		&c.CursorUpdatedAt, &c.ConsecutiveFailures, &c.LastErrorCode,
		&c.LastRunAt, &c.NextRunAt, &c.DisabledReason, &c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return Collector{}, err
	}
	c.ID = id.String()
	c.OrganizationID = oid.String()
	c.ProjectID = pid.String()
	if eid != nil {
		s := eid.String()
		c.EnvironmentID = &s
	}
	c.Config = map[string]any{}
	_ = json.Unmarshal(cfgBytes, &c.Config)
	return c, nil
}
