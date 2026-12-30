package metrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// Authorizer checks tenant RBAC permissions for human session actors.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// BackpressureChecker reports whether the ingest queue is overloaded.
type BackpressureChecker interface {
	IsOverloaded(ctx context.Context) (bool, jobs.QueueStats, error)
}

// Guard abstracts Redis cardinality/quota/concurrency/cache/dedup operations
// so Service can be unit-tested without a live Redis server.
type Guard interface {
	CheckAndTrackActiveSeries(ctx context.Context, orgID string, maxSeries int, seriesHashes []string) (bool, int64, error)
	ConsumeTelemetryEvents(ctx context.Context, orgID string, count, dayLimit, monthLimit int64) (bool, time.Duration, error)
	AcquireQuerySlot(ctx context.Context, orgID string) (release func(), err error)
	GetCachedQuery(ctx context.Context, orgID string, cacheKey string) (*QueryResponse, bool)
	SetCachedQuery(ctx context.Context, orgID string, cacheKey string, resp *QueryResponse)
	// ReleaseTelemetryEvents gives back events that were counted but not stored.
	ReleaseTelemetryEvents(ctx context.Context, orgID string, count int64)
	IdempotencyKeyUsed(ctx context.Context, key string) (bool, error)
	// MarkIdempotencyKeyUsed is called only after the batch is stored.
	MarkIdempotencyKeyUsed(ctx context.Context, key string)
}

// PlanLimits holds per-organization metric & telemetry event quota ceilings.
type PlanLimits struct {
	MaxActiveSeries            int
	RateLimitMetricsOrgPerMin  int
	RateLimitMetricsKeyPerMin  int
	MaxTelemetryEventsPerDay   int64
	MaxTelemetryEventsPerMonth int64
}

// DefaultPlanLimits returns the Beta plan ceilings (ADR-007 §3.3, ADR-016 §3.3).
func DefaultPlanLimits() PlanLimits {
	return PlanLimits{
		MaxActiveSeries:            DefaultMaxActiveSeries,
		RateLimitMetricsOrgPerMin:  DefaultMetricsOrgRatePerMin,
		RateLimitMetricsKeyPerMin:  DefaultMetricsKeyRatePerMin,
		MaxTelemetryEventsPerDay:   DefaultTelemetryEventsPerDay,
		MaxTelemetryEventsPerMonth: DefaultTelemetryEventsPerMonth,
	}
}

// PlanLimitsProvider resolves an organization's effective telemetry limits.
type PlanLimitsProvider interface {
	GetTelemetryPlanLimits(ctx context.Context, tenantID database.TenantID) (PlanLimits, error)
}

// PostgresPlanLimitsProvider reads telemetry limits from organizations + plans.
type PostgresPlanLimitsProvider struct {
	pool *pgxpool.Pool
}

// NewPostgresPlanLimitsProvider constructs a DB-backed PlanLimitsProvider.
func NewPostgresPlanLimitsProvider(pool *pgxpool.Pool) *PostgresPlanLimitsProvider {
	return &PostgresPlanLimitsProvider{pool: pool}
}

// GetTelemetryPlanLimits fetches the organization's plan limits, falling back
// to Beta defaults if the plan row cannot be loaded.
func (p *PostgresPlanLimitsProvider) GetTelemetryPlanLimits(ctx context.Context, tenantID database.TenantID) (PlanLimits, error) {
	if p == nil || p.pool == nil {
		return DefaultPlanLimits(), nil
	}
	lim := DefaultPlanLimits()
	err := database.WithTenantTx(ctx, p.pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT pl.max_active_series,
			       pl.rate_limit_metrics_org_per_min,
			       pl.rate_limit_metrics_key_per_min,
			       pl.max_telemetry_events_per_day,
			       pl.max_telemetry_events_per_month
			FROM organizations o
			JOIN plans pl ON pl.id = o.plan
			WHERE o.id = $1
		`, tenantID.String()).Scan(
			&lim.MaxActiveSeries,
			&lim.RateLimitMetricsOrgPerMin,
			&lim.RateLimitMetricsKeyPerMin,
			&lim.MaxTelemetryEventsPerDay,
			&lim.MaxTelemetryEventsPerMonth,
		)
	})
	if err != nil {
		return DefaultPlanLimits(), err
	}
	return lim, nil
}

// OperationalMetrics tracks bounded operational counters exposed on /metrics
// (ADR-007 §3.3: vigia_metrics_point_rejected_total{reason}).
type OperationalMetrics struct {
	MetricPointsAccepted    atomic.Int64
	TelemetryEventsAccepted atomic.Int64
	rejectedByReason        sync.Map // map[string]*atomic.Int64
}

var knownRejectReasons = map[string]struct{}{
	"forbidden_label":      {},
	"invalid_value":        {},
	"invalid_timestamp":    {},
	"invalid_payload":      {},
	"cardinality_exceeded": {},
	"quota_exceeded":       {},
	"rate_limited":         {},
	"backpressure":         {},
	"service_unavailable":  {},
}

// IncRejected increments vigia_metrics_point_rejected_total{reason} using a
// bounded reason set to guarantee zero metric cardinality explosion.
func (m *OperationalMetrics) IncRejected(reason string, n int64) {
	if m == nil || n <= 0 {
		return
	}
	if _, ok := knownRejectReasons[reason]; !ok {
		reason = "invalid_payload"
	}
	v, _ := m.rejectedByReason.LoadOrStore(reason, &atomic.Int64{})
	v.(*atomic.Int64).Add(n)
}

// RangeRejected invokes fn for every rejection reason recorded so far.
func (m *OperationalMetrics) RangeRejected(fn func(reason string, count int64)) {
	if m == nil {
		return
	}
	m.rejectedByReason.Range(func(k, v any) bool {
		fn(k.(string), v.(*atomic.Int64).Load())
		return true
	})
}

// RejectedCount returns the count recorded for a given reason.
func (m *OperationalMetrics) RejectedCount(reason string) int64 {
	if m == nil {
		return 0
	}
	v, ok := m.rejectedByReason.Load(reason)
	if !ok {
		return 0
	}
	return v.(*atomic.Int64).Load()
}

// RetentionReport summarizes one run of TelemetryRetentionSweep.
type RetentionReport struct {
	DroppedMetricChunks   int
	DroppedMetric1mChunks int
	DroppedEventChunks    int
	DeletedMetricDedupIDs int64
	DeletedEventDedupIDs  int64
}

// ReadPrincipal represents either a human session (checked via RBAC) or a
// scoped vg_cli_ client credential (pinned to one org/project).
type ReadPrincipal struct {
	Actor               *organizations.Actor
	CredentialOrgID     string
	CredentialProjectID string
	CredentialEnvID     string
}

// ServiceConfig wires explicit dependencies into metrics.Service.
type ServiceConfig struct {
	Store        TelemetryStore
	Guard        Guard
	Enqueuer     Enqueuer
	Authorizer   Authorizer
	PlanLimits   PlanLimitsProvider
	Backpressure BackpressureChecker
	Metrics      *OperationalMetrics
	Clock        clock.Clock
	Logger       *slog.Logger
}

// Service implements metric & telemetry event ingestion, processing, query,
// and retention use cases.
type Service struct {
	store        TelemetryStore
	guard        Guard
	enqueuer     Enqueuer
	authorizer   Authorizer
	planLimits   PlanLimitsProvider
	backpressure BackpressureChecker
	obs          *OperationalMetrics
	clk          clock.Clock
	logger       *slog.Logger
}

// NewService constructs a metrics Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("metrics: store is required")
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
	return &Service{
		store:        cfg.Store,
		guard:        cfg.Guard,
		enqueuer:     cfg.Enqueuer,
		authorizer:   cfg.Authorizer,
		planLimits:   cfg.PlanLimits,
		backpressure: cfg.Backpressure,
		obs:          obs,
		clk:          clk,
		logger:       logger,
	}, nil
}

// OperationalMetrics returns the service's operational counter bundle.
func (s *Service) OperationalMetrics() *OperationalMetrics { return s.obs }

// EffectivePlanLimits returns the organization's plan limits, falling back to defaults.
func (s *Service) EffectivePlanLimits(ctx context.Context, orgID string) PlanLimits {
	if s.planLimits == nil {
		return DefaultPlanLimits()
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		return DefaultPlanLimits()
	}
	lim, err := s.planLimits.GetTelemetryPlanLimits(ctx, tid)
	if err != nil {
		return DefaultPlanLimits()
	}
	return lim
}

// IngestNormalizedMetrics applies backpressure, Redis active-series cardinality
// quotas (fail-closed), and enqueues the metric batch into River. Reusable by
// both HTTP push ingestion and Phase 6 pull collectors.
func (s *Service) IngestNormalizedMetrics(
	ctx context.Context,
	orgID, projectID, envID, source, idempotencyKey string,
	points []NormalizedMetricPoint,
) (int, error) {
	if len(points) == 0 {
		return 0, nil
	}
	if err := s.checkIngestPreconditions(ctx, len(points)); err != nil {
		return 0, err
	}
	if err := s.enforceActiveSeries(ctx, orgID, points); err != nil {
		return 0, err
	}
	if s.enqueuer == nil {
		s.obs.IncRejected("service_unavailable", int64(len(points)))
		return 0, &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Metric ingestion queue unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	if source == "" {
		source = SourcePush
	}
	args := ProcessMetricBatchArgs{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  envID,
		Source:         source,
		IdempotencyKey: idempotencyKey,
		Points:         points,
	}
	if err := s.enqueuer.EnqueueMetricBatch(ctx, args); err != nil {
		if errors.Is(err, ErrDuplicateBatch) {
			return 0, err
		}
		s.obs.IncRejected("service_unavailable", int64(len(points)))
		return 0, &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Failed to enqueue metric batch.",
			RetryAfter: 5 * time.Second,
		}
	}
	if idempotencyKey != "" {
		s.guard.MarkIdempotencyKeyUsed(ctx, idempotencyKey)
	}
	s.obs.MetricPointsAccepted.Add(int64(len(points)))
	return len(points), nil
}

// IngestNormalizedMetricsTx enqueues normalized metrics inside an existing
// transaction (used by Phase 6 pull collectors to atomically advance cursor + enqueue).
func (s *Service) IngestNormalizedMetricsTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, projectID, envID, source string,
	points []NormalizedMetricPoint,
) (int, error) {
	if len(points) == 0 {
		return 0, nil
	}
	if err := s.checkIngestPreconditions(ctx, len(points)); err != nil {
		return 0, err
	}
	if err := s.enforceActiveSeries(ctx, orgID, points); err != nil {
		return 0, err
	}
	if s.enqueuer == nil {
		return 0, ErrServiceUnavailable
	}
	if source == "" {
		source = SourcePull
	}
	args := ProcessMetricBatchArgs{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  envID,
		Source:         source,
		Points:         points,
	}
	if err := s.enqueuer.EnqueueMetricBatchTx(ctx, tx, args); err != nil {
		return 0, err
	}
	s.obs.MetricPointsAccepted.Add(int64(len(points)))
	return len(points), nil
}

// IngestNormalizedEvents applies backpressure, daily/monthly telemetry event
// quotas (fail-closed), and enqueues the generic event batch into River.
func (s *Service) IngestNormalizedEvents(
	ctx context.Context,
	orgID, projectID, envID, source, idempotencyKey string,
	events []NormalizedTelemetryEvent,
) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	if err := s.checkIngestPreconditions(ctx, len(events)); err != nil {
		return 0, err
	}
	if err := s.enforceEventQuota(ctx, orgID, int64(len(events))); err != nil {
		return 0, err
	}
	if s.enqueuer == nil {
		s.obs.IncRejected("service_unavailable", int64(len(events)))
		return 0, &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Telemetry event queue unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	if source == "" {
		source = SourcePush
	}
	args := ProcessTelemetryEventBatchArgs{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  envID,
		Source:         source,
		IdempotencyKey: idempotencyKey,
		Events:         events,
	}
	if err := s.enqueuer.EnqueueTelemetryEventBatch(ctx, args); err != nil {
		s.guard.ReleaseTelemetryEvents(ctx, orgID, int64(len(events)))
		if errors.Is(err, ErrDuplicateBatch) {
			return 0, err
		}
		s.obs.IncRejected("service_unavailable", int64(len(events)))
		return 0, &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Failed to enqueue telemetry event batch.",
			RetryAfter: 5 * time.Second,
		}
	}
	if idempotencyKey != "" {
		s.guard.MarkIdempotencyKeyUsed(ctx, idempotencyKey)
	}
	s.obs.TelemetryEventsAccepted.Add(int64(len(events)))
	return len(events), nil
}

// IngestNormalizedEventsTx enqueues normalized telemetry events inside an
// existing transaction (for Phase 6 pull collectors).
func (s *Service) IngestNormalizedEventsTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, projectID, envID, source string,
	events []NormalizedTelemetryEvent,
) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	if err := s.checkIngestPreconditions(ctx, len(events)); err != nil {
		return 0, err
	}
	if err := s.enforceEventQuota(ctx, orgID, int64(len(events))); err != nil {
		return 0, err
	}
	if s.enqueuer == nil {
		return 0, ErrServiceUnavailable
	}
	if source == "" {
		source = SourcePull
	}
	args := ProcessTelemetryEventBatchArgs{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  envID,
		Source:         source,
		Events:         events,
	}
	if err := s.enqueuer.EnqueueTelemetryEventBatchTx(ctx, tx, args); err != nil {
		s.guard.ReleaseTelemetryEvents(ctx, orgID, int64(len(events)))
		return 0, err
	}
	s.obs.TelemetryEventsAccepted.Add(int64(len(events)))
	return len(events), nil
}

func (s *Service) checkIngestPreconditions(ctx context.Context, itemCount int) error {
	if s.backpressure == nil {
		return nil
	}
	overloaded, _, err := s.backpressure.IsOverloaded(ctx)
	if err != nil {
		s.obs.IncRejected("service_unavailable", int64(itemCount))
		return &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Ingestion queue temporarily unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	if overloaded {
		s.obs.IncRejected("backpressure", int64(itemCount))
		return &RetryableLimitError{
			Err:        ErrOverloaded,
			Code:       "INGEST_OVERLOADED",
			Message:    "Ingestion queue is temporarily overloaded. Please retry shortly.",
			RetryAfter: 10 * time.Second,
		}
	}
	return nil
}

func (s *Service) enforceActiveSeries(ctx context.Context, orgID string, points []NormalizedMetricPoint) error {
	if s.guard == nil {
		s.obs.IncRejected("service_unavailable", int64(len(points)))
		return &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Cardinality protection backend unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	lim := s.EffectivePlanLimits(ctx, orgID)
	hashes := make([]string, 0, len(points))
	for _, pt := range points {
		hashes = append(hashes, SeriesHashHex(pt.SeriesHash))
	}
	allowed, _, err := s.guard.CheckAndTrackActiveSeries(ctx, orgID, lim.MaxActiveSeries, hashes)
	if err != nil {
		s.obs.IncRejected("service_unavailable", int64(len(points)))
		return &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Cardinality protection backend unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	if !allowed {
		s.obs.IncRejected("cardinality_exceeded", int64(len(points)))
		return &RetryableLimitError{
			Err:        ErrQuotaExceeded,
			Code:       "QUOTA_EXCEEDED",
			Message:    "Active metric series quota exceeded for this organization.",
			RetryAfter: 60 * time.Second,
		}
	}
	return nil
}

func (s *Service) enforceEventQuota(ctx context.Context, orgID string, count int64) error {
	if s.guard == nil {
		s.obs.IncRejected("service_unavailable", count)
		return &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Telemetry quota backend unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	lim := s.EffectivePlanLimits(ctx, orgID)
	allowed, retryAfter, err := s.guard.ConsumeTelemetryEvents(ctx, orgID, count, lim.MaxTelemetryEventsPerDay, lim.MaxTelemetryEventsPerMonth)
	if err != nil {
		s.obs.IncRejected("service_unavailable", count)
		return &RetryableLimitError{
			Err:        ErrServiceUnavailable,
			Code:       "SERVICE_UNAVAILABLE",
			Message:    "Telemetry quota backend unavailable.",
			RetryAfter: 5 * time.Second,
		}
	}
	if !allowed {
		s.obs.IncRejected("quota_exceeded", count)
		return &RetryableLimitError{
			Err:        ErrQuotaExceeded,
			Code:       "QUOTA_EXCEEDED",
			Message:    "Telemetry events quota exceeded for this organization.",
			RetryAfter: retryAfter,
		}
	}
	return nil
}

// ProcessMetricBatch is invoked by the River worker to persist a metric batch.
func (s *Service) ProcessMetricBatch(ctx context.Context, args ProcessMetricBatchArgs) (int, error) {
	tid, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return 0, fmt.Errorf("metrics process: invalid organization_id: %w", err)
	}
	return s.store.WriteMetricBatch(ctx, tid, args.ProjectID, args.EnvironmentID, args.Points)
}

// ProcessTelemetryEventBatch is invoked by the River worker to persist generic events.
func (s *Service) ProcessTelemetryEventBatch(ctx context.Context, args ProcessTelemetryEventBatchArgs) (int, error) {
	tid, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return 0, fmt.Errorf("metrics process events: invalid organization_id: %w", err)
	}
	return s.store.WriteEventBatch(ctx, tid, args.ProjectID, args.EnvironmentID, args.Events)
}

// RunRetentionSweep drops expired telemetry chunks (30d/90d/30d) and purges
// expired 7-day deduplication rows in bounded batches.
func (s *Service) RunRetentionSweep(ctx context.Context) (RetentionReport, error) {
	now := s.clk.Now().UTC()
	var rep RetentionReport
	dm, d1m, de, err := s.store.DropOldTelemetryChunks(ctx, now)
	if err != nil {
		return rep, err
	}
	rep.DroppedMetricChunks = dm
	rep.DroppedMetric1mChunks = d1m
	rep.DroppedEventChunks = de

	const maxBatches = 20
	const batchSize = 5000
	for range maxBatches {
		mids, tids, pErr := s.store.PurgeDedupBatch(ctx, now, batchSize)
		if pErr != nil {
			return rep, pErr
		}
		rep.DeletedMetricDedupIDs += mids
		rep.DeletedEventDedupIDs += tids
		if mids < batchSize && tids < batchSize {
			break
		}
	}
	return rep, nil
}

func (s *Service) authorizeRead(ctx context.Context, tenantID database.TenantID, principal ReadPrincipal, projectID string) error {
	if principal.Actor != nil {
		if s.authorizer == nil {
			return ErrForbidden
		}
		if _, err := s.authorizer.Authorize(ctx, tenantID, *principal.Actor, organizations.PermProjectRead); err != nil {
			return ErrForbidden
		}
		return nil
	}
	if principal.CredentialOrgID != "" {
		if principal.CredentialOrgID != tenantID.String() {
			return ErrNotFound
		}
		if projectID != "" && principal.CredentialProjectID != "" && principal.CredentialProjectID != projectID {
			return ErrNotFound
		}
		return nil
	}
	return ErrForbidden
}

// QueryMetrics executes an anti-DoS bounded, tenant-cached metric query.
func (s *Service) QueryMetrics(
	ctx context.Context,
	tenantID database.TenantID,
	principal ReadPrincipal,
	req QueryRequest,
) (QueryResponse, error) {
	if err := s.authorizeRead(ctx, tenantID, principal, req.ProjectID); err != nil {
		return QueryResponse{}, err
	}
	if principal.CredentialEnvID != "" && req.EnvironmentID == "" {
		req.EnvironmentID = principal.CredentialEnvID
	}
	step, agg, err := ValidateQueryRequest(req)
	if err != nil {
		return QueryResponse{}, err
	}

	cacheKey := QueryCacheHash(req, step, agg)
	if s.guard != nil {
		if cached, ok := s.guard.GetCachedQuery(ctx, tenantID.String(), cacheKey); ok {
			return *cached, nil
		}
		release, qErr := s.guard.AcquireQuerySlot(ctx, tenantID.String())
		if qErr != nil {
			return QueryResponse{}, qErr
		}
		defer release()
	}

	series, err := s.store.QuerySeries(ctx, tenantID, req, step, agg)
	if err != nil {
		return QueryResponse{}, err
	}
	resp := QueryResponse{
		Name:        req.Name,
		Aggregation: agg,
		StepSeconds: int64(step / time.Second),
		From:        req.From.UTC(),
		To:          req.To.UTC(),
		Series:      series,
	}
	if s.guard != nil {
		s.guard.SetCachedQuery(ctx, tenantID.String(), cacheKey, &resp)
	}
	return resp, nil
}

// MetricHistory returns raw metric points over at most 24 hours.
func (s *Service) MetricHistory(
	ctx context.Context,
	tenantID database.TenantID,
	principal ReadPrincipal,
	req HistoryRequest,
) ([]HistoryPoint, error) {
	if err := s.authorizeRead(ctx, tenantID, principal, req.ProjectID); err != nil {
		return nil, err
	}
	if principal.CredentialEnvID != "" && req.EnvironmentID == "" {
		req.EnvironmentID = principal.CredentialEnvID
	}
	if err := ValidateHistoryRequest(req); err != nil {
		return nil, err
	}
	if s.guard != nil {
		release, qErr := s.guard.AcquireQuerySlot(ctx, tenantID.String())
		if qErr != nil {
			return nil, qErr
		}
		defer release()
	}
	return s.store.MetricHistory(ctx, tenantID, req)
}

// ListMetricNames lists distinct metric names seen in the project.
func (s *Service) ListMetricNames(
	ctx context.Context,
	tenantID database.TenantID,
	principal ReadPrincipal,
	projectID, envID, prefix string,
	limit int,
) ([]MetricNameSummary, error) {
	if err := s.authorizeRead(ctx, tenantID, principal, projectID); err != nil {
		return nil, err
	}
	if principal.CredentialEnvID != "" && envID == "" {
		envID = principal.CredentialEnvID
	}
	if projectID == "" {
		return nil, &ValidationError{Reason: "project_id is required"}
	}
	if len(prefix) > MaxMetricNameLen {
		return nil, &ValidationError{Reason: "prefix exceeds maximum length"}
	}
	return s.store.ListMetricNames(ctx, tenantID, projectID, envID, prefix, limit)
}

// ListEvents returns cursor-paginated generic telemetry events (ADR-016 §3.4).
func (s *Service) ListEvents(
	ctx context.Context,
	tenantID database.TenantID,
	principal ReadPrincipal,
	req ListEventsRequest,
) ([]TelemetryEventRecord, error) {
	if err := s.authorizeRead(ctx, tenantID, principal, req.ProjectID); err != nil {
		return nil, err
	}
	if principal.CredentialEnvID != "" && req.EnvironmentID == "" {
		req.EnvironmentID = principal.CredentialEnvID
	}
	if err := ValidateListEventsRequest(req); err != nil {
		return nil, err
	}
	return s.store.ListTelemetryEvents(ctx, tenantID, req)
}
