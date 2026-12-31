package metrics

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

// Limiter limits requests and what they carry: the limits of ADR-007 and
// ADR-016 are on points and events per minute.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (ratelimit.Result, error)
	Spend(ctx context.Context, cost int, window time.Duration, budgets ...ratelimit.Budget) (ratelimit.Result, error)
}

// HandlerConfig configures the metrics & telemetry events HTTP handler.
type HandlerConfig struct {
	Service        *Service
	Auth           credentials.Authenticator
	Limiter        Limiter
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// Handler serves:
//   - POST /api/v1/ingest/metrics (vg_ing_ key auth)
//   - POST /api/v1/ingest/events  (vg_ing_ key auth)
//   - GET  /api/v1/metrics/query, /metrics/history, /metrics/names, /events
type Handler struct {
	svc            *Service
	auth           credentials.Authenticator
	limiter        Limiter
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// NewHandler constructs a metrics HTTP Handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Service == nil {
		return nil, errors.New("metrics handler: service is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		svc:            cfg.Service,
		auth:           cfg.Auth,
		limiter:        cfg.Limiter,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// MountIngest registers POST /api/v1/ingest/metrics and POST /api/v1/ingest/events
// with dedicated vg_ing_ credential authentication, streaming decompression, and
// per-IP/per-key/per-org rate limiting (README §7.1, ADR-007 §3.2, ADR-016 §3.2).
func (h *Handler) MountIngest(r chi.Router) {
	if h.auth == nil {
		return
	}
	ingestAuth := credentials.AuthMiddleware(h.auth, credentials.ScopeIngest, h.trustedProxies)
	r.With(ingestAuth).Post("/api/v1/ingest/metrics", h.handleIngestMetrics)
	r.With(ingestAuth).Post("/api/v1/ingest/events", h.handleIngestEvents)
}

func (h *Handler) handleIngestMetrics(w http.ResponseWriter, r *http.Request) {
	cred, ok := credentials.CredentialFromContext(r.Context())
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Missing API credential.")
		return
	}

	lim := h.svc.EffectivePlanLimits(r.Context(), cred.OrganizationID)
	budgets := ingestBudgets("metrics", cred, lim.RateLimitMetricsKeyPerMin, lim.RateLimitMetricsOrgPerMin)
	if !h.admit(w, r, "metrics", DefaultMetricsIPRatePerMin, budgets) {
		return
	}

	idemKey, used, ok := h.idempotencyKey(w, r, "metrics", cred)
	if !ok {
		return
	}
	if used {
		writeDeduplicated(w)
		return
	}

	raw, ok := h.readDecompressedBody(w, r)
	if !ok {
		return
	}

	points, err := ParseAndValidateMetricBatch(raw, h.clk.Now().UTC(), nil)
	if err != nil {
		h.recordValidationReject(err)
		h.writeError(w, r, err)
		return
	}

	if !h.spend(w, r, len(points), budgets) {
		return
	}
	accepted, err := h.svc.IngestNormalizedMetrics(r.Context(), cred.OrganizationID, cred.ProjectID, cred.EnvironmentID, SourcePush, idemKey, points)
	if errors.Is(err, ErrDuplicateBatch) {
		writeDeduplicated(w)
		return
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	httpserver.WriteJSON(w, http.StatusAccepted, map[string]any{
		"accepted":     accepted,
		"deduplicated": false,
	})
}

func (h *Handler) handleIngestEvents(w http.ResponseWriter, r *http.Request) {
	cred, ok := credentials.CredentialFromContext(r.Context())
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Missing API credential.")
		return
	}

	budgets := ingestBudgets("events", cred, DefaultEventsKeyRatePerMin, DefaultEventsOrgRatePerMin)
	if !h.admit(w, r, "events", DefaultEventsIPRatePerMin, budgets) {
		return
	}

	idemKey, used, ok := h.idempotencyKey(w, r, "events", cred)
	if !ok {
		return
	}
	if used {
		writeDeduplicated(w)
		return
	}

	raw, ok := h.readDecompressedBody(w, r)
	if !ok {
		return
	}

	events, err := ParseAndValidateEventBatch(raw, h.clk.Now().UTC())
	if err != nil {
		h.recordValidationReject(err)
		h.writeError(w, r, err)
		return
	}

	if !h.spend(w, r, len(events), budgets) {
		return
	}
	accepted, err := h.svc.IngestNormalizedEvents(r.Context(), cred.OrganizationID, cred.ProjectID, cred.EnvironmentID, SourcePush, idemKey, events)
	if errors.Is(err, ErrDuplicateBatch) {
		writeDeduplicated(w)
		return
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	httpserver.WriteJSON(w, http.StatusAccepted, map[string]any{
		"accepted":     accepted,
		"deduplicated": false,
	})
}

// ingestBudgets are the points or events that a key and its organization may
// send in one minute.
func ingestBudgets(stream string, cred credentials.AuthenticatedCredential, keyLimit, orgLimit int) []ratelimit.Budget {
	return []ratelimit.Budget{
		{Key: "ingest:" + stream + ":key:" + cred.ID, Limit: keyLimit},
		{Key: "ingest:" + stream + ":org:" + cred.OrganizationID, Limit: orgLimit},
	}
}

// admit limits requests per address and refuses them before reading the body
// when nothing is left for the key or the organization.
func (h *Handler) admit(w http.ResponseWriter, r *http.Request, stream string, ipLimit int, budgets []ratelimit.Budget) bool {
	if h.limiter == nil {
		return true
	}
	res, err := h.limiter.Allow(r.Context(), "ingest:"+stream+":ip:"+httpserver.ClientIP(r, h.trustedProxies), ipLimit, time.Minute)
	return h.withinLimit(w, r, res, err) && h.spend(w, r, 0, budgets)
}

func (h *Handler) spend(w http.ResponseWriter, r *http.Request, count int, budgets []ratelimit.Budget) bool {
	if h.limiter == nil {
		return true
	}
	res, err := h.limiter.Spend(r.Context(), count, time.Minute, budgets...)
	return h.withinLimit(w, r, res, err)
}

func (h *Handler) withinLimit(w http.ResponseWriter, r *http.Request, res ratelimit.Result, err error) bool {
	if err != nil {
		h.svc.obs.IncRejected("service_unavailable", 1)
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter temporarily unavailable.")
		return false
	}
	if !res.Allowed {
		h.svc.obs.IncRejected("rate_limited", 1)
		ratelimit.WriteHeaders(w, res)
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Ingestion rate limit exceeded.")
		return false
	}
	return true
}

// idempotencyKey reads the optional Idempotency-Key header. It returns the key
// scoped to the stream, organization and project, and whether a batch with that
// key was already stored. The answer is only a shortcut: the queue refuses a
// second batch with the same key by itself (ProcessMetricBatchArgs).
func (h *Handler) idempotencyKey(w http.ResponseWriter, r *http.Request, stream string, cred credentials.AuthenticatedCredential) (key string, used, ok bool) {
	idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idem == "" {
		return "", false, true
	}
	if len(idem) > 128 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Idempotency-Key exceeds maximum length of 128 characters.")
		return "", false, false
	}
	sum := sha256.Sum256([]byte(idem))
	key = "idem:ingest:" + stream + ":" + cred.OrganizationID + ":" + cred.ProjectID + ":" + hex.EncodeToString(sum[:16])
	if h.svc.guard != nil {
		used, _ = h.svc.guard.IdempotencyKeyUsed(r.Context(), key) // without Redis the queue still decides
	}
	return key, used, true
}

func writeDeduplicated(w http.ResponseWriter) {
	httpserver.WriteJSON(w, http.StatusAccepted, map[string]any{
		"accepted":     0,
		"deduplicated": true,
	})
}

func (h *Handler) readDecompressedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	decReader, err := ingestion.DecompressReader(r.Body, r.Header.Get("Content-Encoding"), MaxCompressedBodyBytes, MaxDecompressedBodyBytes)
	if err != nil {
		h.writeDecompressError(w, r, err)
		return nil, false
	}
	defer func() { _ = decReader.Close() }()

	raw, err := io.ReadAll(decReader)
	if err != nil {
		h.writeDecompressError(w, r, err)
		return nil, false
	}
	return raw, true
}

func (h *Handler) writeDecompressError(w http.ResponseWriter, r *http.Request, err error) {
	h.svc.obs.IncRejected("invalid_payload", 1)
	switch {
	case errors.Is(err, ingestion.ErrPayloadTooLarge):
		httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request payload exceeds maximum compressed or decompressed size.")
	case errors.Is(err, ingestion.ErrUnsupportedEncoding):
		httpserver.WriteError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_ENCODING", "Unsupported Content-Encoding header.")
	default:
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed or corrupted request body.")
	}
}

func (h *Handler) recordValidationReject(err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		switch {
		case ve.Label != "" || strings.Contains(ve.Reason, "label"):
			h.svc.obs.IncRejected("forbidden_label", 1)
		case strings.Contains(ve.Reason, "occurred_at"):
			h.svc.obs.IncRejected("invalid_timestamp", 1)
		case strings.Contains(ve.Reason, "value"):
			h.svc.obs.IncRejected("invalid_value", 1)
		default:
			h.svc.obs.IncRejected("invalid_payload", 1)
		}
		return
	}
	h.svc.obs.IncRejected("invalid_payload", 1)
}

// QueryMetrics implements GET /api/v1/metrics/query (OpenAPI ServerInterface).
func (h *Handler) QueryMetrics(w http.ResponseWriter, r *http.Request, params api.QueryMetricsParams) {
	tid, principal, projID, ok := h.resolveReadContext(w, r, uuidPtrStr(params.OrganizationId), uuidPtrStr(params.ProjectId))
	if !ok {
		return
	}
	step, ok := parseStepParam(w, r, params.Step)
	if !ok {
		return
	}
	labels, ok := parseLabelsQueryParam(w, r, r.URL.Query()["label"])
	if !ok {
		return
	}
	req := QueryRequest{
		ProjectID: projID,
		Name:      params.Name,
		From:      params.From,
		To:        params.To,
		Step:      step,
		Labels:    labels,
	}
	if params.EnvironmentId != nil {
		req.EnvironmentID = params.EnvironmentId.String()
	}
	if params.Aggregation != nil {
		req.Aggregation = string(*params.Aggregation)
	}

	resp, err := h.svc.QueryMetrics(r.Context(), tid, principal, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}

	apiSeries := make([]api.MetricSeriesResponse, 0, len(resp.Series))
	for _, s := range resp.Series {
		pts := make([]api.MetricDataPoint, 0, len(s.Points))
		for _, p := range s.Points {
			pts = append(pts, api.MetricDataPoint{
				Timestamp: p.Timestamp,
				Value:     p.Value,
				Count:     p.Count,
			})
		}
		lbls := s.Labels
		if lbls == nil {
			lbls = map[string]string{}
		}
		apiSeries = append(apiSeries, api.MetricSeriesResponse{
			Name:   s.Name,
			Type:   s.Type,
			Labels: lbls,
			Points: pts,
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, api.MetricQueryResponse{
		Name:        resp.Name,
		Aggregation: resp.Aggregation,
		StepSeconds: resp.StepSeconds,
		From:        resp.From,
		To:          resp.To,
		Series:      apiSeries,
	})
}

// GetMetricHistory implements GET /api/v1/metrics/history (OpenAPI ServerInterface).
func (h *Handler) GetMetricHistory(w http.ResponseWriter, r *http.Request, params api.GetMetricHistoryParams) {
	tid, principal, projID, ok := h.resolveReadContext(w, r, uuidPtrStr(params.OrganizationId), uuidPtrStr(params.ProjectId))
	if !ok {
		return
	}
	labels, ok := parseLabelsQueryParam(w, r, r.URL.Query()["label"])
	if !ok {
		return
	}
	req := HistoryRequest{
		ProjectID: projID,
		Name:      params.Name,
		From:      params.From,
		To:        params.To,
		Labels:    labels,
	}
	if params.EnvironmentId != nil {
		req.EnvironmentID = params.EnvironmentId.String()
	}
	if params.Limit != nil {
		req.Limit = *params.Limit
	}

	pts, err := h.svc.MetricHistory(r.Context(), tid, principal, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.MetricHistoryPoint, 0, len(pts))
	for _, p := range pts {
		lbls := p.Labels
		if lbls == nil {
			lbls = map[string]string{}
		}
		items = append(items, api.MetricHistoryPoint{
			Time:   p.Time,
			Value:  p.Value,
			Type:   p.Type,
			Unit:   p.Unit,
			Labels: lbls,
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, api.MetricHistoryResponse{Items: items})
}

// ListMetricNames implements GET /api/v1/metrics/names (OpenAPI ServerInterface).
func (h *Handler) ListMetricNames(w http.ResponseWriter, r *http.Request, params api.ListMetricNamesParams) {
	tid, principal, projID, ok := h.resolveReadContext(w, r, uuidPtrStr(params.OrganizationId), uuidPtrStr(params.ProjectId))
	if !ok {
		return
	}
	var envID, prefix string
	limit := 100
	if params.EnvironmentId != nil {
		envID = params.EnvironmentId.String()
	}
	if params.Prefix != nil {
		prefix = *params.Prefix
	}
	if params.Limit != nil {
		limit = *params.Limit
	}
	names, err := h.svc.ListMetricNames(r.Context(), tid, principal, projID, envID, prefix, limit)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.MetricNameItem, 0, len(names))
	for _, n := range names {
		items = append(items, api.MetricNameItem{
			Name: n.Name,
			Type: n.Type,
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, api.MetricNamesResponse{Items: items})
}

// ListTelemetryEvents implements GET /api/v1/events (OpenAPI ServerInterface).
func (h *Handler) ListTelemetryEvents(w http.ResponseWriter, r *http.Request, params api.ListTelemetryEventsParams) {
	tid, principal, projID, ok := h.resolveReadContext(w, r, uuidPtrStr(params.OrganizationId), uuidPtrStr(params.ProjectId))
	if !ok {
		return
	}
	now := h.clk.Now().UTC()
	from := now.Add(-24 * time.Hour)
	to := now
	if params.From != nil {
		from = *params.From
	}
	if params.To != nil {
		to = *params.To
	}
	limit := 50
	if params.Limit != nil {
		limit = *params.Limit
	}
	req := ListEventsRequest{
		ProjectID: projID,
		From:      from,
		To:        to,
		Limit:     limit,
	}
	if params.EnvironmentId != nil {
		req.EnvironmentID = params.EnvironmentId.String()
	}
	if params.EventType != nil {
		req.EventType = *params.EventType
	}
	if params.Severity != nil {
		req.Severity = string(*params.Severity)
	}
	if params.ServiceName != nil {
		req.ServiceName = *params.ServiceName
	}
	if params.Cursor != nil && *params.Cursor != "" {
		cur, err := httpserver.DecodeCursor(*params.Cursor)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Invalid pagination cursor.")
			return
		}
		ts := cur.CreatedAt.UTC()
		req.CursorTime = &ts
		req.CursorID = cur.ID
	}

	list, err := h.svc.ListEvents(r.Context(), tid, principal, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.TelemetryEventItem, 0, len(list))
	for _, ev := range list {
		attrs := ev.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		var envPtr *string
		if ev.EnvironmentID != "" {
			e := ev.EnvironmentID
			envPtr = &e
		}
		items = append(items, api.TelemetryEventItem{
			Id:            ev.ID,
			ProjectId:     ev.ProjectID,
			EnvironmentId: envPtr,
			EventId:       ev.EventID,
			SchemaVersion: int(ev.SchemaVersion),
			Source:        ev.Source,
			EventType:     ev.EventType,
			Severity:      ev.Severity,
			Title:         ev.Title,
			ServiceName:   ev.ServiceName,
			HostName:      ev.HostName,
			TraceId:       ev.TraceID,
			SpanId:        ev.SpanID,
			OccurredAt:    ev.OccurredAt,
			ReceivedAt:    ev.ReceivedAt,
			Attributes:    attrs,
		})
	}
	var nextCursor *string
	if len(list) == limit && len(list) > 0 {
		last := list[len(list)-1]
		c := httpserver.EncodeCursor(httpserver.Cursor{CreatedAt: last.ReceivedAt, ID: last.ID})
		nextCursor = &c
	}
	httpserver.WriteJSON(w, http.StatusOK, api.TelemetryEventListResponse{
		Items:      items,
		NextCursor: nextCursor,
	})
}

func uuidPtrStr(u *openapi_types.UUID) *string {
	if u == nil {
		return nil
	}
	s := u.String()
	return &s
}

func (h *Handler) resolveReadContext(w http.ResponseWriter, r *http.Request, orgParam, projParam *string) (database.TenantID, ReadPrincipal, string, bool) {
	if cred, ok := credentials.CredentialFromContext(r.Context()); ok {
		if orgParam != nil && strings.TrimSpace(*orgParam) != "" && strings.TrimSpace(*orgParam) != cred.OrganizationID {
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organization not found.")
			return database.TenantID{}, ReadPrincipal{}, "", false
		}
		if projParam != nil && strings.TrimSpace(*projParam) != "" && strings.TrimSpace(*projParam) != cred.ProjectID {
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found.")
			return database.TenantID{}, ReadPrincipal{}, "", false
		}
		tid, err := database.ParseTenantID(cred.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusUnauthorized, "INVALID_API_KEY", "Invalid credential organization.")
			return database.TenantID{}, ReadPrincipal{}, "", false
		}
		return tid, ReadPrincipal{
			CredentialOrgID:     cred.OrganizationID,
			CredentialProjectID: cred.ProjectID,
			CredentialEnvID:     cred.EnvironmentID,
		}, cred.ProjectID, true
	}

	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return database.TenantID{}, ReadPrincipal{}, "", false
	}
	orgID := ""
	if orgParam != nil {
		orgID = strings.TrimSpace(*orgParam)
	}
	projID := ""
	if projParam != nil {
		projID = strings.TrimSpace(*projParam)
	}
	if orgID == "" || projID == "" {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "organization_id and project_id are required.")
		return database.TenantID{}, ReadPrincipal{}, "", false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization_id.")
		return database.TenantID{}, ReadPrincipal{}, "", false
	}
	return tid, ReadPrincipal{Actor: &actor}, projID, true
}

func parseStepParam(w http.ResponseWriter, r *http.Request, raw *string) (time.Duration, bool) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return 0, true
	}
	v := strings.TrimSpace(*raw)
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "step must be positive.")
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid step duration (e.g. 1m, 10m, 1h).")
		return 0, false
	}
	return d, true
}

func parseLabelsQueryParam(w http.ResponseWriter, r *http.Request, raw []string) (map[string]string, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	if len(raw) > MaxLabelsPerMetric {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Too many label filters.")
		return nil, false
	}
	out := make(map[string]string, len(raw))
	for _, entry := range raw {
		k, v, ok := strings.Cut(entry, ":")
		if !ok {
			k, v, ok = strings.Cut(entry, "=")
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || !labelKeyRe.MatchString(k) || len(v) > MaxLabelValueLen {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid label filter format (use key:value).")
			return nil, false
		}
		out[k] = v
	}
	return out, true
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var rle *RetryableLimitError
	if errors.As(err, &rle) {
		retrySec := max(1, int(math.Ceil(rle.RetryAfter.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		status := http.StatusTooManyRequests
		if errors.Is(rle.Err, ErrServiceUnavailable) || errors.Is(rle.Err, ErrOverloaded) {
			status = http.StatusServiceUnavailable
		}
		httpserver.WriteError(w, r, status, rle.Code, rle.Message)
		return
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", ve.Error())
		return
	}
	switch {
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request parameters.")
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Resource not found.")
	case errors.Is(err, ErrServiceUnavailable):
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Service temporarily unavailable.")
	default:
		if h.logger != nil {
			h.logger.Error("metrics handler error", "error", err)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}
