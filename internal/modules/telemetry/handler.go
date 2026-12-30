package telemetry

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

const defaultPage = 50

// Handler implements the read endpoints of logs and traces.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler returns a Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) *Handler {
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}
}

// SearchProjectLogs handles GET …/projects/{projectId}/logs.
func (h *Handler) SearchProjectLogs(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.SearchProjectLogsParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	after, ok := position(w, r, p.Cursor)
	if !ok {
		return
	}
	limit := page(p.Limit)
	f := LogFilter{
		Period: Period{p.From, p.To}, Service: p.Service, EnvironmentID: p.EnvironmentId,
		Text: p.Q, AttributeKey: p.AttributeKey, AttributeValue: p.AttributeValue, After: after, Limit: limit,
	}
	if p.MinSeverity != nil {
		for _, s := range severityNames {
			if s.name == string(*p.MinSeverity) {
				f.MinSeverity = &s.from
			}
		}
		if f.MinSeverity == nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "minSeverity is not valid.")
			return
		}
	}
	if p.TraceId != nil {
		if f.TraceID, ok = traceID(w, r, *p.TraceId); !ok {
			return
		}
	}
	rows, err := h.svc.SearchLogs(r.Context(), tenant, actor, projectId, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.LogListResponse{Items: make([]api.LogResponse, 0, len(rows))}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		resp.NextCursor = cursor(last.Time.Time, last.ID)
	}
	for _, l := range rows {
		resp.Items = append(resp.Items, api.LogResponse{
			Id: l.ID.String(), Time: l.Time.Time.UTC(), ReceivedAt: l.ReceivedAt.Time.UTC(),
			Severity: int(l.Severity), Level: api.LogResponseLevel(levelOf(l.Severity)), Service: l.Service,
			EnvironmentId: optionalUUID(l.EnvironmentID), Body: l.Body, TraceId: optionalHex(l.TraceID), SpanId: optionalHex(l.SpanID),
			Attributes: object(l.Attributes), Resource: object(l.Resource), DroppedAttributes: int(l.DroppedAttributes),
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
}

// ListProjectTraces handles GET …/projects/{projectId}/traces.
func (h *Handler) ListProjectTraces(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.ListProjectTracesParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	after, ok := position(w, r, p.Cursor)
	if !ok {
		return
	}
	limit := page(p.Limit)
	f := TraceFilter{Period: Period{p.From, p.To}, Service: p.Service, EnvironmentID: p.EnvironmentId, After: after, Limit: limit}
	if p.Status != nil {
		failed := *p.Status == api.ListTracesStatusError
		if !failed && *p.Status != api.ListTracesStatusOk {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "status must be ok or error.")
			return
		}
		f.Failed = &failed
	}
	if p.MinDurationMs != nil {
		d := time.Duration(min(max(*p.MinDurationMs, 0), 86_400_000)) * time.Millisecond
		f.MinDuration = &d
	}
	rows, err := h.svc.ListTraces(r.Context(), tenant, actor, projectId, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.TraceListResponse{Items: make([]api.TraceSummaryResponse, 0, len(rows))}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		// The shared cursor carries a UUID: the span id takes its first 8 bytes.
		id := pgtype.UUID{Valid: true}
		copy(id.Bytes[:], last.SpanID)
		resp.NextCursor = cursor(last.Time.Time, id)
	}
	for _, s := range rows {
		resp.Items = append(resp.Items, api.TraceSummaryResponse{
			TraceId: hex.EncodeToString(s.TraceID), RootSpanId: hex.EncodeToString(s.SpanID), Time: s.Time.Time.UTC(),
			Service: s.Service, EnvironmentId: optionalUUID(s.EnvironmentID), Name: s.Name,
			Kind: spanKind(s.Kind), Status: spanStatus(s.Status), DurationUs: s.DurationUs,
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
}

// GetOrganizationTrace handles GET …/traces/{traceId}.
func (h *Handler) GetOrganizationTrace(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, traceId api.TraceIDPath) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	id, ok := traceID(w, r, traceId)
	if !ok {
		return
	}
	t, err := h.svc.GetTrace(r.Context(), tenant, actor, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.TraceResponse{
		TraceId: hex.EncodeToString(id), Truncated: t.Truncated, Partial: isPartial(t.Spans),
		Spans: make([]api.SpanResponse, 0, len(t.Spans)), Errors: make([]api.TraceErrorResponse, 0, len(t.Errors)),
	}
	for _, s := range t.Spans {
		events := []api.SpanEventResponse{}
		if err := json.Unmarshal(s.Events, &events); err != nil {
			h.fail(w, r, err)
			return
		}
		resp.Spans = append(resp.Spans, api.SpanResponse{
			SpanId: hex.EncodeToString(s.SpanID), ParentSpanId: optionalHex(s.ParentSpanID), ProjectId: s.ProjectID.String(),
			EnvironmentId: optionalUUID(s.EnvironmentID), Time: s.Time.Time.UTC(), Service: s.Service, Name: s.Name,
			Kind: spanKind(s.Kind), Status: spanStatus(s.Status), DurationUs: s.DurationUs,
			Attributes: object(s.Attributes), Resource: object(s.Resource), Events: events, DroppedAttributes: int(s.DroppedAttributes),
		})
	}
	for _, e := range t.Errors {
		resp.Errors = append(resp.Errors, api.TraceErrorResponse{
			ProjectId: e.ProjectID.String(), IssueId: e.IssueID.String(), EventId: e.EventID,
			Title: e.Title, Level: e.Level, ReceivedAt: e.ReceivedAt.Time.UTC(),
		})
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
}

// GetProjectServiceMap handles GET …/projects/{projectId}/service-map.
func (h *Handler) GetProjectServiceMap(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.GetProjectServiceMapParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	m, err := h.svc.ServiceMap(r.Context(), tenant, actor, projectId, Period{p.From, p.To})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.ServiceMapResponse{
		Nodes: make([]api.ServiceMapNode, 0, len(m.Nodes)), Edges: make([]api.ServiceMapEdge, 0, len(m.Edges)), Truncated: m.Truncated,
	}
	for _, n := range m.Nodes {
		resp.Nodes = append(resp.Nodes, api.ServiceMapNode{Service: n.Service, Spans: n.Spans, Errors: n.Errors, P95Us: n.P95Us})
	}
	for _, e := range m.Edges {
		resp.Edges = append(resp.Edges, api.ServiceMapEdge{Source: e.Source, Target: e.Target, Calls: e.Calls, Errors: e.Errors, P95Us: e.P95Us})
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
}

// isPartial tells whether spans are missing: no root, or a parent nobody sent.
func isPartial(spans []sqlcgen.GetTraceSpansRow) bool {
	known := make(map[string]bool, len(spans))
	for _, s := range spans {
		known[string(s.SpanID)] = true
	}
	root := false
	for _, s := range spans {
		if len(s.ParentSpanID) == 0 {
			root = true
		} else if !known[string(s.ParentSpanID)] {
			return true
		}
	}
	return !root
}

func (h *Handler) caller(w http.ResponseWriter, r *http.Request, orgID string) (organizations.Actor, database.TenantID, bool) {
	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return actor, database.TenantID{}, false
	}
	tenant, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization ID.")
		return actor, tenant, false
	}
	return actor, tenant, true
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrInvalidPeriod):
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_TIME_RANGE", err.Error())
	case errors.Is(err, ErrMFARequired):
		httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "Multi-factor authentication setup is required for privileged roles.")
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to perform this action.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	case errors.Is(err, ErrTooExpensive):
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "QUERY_TOO_EXPENSIVE", "The search took too long. Use a shorter period or more filters.")
	case errors.Is(err, ErrTooManySearches):
		w.Header().Set("Retry-After", "1")
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many searches at the same time in this organization.")
	default:
		h.logger.ErrorContext(r.Context(), "telemetry handler internal error",
			"request_id", httpserver.RequestIDFromContext(r.Context()), "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

func position(w http.ResponseWriter, r *http.Request, raw *string) (*Position, bool) {
	if raw == nil {
		return nil, true
	}
	c, err := httpserver.DecodeCursor(*raw)
	var id pgtype.UUID
	if err != nil || id.Scan(c.ID) != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "The pagination cursor is not valid.")
		return nil, false
	}
	return &Position{Time: c.CreatedAt, ID: id}, true
}

func cursor(at time.Time, id pgtype.UUID) *string {
	c := httpserver.EncodeCursor(httpserver.Cursor{CreatedAt: at, ID: id.String()})
	return &c
}

func traceID(w http.ResponseWriter, r *http.Request, raw string) ([]byte, bool) {
	id := hexID(raw)
	if !validID(id, 16) {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "traceId must have 32 hexadecimal characters.")
		return nil, false
	}
	return id, true
}

func page(limit *int) int {
	if limit == nil {
		return defaultPage
	}
	return min(max(*limit, 1), maxPage)
}

func object(raw []byte) map[string]any {
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out) // jsonb object, written by this package
	return out
}

func optionalHex(id []byte) *string {
	if len(id) == 0 {
		return nil
	}
	s := hex.EncodeToString(id)
	return &s
}

func optionalUUID(id pgtype.UUID) *string {
	if !id.Valid {
		return nil
	}
	s := id.String()
	return &s
}

func spanKind(k int16) api.SpanKind {
	kinds := []api.SpanKind{
		api.SpanKindUnspecified, api.SpanKindInternal, api.SpanKindServer,
		api.SpanKindClient, api.SpanKindProducer, api.SpanKindConsumer,
	}
	return kinds[min(max(int(k), 0), len(kinds)-1)]
}

func spanStatus(s int16) api.SpanStatus {
	switch s {
	case 1:
		return api.SpanStatusOk
	case 2:
		return api.SpanStatusError
	default:
		return api.SpanStatusUnset
	}
}
