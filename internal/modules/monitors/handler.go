package monitors

import (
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

const defaultResults = 100

// Handler implements the monitor endpoints of the API.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler returns a Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) *Handler {
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}
}

// ListProjectMonitors handles GET …/projects/{projectId}/monitors.
func (h *Handler) ListProjectMonitors(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	list, err := h.svc.List(r.Context(), tenant, actor, projectId)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	items := make([]api.MonitorResponse, len(list))
	for i, m := range list {
		items[i] = toResponse(m)
	}
	httpserver.WriteJSON(w, http.StatusOK, api.MonitorListResponse{Items: items})
}

// CreateProjectMonitor handles POST …/projects/{projectId}/monitors.
func (h *Handler) CreateProjectMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, _ api.CreateProjectMonitorParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	var req api.CreateMonitorRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	in := DefaultSettings()
	in.Name, in.URL = req.Name, req.Url
	apply(&in, api.UpdateMonitorRequest{
		EnvironmentId: req.EnvironmentId, Method: (*api.UpdateMonitorRequestMethod)(req.Method), IntervalSeconds: req.IntervalSeconds,
		TimeoutMs: req.TimeoutMs, Retries: req.Retries, ExpectedStatuses: req.ExpectedStatuses, ExpectedContent: req.ExpectedContent,
		FollowRedirects: req.FollowRedirects, FailureThreshold: req.FailureThreshold, RecoveryThreshold: req.RecoveryThreshold,
		Severity: (*api.UpdateMonitorRequestSeverity)(req.Severity), Enabled: req.Enabled,
	})
	m, err := h.svc.Create(r.Context(), tenant, actor, projectId, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, toResponse(m))
}

// GetMonitor handles GET …/monitors/{monitorId}.
func (h *Handler) GetMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	m, err := h.svc.Get(r.Context(), tenant, actor, monitorId)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toResponse(m))
}

// UpdateMonitor handles PATCH …/monitors/{monitorId}.
func (h *Handler) UpdateMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, _ api.UpdateMonitorParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	var req api.UpdateMonitorRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	m, err := h.svc.Update(r.Context(), tenant, actor, monitorId, func(s *Settings) { apply(s, req) })
	if err != nil {
		h.fail(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toResponse(m))
}

// DeleteMonitor handles DELETE …/monitors/{monitorId}.
func (h *Handler) DeleteMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, _ api.DeleteMonitorParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), tenant, actor, monitorId); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// TestMonitor handles POST …/monitors/{monitorId}/test.
func (h *Handler) TestMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, _ api.TestMonitorParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	at, err := h.svc.Test(r.Context(), tenant, actor, monitorId)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusAccepted, api.TestMonitorResponse{CheckedAt: at})
}

// ListMonitorResults handles GET …/monitors/{monitorId}/results.
func (h *Handler) ListMonitorResults(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.ListMonitorResultsParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	limit := int32(defaultResults)
	if p.Limit != nil {
		limit = clamp(*p.Limit)
	}
	list, more, err := h.svc.Results(r.Context(), tenant, actor, monitorId, p.From, p.To, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.MonitorResultListResponse{Items: make([]api.MonitorResultResponse, len(list)), HasMore: more}
	for i, res := range list {
		resp.Items[i] = api.MonitorResultResponse{
			CheckedAt: res.CheckedAt.Time.UTC(), Status: api.MonitorResultResponseStatus(res.Status), HttpStatus: widen(res.HttpStatus),
			LatencyMs: int(res.LatencyMs), ErrorCode: res.ErrorCode, Attempts: int(res.Attempts),
			Maintenance: res.Maintenance, Manual: res.Manual,
		}
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
}

// GetMonitorUptime handles GET …/monitors/{monitorId}/uptime.
func (h *Handler) GetMonitorUptime(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.GetMonitorUptimeParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	timezone := ""
	if p.Timezone != nil {
		timezone = *p.Timezone
	}
	u, err := h.svc.Uptime(r.Context(), tenant, actor, monitorId, p.From, p.To, timezone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	resp := api.MonitorUptimeResponse{
		From: p.From, To: p.To, Timezone: u.Timezone, Checks: u.Checks, UpChecks: u.UpChecks,
		UptimePercent: percent(u.UpChecks, u.Checks), Days: make([]api.MonitorUptimeDay, len(u.Days)),
	}
	for i, d := range u.Days {
		resp.Days[i] = api.MonitorUptimeDay{
			Start: d.Day.Time.UTC(), Checks: int(d.Checks), UpChecks: int(d.UpChecks),
			UptimePercent: percent(int(d.UpChecks), int(d.Checks)), AvgLatencyMs: d.AvgLatencyMs,
		}
	}
	httpserver.WriteJSON(w, http.StatusOK, resp)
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
	case errors.Is(err, ErrMFARequired):
		httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "Multi-factor authentication setup is required for privileged roles.")
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to perform this action.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	case errors.Is(err, ErrQuotaExceeded):
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Organization monitor limit reached for your plan.")
	default:
		h.logger.ErrorContext(r.Context(), "monitors handler internal error",
			"request_id", httpserver.RequestIDFromContext(r.Context()), "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

// apply copies the fields present in req.
func apply(s *Settings, req api.UpdateMonitorRequest) {
	set(&s.EnvironmentID, req.EnvironmentId)
	set(&s.Name, req.Name)
	set(&s.URL, req.Url)
	set(&s.ExpectedContent, req.ExpectedContent)
	set(&s.FollowRedirects, req.FollowRedirects)
	set(&s.Enabled, req.Enabled)
	if req.Method != nil {
		s.Method = string(*req.Method)
	}
	if req.Severity != nil {
		s.Severity = string(*req.Severity)
	}
	for dst, src := range map[*int32]*int{
		&s.IntervalSeconds: req.IntervalSeconds, &s.TimeoutMS: req.TimeoutMs, &s.Retries: req.Retries,
		&s.FailureThreshold: req.FailureThreshold, &s.RecoveryThreshold: req.RecoveryThreshold,
	} {
		if src != nil {
			*dst = clamp(*src)
		}
	}
	if req.ExpectedStatuses != nil {
		s.ExpectedStatuses = make([]int32, len(*req.ExpectedStatuses))
		for i, c := range *req.ExpectedStatuses {
			s.ExpectedStatuses[i] = clamp(c)
		}
	}
}

func set[T any](dst, src *T) {
	if src != nil {
		*dst = *src
	}
}

// clamp keeps a number from the request inside int32 without wrapping; the
// real limits are checked by Settings.validate.
func clamp(v int) int32 { return int32(max(-1, min(v, 1_000_000))) } //nolint:gosec // bounded here

func widen(v *int32) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}

func percent(up, checks int) *float64 {
	if checks == 0 {
		return nil
	}
	v := 100 * float64(up) / float64(checks)
	return &v
}

func toResponse(m sqlcgen.Monitor) api.MonitorResponse {
	resp := api.MonitorResponse{
		Id: m.ID.String(), ProjectId: m.ProjectID.String(), Name: m.Name, Url: m.Url, Method: api.MonitorResponseMethod(m.Method),
		IntervalSeconds: int(m.IntervalSeconds), TimeoutMs: int(m.TimeoutMs), Retries: int(m.Retries),
		ExpectedStatuses: make([]int, len(m.ExpectedStatuses)), ExpectedContent: m.ExpectedContent, FollowRedirects: m.FollowRedirects,
		FailureThreshold: int(m.FailureThreshold), RecoveryThreshold: int(m.RecoveryThreshold),
		Severity: api.MonitorResponseSeverity(m.Severity), Enabled: m.Enabled, State: api.MonitorResponseState(m.State),
		StateChangedAt: optionalTime(m.StateChangedAt), LastCheckedAt: optionalTime(m.LastCheckedAt),
		CreatedAt: m.CreatedAt.Time.UTC(), UpdatedAt: m.UpdatedAt.Time.UTC(),
	}
	for i, c := range m.ExpectedStatuses {
		resp.ExpectedStatuses[i] = int(c)
	}
	if m.EnvironmentID.Valid {
		env := m.EnvironmentID.String()
		resp.EnvironmentId = &env
	}
	return resp
}

func optionalTime(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}
