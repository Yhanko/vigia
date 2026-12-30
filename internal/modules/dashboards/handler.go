package dashboards

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// Handler implements the dashboard endpoints of the API.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler returns a Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) *Handler {
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}
}

// ListDashboards handles GET …/dashboards.
func (h *Handler) ListDashboards(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	list, err := h.svc.List(r.Context(), tenant, actor)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	items := make([]api.DashboardResponse, 0, len(list))
	for _, d := range list {
		item, err := toResponse(d)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		items = append(items, item)
	}
	httpserver.WriteJSON(w, http.StatusOK, api.DashboardListResponse{Items: items})
}

// CreateDashboard handles POST …/dashboards.
func (h *Handler) CreateDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, _ api.CreateDashboardParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	var req struct {
		Name      string          `json:"name"`
		ProjectID string          `json:"projectId"`
		Config    json.RawMessage `json:"config"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	d, err := h.svc.Create(r.Context(), tenant, actor, req.ProjectID, req.Name, req.Config)
	h.write(w, r, http.StatusCreated, d, err)
}

// GetDashboard handles GET …/dashboards/{dashboardId}.
func (h *Handler) GetDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	d, err := h.svc.Get(r.Context(), tenant, actor, dashboardId)
	h.write(w, r, http.StatusOK, d, err)
}

// UpdateDashboard handles PUT …/dashboards/{dashboardId}.
func (h *Handler) UpdateDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath, _ api.UpdateDashboardParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	var req struct {
		Name     string          `json:"name"`
		Revision int             `json:"revision"`
		Config   json.RawMessage `json:"config"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	d, err := h.svc.Update(r.Context(), tenant, actor, dashboardId, req.Revision, req.Name, req.Config)
	h.write(w, r, http.StatusOK, d, err)
}

// DeleteDashboard handles DELETE …/dashboards/{dashboardId}.
func (h *Handler) DeleteDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath, _ api.DeleteDashboardParams) {
	actor, tenant, ok := h.caller(w, r, orgId)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), tenant, actor, dashboardId); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) write(w http.ResponseWriter, r *http.Request, status int, d sqlcgen.Dashboard, err error) {
	var resp api.DashboardResponse
	if err == nil {
		resp, err = toResponse(d)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	httpserver.WriteJSON(w, status, resp)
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
	case errors.Is(err, ErrStale):
		httpserver.WriteError(w, r, http.StatusConflict, "RESOURCE_CONFLICT", "The dashboard was changed by someone else. Reload it and try again.")
	case errors.Is(err, ErrQuotaExceeded):
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Organization dashboard limit reached.")
	default:
		h.logger.ErrorContext(r.Context(), "dashboards handler internal error",
			"request_id", httpserver.RequestIDFromContext(r.Context()), "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

func toResponse(d sqlcgen.Dashboard) (api.DashboardResponse, error) {
	resp := api.DashboardResponse{
		Id: d.ID.String(), Name: d.Name, Revision: int(d.Revision),
		CreatedAt: d.CreatedAt.Time.UTC(), UpdatedAt: d.UpdatedAt.Time.UTC(),
	}
	if d.ProjectID.Valid {
		project := d.ProjectID.String()
		resp.ProjectId = &project
	}
	return resp, json.Unmarshal(d.Config, &resp.Config)
}
