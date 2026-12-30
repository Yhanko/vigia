package incidents

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// Handler serves REST endpoints for incidents, silences, and maintenance windows.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler constructs an incidents HTTP Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("incidents handler: service is required")
	}
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}, nil
}

// Mount registers incident, silence, and maintenance-window routes on a
// session+CSRF-authenticated /api/v1 chi router.
func (h *Handler) Mount(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/incidents", h.handleListIncidents)
	v1.Get("/organizations/{orgId}/incidents/{incidentId}", h.handleGetIncident)
	v1.Get("/organizations/{orgId}/incidents/{incidentId}/events", h.handleListIncidentEvents)
	v1.Post("/organizations/{orgId}/incidents/{incidentId}/acknowledge", h.handleAcknowledge)
	v1.Post("/organizations/{orgId}/incidents/{incidentId}/resolve", h.handleResolve)
	v1.Post("/organizations/{orgId}/incidents/{incidentId}/assign", h.handleAssign)
	v1.Post("/organizations/{orgId}/incidents/{incidentId}/notes", h.handleAddNote)
	v1.Post("/organizations/{orgId}/incidents/{incidentId}/link-issue", h.handleLinkIssue)

	v1.Get("/organizations/{orgId}/silences", h.handleListSilences)
	v1.Post("/organizations/{orgId}/silences", h.handleCreateSilence)
	v1.Delete("/organizations/{orgId}/silences/{silenceId}", h.handleCancelSilence)

	v1.Get("/organizations/{orgId}/maintenance-windows", h.handleListMaintenanceWindows)
	v1.Post("/organizations/{orgId}/maintenance-windows", h.handleCreateMaintenanceWindow)
	v1.Delete("/organizations/{orgId}/maintenance-windows/{windowId}", h.handleCancelMaintenanceWindow)
}

func (h *Handler) actorAndTenant(w http.ResponseWriter, r *http.Request) (organizations.Actor, database.TenantID, bool) {
	active, ok := identity.ActiveSessionFromContext(r.Context())
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	tid, err := database.ParseTenantID(chi.URLParam(r, "orgId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization ID.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	ipStr := httpserver.ClientIP(r, h.trustedProxies)
	uaStr := r.UserAgent()
	return organizations.Actor{
		UserID:     active.UserID,
		Email:      active.UserEmail,
		MFAEnabled: active.UserMFAEnabled,
		LastAuthAt: active.LastAuthAt,
		RequestID:  httpserver.RequestIDFromContext(r.Context()),
		IPPrefix:   &ipStr,
		UserAgent:  &uaStr,
	}, tid, true
}

func (h *Handler) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	items, err := h.svc.ListIncidents(r.Context(), tid, actor, q.Get("project_id"), q.Get("status"), q.Get("severity"), limit)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	inc, err := h.svc.GetIncident(r.Context(), tid, actor, chi.URLParam(r, "incidentId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) handleListIncidentEvents(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	events, err := h.svc.ListIncidentEvents(r.Context(), tid, actor, chi.URLParam(r, "incidentId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": events})
}

func (h *Handler) handleAcknowledge(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	inc, err := h.svc.Acknowledge(r.Context(), tid, actor, chi.URLParam(r, "incidentId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) handleResolve(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	inc, err := h.svc.Resolve(r.Context(), tid, actor, chi.URLParam(r, "incidentId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) handleAssign(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		AssignedTo string `json:"assigned_to"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	inc, err := h.svc.Assign(r.Context(), tid, actor, chi.URLParam(r, "incidentId"), req.AssignedTo)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) handleAddNote(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	ev, err := h.svc.AddNote(r.Context(), tid, actor, chi.URLParam(r, "incidentId"), req.Body)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, ev)
}

func (h *Handler) handleLinkIssue(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		IssueID string `json:"issue_id"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	inc, err := h.svc.LinkIssue(r.Context(), tid, actor, chi.URLParam(r, "incidentId"), req.IssueID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, inc)
}

func (h *Handler) handleListSilences(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListSilences(r.Context(), tid, actor)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleCreateSilence(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		ProjectID     *string           `json:"project_id"`
		EnvironmentID *string           `json:"environment_id"`
		AlertRuleID   *string           `json:"alert_rule_id"`
		MatchLabels   map[string]string `json:"match_labels"`
		Reason        string            `json:"reason"`
		StartsAt      time.Time         `json:"starts_at"`
		EndsAt        time.Time         `json:"ends_at"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	sl, err := h.svc.CreateSilence(r.Context(), tid, actor, req.ProjectID, req.EnvironmentID, req.AlertRuleID, req.MatchLabels, req.Reason, req.StartsAt, req.EndsAt)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, sl)
}

func (h *Handler) handleCancelSilence(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.CancelSilence(r.Context(), tid, actor, chi.URLParam(r, "silenceId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleListMaintenanceWindows(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListMaintenanceWindows(r.Context(), tid, actor)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleCreateMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		ProjectID     *string   `json:"project_id"`
		EnvironmentID *string   `json:"environment_id"`
		Title         string    `json:"title"`
		Description   string    `json:"description"`
		StartsAt      time.Time `json:"starts_at"`
		EndsAt        time.Time `json:"ends_at"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	mw, err := h.svc.CreateMaintenanceWindow(r.Context(), tid, actor, req.ProjectID, req.EnvironmentID, req.Title, req.Description, req.StartsAt, req.EndsAt)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, mw)
}

func (h *Handler) handleCancelMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.CancelMaintenanceWindow(r.Context(), tid, actor, chi.URLParam(r, "windowId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrInvalidState):
		httpserver.WriteError(w, r, http.StatusConflict, "INVALID_STATE", err.Error())
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Resource not found.")
	default:
		if h.logger != nil {
			h.logger.Error("incidents handler error", "error", err)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}
