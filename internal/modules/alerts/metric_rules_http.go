package alerts

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// MountMetricRuleRoutes registers Phase 4 metric alert rule creation and
// dry-run endpoints on the authenticated /api/v1 chi router.
func (h *Handler) MountMetricRuleRoutes(v1 chi.Router) {
	v1.Post("/organizations/{orgId}/projects/{projectId}/metric-alert-rules", h.handleCreateMetricRule)
	v1.Post("/organizations/{orgId}/projects/{projectId}/metric-alert-rules/dry-run", h.handleDryRunMetricRule)
}

func (h *Handler) handleCreateMetricRule(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	var req CreateMetricRuleInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.ProjectID = chi.URLParam(r, "projectId")
	rule, err := h.svc.CreateMetricRule(r.Context(), tid, actor, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, rule)
}

func (h *Handler) handleDryRunMetricRule(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	var req CreateMetricRuleInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.ProjectID = chi.URLParam(r, "projectId")
	res, err := h.svc.DryRunMetricRule(r.Context(), tid, actor, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"results": res})
}

func (h *Handler) metricRuleActorAndTenant(w http.ResponseWriter, r *http.Request) (organizations.Actor, database.TenantID, bool) {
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
