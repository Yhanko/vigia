package alerts

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// MountMetricRuleRoutes registers the metric alert rule endpoints on the
// authenticated /api/v1 chi router.
func (h *Handler) MountMetricRuleRoutes(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/projects/{projectId}/metric-alert-rules", h.handleListMetricRules)
	v1.Post("/organizations/{orgId}/projects/{projectId}/metric-alert-rules", h.handleCreateMetricRule)
	v1.Get("/organizations/{orgId}/metric-alert-rules/{ruleId}", h.handleGetMetricRule)
	v1.Patch("/organizations/{orgId}/metric-alert-rules/{ruleId}", h.handleUpdateMetricRule)
	v1.Delete("/organizations/{orgId}/metric-alert-rules/{ruleId}", h.handleDeleteMetricRule)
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

func (h *Handler) handleListMetricRules(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	rules, err := h.svc.ListMetricRules(r.Context(), tid, actor, chi.URLParam(r, "projectId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (h *Handler) handleGetMetricRule(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	rule, err := h.svc.GetMetricRule(r.Context(), tid, actor, chi.URLParam(r, "ruleId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, rule)
}

func (h *Handler) handleUpdateMetricRule(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	var req UpdateMetricRuleInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	rule, err := h.svc.UpdateMetricRule(r.Context(), tid, actor, chi.URLParam(r, "ruleId"), req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, rule)
}

func (h *Handler) handleDeleteMetricRule(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.metricRuleActorAndTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteMetricRule(r.Context(), tid, actor, chi.URLParam(r, "ruleId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	return h.actorAndTenant(w, r, chi.URLParam(r, "orgId"))
}
