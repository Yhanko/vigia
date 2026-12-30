package alerts

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// checkSilenceOrMaintenanceTx checks whether an active maintenance window or
// silence suppresses notifications for (orgID, projectID, ruleID) at instant `now`.
// Used by Phase 2 error alerts (TASKS Fase 4: "aplicáveis também aos alertas de erro da Fase 2").
func checkSilenceOrMaintenanceTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, projectID, ruleID pgtype.UUID,
	now time.Time,
) (string, error) {
	var inMaint bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM maintenance_windows mw
			WHERE mw.organization_id = $1
			  AND mw.cancelled_at IS NULL
			  AND mw.starts_at <= $2
			  AND mw.ends_at > $2
			  AND (mw.project_id IS NULL OR mw.project_id = $3)
		)
	`, orgID, now.UTC(), projectID).Scan(&inMaint); err != nil {
		return "", err
	}
	if inMaint {
		return SuppressionMaintenance, nil
	}

	var silenced bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM silences sl
			WHERE sl.organization_id = $1
			  AND sl.cancelled_at IS NULL
			  AND sl.starts_at <= $2
			  AND sl.ends_at > $2
			  AND (sl.project_id IS NULL OR sl.project_id = $3)
			  AND (sl.alert_rule_id IS NULL OR sl.alert_rule_id = $4)
			  AND sl.match_labels = '{}'::jsonb
		)
	`, orgID, now.UTC(), projectID, ruleID).Scan(&silenced); err != nil {
		return "", err
	}
	if silenced {
		return SuppressionSilenced, nil
	}
	return "", nil
}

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
