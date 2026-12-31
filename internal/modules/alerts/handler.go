package alerts

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// Handler implements /api/v1/organizations/{orgId}/projects/{projectId}/alert-rules
// and /api/v1/organizations/{orgId}/alert-rules/{ruleId}/* HTTP endpoints (TASKS 2.5).
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler constructs an alerts HTTP Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("alerts: service is required")
	}
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}, nil
}

func (h *Handler) ListProjectAlertRules(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	rules, err := h.svc.ListProjectRules(r.Context(), tid, actor, projectId)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.AlertRuleResponse, 0, len(rules))
	for _, rl := range rules {
		items = append(items, toAlertRuleResponse(rl))
	}
	httpserver.WriteJSON(w, http.StatusOK, api.AlertRuleListResponse{Items: items})
}

func (h *Handler) CreateProjectAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, _ api.CreateProjectAlertRuleParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	var req api.CreateAlertRuleRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	in := CreateRuleInput{
		ProjectID:   projectId,
		Name:        req.Name,
		RuleType:    string(req.RuleType),
		Environment: req.Environment,
		Enabled:     req.Enabled,
		TeamID:      req.TeamId,
	}
	if req.SpikeScope != nil {
		in.SpikeScope = string(*req.SpikeScope)
	}
	if req.MinLevel != nil {
		in.MinLevel = string(*req.MinLevel)
	}
	if req.Tags != nil {
		in.Tags = *req.Tags
	}
	if req.Threshold != nil {
		in.Threshold = int32(*req.Threshold) //nolint:gosec // validated >= 1
	}
	if req.WindowMinutes != nil {
		in.WindowMinutes = int32(*req.WindowMinutes) //nolint:gosec // validated 1..60
	}
	if req.CooldownMinutes != nil {
		in.CooldownMinutes = int32(*req.CooldownMinutes) //nolint:gosec // validated 5..1440
	}
	if req.DigestMinutes != nil {
		in.DigestMinutes = int32(*req.DigestMinutes) //nolint:gosec // validated 1..1440
	}

	created, err := h.svc.CreateRule(r.Context(), tid, actor, in)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, toAlertRuleResponse(created))
}

func (h *Handler) GetOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	rl, err := h.svc.GetRule(r.Context(), tid, actor, ruleId)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toAlertRuleResponse(rl))
}

func (h *Handler) UpdateOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, _ api.UpdateOrganizationAlertRuleParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	var req api.UpdateAlertRuleRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	in := UpdateRuleInput{
		Name:        req.Name,
		Environment: req.Environment,
		Enabled:     req.Enabled,
	}
	if req.TeamId != nil {
		if *req.TeamId == "" {
			in.ClearTeam = true
		} else {
			in.TeamID = req.TeamId
		}
	}
	if req.MinLevel != nil {
		ml := string(*req.MinLevel)
		in.MinLevel = &ml
	}
	if req.Tags != nil {
		in.Tags = *req.Tags
		in.HasTags = true
	}
	if req.Threshold != nil {
		v := int32(*req.Threshold) //nolint:gosec // validated >= 1
		in.Threshold = &v
	}
	if req.WindowMinutes != nil {
		v := int32(*req.WindowMinutes) //nolint:gosec // validated 1..60
		in.WindowMinutes = &v
	}
	if req.CooldownMinutes != nil {
		v := int32(*req.CooldownMinutes) //nolint:gosec // validated 5..1440
		in.CooldownMinutes = &v
	}
	if req.DigestMinutes != nil {
		v := int32(*req.DigestMinutes) //nolint:gosec // validated 1..1440
		in.DigestMinutes = &v
	}

	updated, err := h.svc.UpdateRule(r.Context(), tid, actor, ruleId, in)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toAlertRuleResponse(updated))
}

func (h *Handler) DeleteOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, _ api.DeleteOrganizationAlertRuleParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	if err := h.svc.DeleteRule(r.Context(), tid, actor, ruleId); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) TestOrganizationAlertRule(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, ruleId api.AlertRuleIDPath, _ api.TestOrganizationAlertRuleParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	sum, err := h.svc.TestRule(r.Context(), tid, actor, ruleId)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, api.TestAlertRuleResponse{
		Queued:     sum.Queued,
		Suppressed: sum.Suppressed,
	})
}

func (h *Handler) actorAndTenant(w http.ResponseWriter, r *http.Request, orgID string) (organizations.Actor, database.TenantID, bool) {
	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization ID.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	return actor, tid, true
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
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
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Project alert rule limit reached for your plan.")
	case errors.Is(err, ErrRateLimited):
		w.Header().Set("Retry-After", "3600")
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Alert rule test rate limit exceeded. Try again later.")
	default:
		if h.logger != nil {
			h.logger.Error("alerts handler internal error",
				slog.String("request_id", httpserver.RequestIDFromContext(r.Context())),
				slog.String("error", err.Error()),
			)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

func toAlertRuleResponse(r AlertRule) api.AlertRuleResponse {
	tags := r.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	return api.AlertRuleResponse{
		Id:                   r.ID,
		OrganizationId:       r.OrganizationID,
		ProjectId:            r.ProjectID,
		Name:                 r.Name,
		RuleType:             api.AlertRuleResponseRuleType(r.RuleType),
		SpikeScope:           api.AlertRuleResponseSpikeScope(r.SpikeScope),
		Environment:          r.Environment,
		MinLevel:             api.AlertRuleResponseMinLevel(r.MinLevel),
		Tags:                 tags,
		Threshold:            int(r.Threshold),
		WindowMinutes:        int(r.WindowMinutes),
		CooldownMinutes:      int(r.CooldownMinutes),
		DigestMinutes:        int(r.DigestMinutes),
		TargetKind:           api.AlertRuleResponseTargetKind(r.TargetKind),
		NotificationPolicyId: r.NotificationPolicyID,
		TeamId:               r.TeamID,
		Enabled:              r.Enabled,
		CreatedBy:            r.CreatedBy,
		CreatedAt:            r.CreatedAt,
		UpdatedAt:            r.UpdatedAt,
	}
}
