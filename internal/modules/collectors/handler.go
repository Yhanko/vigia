package collectors

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

// Handler serves Phase 6 Pull Collector REST endpoints inside /api/v1.
type Handler struct {
	svc            *Service
	limiter        ratelimit.Limiter
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler constructs a collectors HTTP Handler.
func NewHandler(svc *Service, limiter ratelimit.Limiter, trustedProxies []netip.Prefix, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("collectors handler: service is required")
	}
	return &Handler{
		svc:            svc,
		limiter:        limiter,
		trustedProxies: trustedProxies,
		logger:         logger,
	}, nil
}

// Mount registers collector CRUD, /test, and /run routes on the authenticated /api/v1 router.
func (h *Handler) Mount(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/projects/{projectId}/collectors", h.handleList)
	v1.Post("/organizations/{orgId}/projects/{projectId}/collectors", h.handleCreate)
	v1.Get("/organizations/{orgId}/collectors/{collectorId}", h.handleGet)
	v1.Patch("/organizations/{orgId}/collectors/{collectorId}", h.handleUpdate)
	v1.Delete("/organizations/{orgId}/collectors/{collectorId}", h.handleDelete)
	v1.Post("/organizations/{orgId}/collectors/{collectorId}/test", h.handleTest)
	v1.Post("/organizations/{orgId}/collectors/{collectorId}/run", h.handleRun)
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

func (h *Handler) checkTestRunRateLimit(w http.ResponseWriter, r *http.Request, orgID string) bool {
	if h.limiter == nil {
		return true
	}
	// ADR-012 §3.6: combined limit of 10/min/org for /test + /run.
	res, err := h.limiter.Allow(r.Context(), "collectors:testrun:"+orgID, TestAndRunRateLimitPerMin, time.Minute)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter unavailable.")
		return false
	}
	if !res.Allowed {
		retrySec := max(1, int(math.Ceil(res.RetryAfter.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Collector test/run rate limit exceeded (max 10/min per organization).")
		return false
	}
	return true
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListByProject(r.Context(), tid, actor, chi.URLParam(r, "projectId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req CreateInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.ProjectID = chi.URLParam(r, "projectId")
	col, err := h.svc.Create(r.Context(), tid, actor, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, col)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	col, err := h.svc.Get(r.Context(), tid, actor, chi.URLParam(r, "collectorId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, col)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req UpdateInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	col, err := h.svc.Update(r.Context(), tid, actor, chi.URLParam(r, "collectorId"), req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, col)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), tid, actor, chi.URLParam(r, "collectorId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleTest(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if !h.checkTestRunRateLimit(w, r, tid.String()) {
		return
	}
	preview, err := h.svc.TestCollector(r.Context(), tid, actor, chi.URLParam(r, "collectorId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"preview": preview})
}

func (h *Handler) handleRun(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if !h.checkTestRunRateLimit(w, r, tid.String()) {
		return
	}
	if err := h.svc.TriggerRun(r.Context(), tid, actor, chi.URLParam(r, "collectorId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusAccepted, map[string]any{"queued": true})
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var pull *PullError
	switch {
	case errors.Is(err, ErrMFARequired):
		httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "Multi-factor authentication setup is required for privileged roles.")
	case errors.Is(err, ErrReauthRequired):
		httpserver.WriteError(w, r, http.StatusUnauthorized, "REAUTH_REQUIRED", "Recent authentication is required to manage collector credentials or targets.")
	case errors.Is(err, ErrReenterCredentials):
		httpserver.WriteError(w, r, http.StatusBadRequest, "REENTER_CREDENTIALS_REQUIRED", err.Error())
	case errors.Is(err, ErrPrivilegeCheckFailed):
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "DB_PRIVILEGE_VIOLATION", err.Error())
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Collector management requires owner or admin role.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Collector not found.")
	case errors.Is(err, ErrQuotaExceeded):
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Maximum number of collectors reached for this organization.")
	case errors.Is(err, ErrServiceUnavailable):
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Collector service temporarily unavailable.")
	case errors.As(err, &pull):
		httpserver.WriteError(w, r, http.StatusBadGateway, "COLLECTOR_EXECUTION_FAILED", "The source could not be read ("+pull.Code+").")
	default:
		if h.logger != nil {
			h.logger.Error("collectors handler error", "error", err)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected error occurred.")
	}
}
