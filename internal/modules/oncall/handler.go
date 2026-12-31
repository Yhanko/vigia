package oncall

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// Handler serves the escalation policy and the schedules.
type Handler struct {
	svc     *Service
	proxies []netip.Prefix
	logger  *slog.Logger
}

// NewHandler constructs a Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) *Handler {
	return &Handler{svc: svc, proxies: trustedProxies, logger: logger}
}

// Mount registers the routes on a router that already checked the session and
// the CSRF token.
func (h *Handler) Mount(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/escalation-policy", h.getPolicy)
	v1.Put("/organizations/{orgId}/escalation-policy", h.savePolicy)
	v1.Get("/organizations/{orgId}/on-call-schedules", h.listSchedules)
	v1.Post("/organizations/{orgId}/on-call-schedules", h.createSchedule)
	v1.Put("/organizations/{orgId}/on-call-schedules/{scheduleId}", h.updateSchedule)
	v1.Delete("/organizations/{orgId}/on-call-schedules/{scheduleId}", h.deleteSchedule)
	v1.Post("/organizations/{orgId}/on-call-schedules/{scheduleId}/overrides", h.addOverride)
	v1.Delete("/organizations/{orgId}/on-call-schedules/{scheduleId}/overrides/{overrideId}", h.deleteOverride)
}

// serve finds who asks, runs f and writes what it returns. A nil answer is a
// 204.
func (h *Handler) serve(w http.ResponseWriter, r *http.Request, status int, f func(actor organizations.Actor, tenant database.TenantID) (any, error)) {
	actor, tenant, ok := organizations.ActorAndTenant(w, r, chi.URLParam(r, "orgId"), h.proxies)
	if !ok {
		return
	}
	out, err := f(actor, tenant)
	switch {
	case err != nil:
		h.writeError(w, r, err)
	case out == nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		httpserver.WriteJSON(w, status, out)
	}
}

func (h *Handler) getPolicy(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, http.StatusOK, func(a organizations.Actor, t database.TenantID) (any, error) { return h.svc.Policy(r.Context(), t, a) })
}

func (h *Handler) savePolicy(w http.ResponseWriter, r *http.Request) {
	var in Policy
	if !httpserver.DecodeJSON(w, r, &in) {
		return
	}
	h.serve(w, r, http.StatusOK, func(a organizations.Actor, t database.TenantID) (any, error) {
		return h.svc.SavePolicy(r.Context(), t, a, in)
	})
}

func (h *Handler) listSchedules(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, http.StatusOK, func(a organizations.Actor, t database.TenantID) (any, error) {
		items, err := h.svc.Schedules(r.Context(), t, a)
		return map[string]any{"items": items}, err
	})
}

func (h *Handler) createSchedule(w http.ResponseWriter, r *http.Request) {
	h.saveSchedule(w, r, http.StatusCreated, "")
}

func (h *Handler) updateSchedule(w http.ResponseWriter, r *http.Request) {
	h.saveSchedule(w, r, http.StatusOK, chi.URLParam(r, "scheduleId"))
}

func (h *Handler) saveSchedule(w http.ResponseWriter, r *http.Request, status int, id string) {
	var in ScheduleInput
	if !httpserver.DecodeJSON(w, r, &in) {
		return
	}
	h.serve(w, r, status, func(a organizations.Actor, t database.TenantID) (any, error) {
		return h.svc.SaveSchedule(r.Context(), t, a, id, in)
	})
}

func (h *Handler) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, 0, func(a organizations.Actor, t database.TenantID) (any, error) {
		return nil, h.svc.DeleteSchedule(r.Context(), t, a, chi.URLParam(r, "scheduleId"))
	})
}

func (h *Handler) addOverride(w http.ResponseWriter, r *http.Request) {
	var in OverrideInput
	if !httpserver.DecodeJSON(w, r, &in) {
		return
	}
	h.serve(w, r, http.StatusCreated, func(a organizations.Actor, t database.TenantID) (any, error) {
		return h.svc.AddOverride(r.Context(), t, a, chi.URLParam(r, "scheduleId"), in)
	})
}

func (h *Handler) deleteOverride(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, 0, func(a organizations.Actor, t database.TenantID) (any, error) {
		return nil, h.svc.DeleteOverride(r.Context(), t, a, chi.URLParam(r, "scheduleId"), chi.URLParam(r, "overrideId"))
	})
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	case errors.Is(err, ErrNameTaken):
		httpserver.WriteError(w, r, http.StatusConflict, "CONFLICT", "A schedule with that name already exists.")
	case errors.Is(err, ErrInUse):
		httpserver.WriteError(w, r, http.StatusConflict, "INVALID_STATE", "The escalation policy uses this schedule. Remove it from the policy first.")
	default:
		if !errors.Is(err, organizations.ErrNotFound) && !errors.Is(err, organizations.ErrForbidden) && !errors.Is(err, organizations.ErrMFASetupRequired) {
			h.logger.ErrorContext(r.Context(), "oncall request failed", "error", err)
		}
		organizations.WriteAuthorizeError(w, r, err)
	}
}
