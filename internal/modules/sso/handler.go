package sso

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
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	ssoPublicLimitPerIP = 30
	ssoPublicWindow     = time.Minute
)

// Handler serves both authenticated SSO admin APIs and public OIDC/SAML
// login/callback/ACS/metadata endpoints (ADR-023 §2.1).
type Handler struct {
	svc            *Service
	sessions       *session.Codec
	limiter        ratelimit.Limiter
	trustedProxies []netip.Prefix
	secureCookies  bool
	logger         *slog.Logger
}

// NewHandler constructs an SSO HTTP Handler.
func NewHandler(svc *Service, sessions *session.Codec, limiter ratelimit.Limiter, trustedProxies []netip.Prefix, secureCookies bool, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("sso handler: service is required")
	}
	return &Handler{
		svc:            svc,
		sessions:       sessions,
		limiter:        limiter,
		trustedProxies: trustedProxies,
		secureCookies:  secureCookies,
		logger:         logger,
	}, nil
}

// MountAdmin registers authenticated organization SSO provider management endpoints under /api/v1.
func (h *Handler) MountAdmin(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/sso/providers", h.handleList)
	v1.Post("/organizations/{orgId}/sso/providers", h.handleCreate)
	v1.Delete("/organizations/{orgId}/sso/providers/{providerId}", h.handleDelete)
}

// MountPublic registers unauthenticated OIDC & SAML 2.0 login/callback/metadata routes.
func (h *Handler) MountPublic(r chi.Router) {
	r.Post("/api/v1/auth/sso/discover", h.handleDiscover)
	r.Get("/api/v1/auth/sso/oidc/{providerId}/start", h.handleOIDCStart)
	r.Get("/api/v1/auth/sso/oidc/{providerId}/callback", h.handleOIDCCallback)
	r.Get("/api/v1/auth/sso/saml/{providerId}/metadata", h.handleSAMLMetadata)
	r.Get("/api/v1/auth/sso/saml/{providerId}/start", h.handleSAMLStart)
	r.Post("/api/v1/auth/sso/saml/{providerId}/acs", h.handleSAMLACS)
}

func (h *Handler) checkPublicRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if h.limiter == nil {
		return true
	}
	ip := httpserver.ClientIP(r, h.trustedProxies)
	res, err := h.limiter.Allow(r.Context(), "sso:pub:"+ip, ssoPublicLimitPerIP, ssoPublicWindow)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter unavailable.")
		return false
	}
	if !res.Allowed {
		retrySec := max(1, int(math.Ceil(res.RetryAfter.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many SSO authentication requests.")
		return false
	}
	return true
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

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListProviders(r.Context(), tid, actor)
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
	var req CreateProviderInput
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	prov, err := h.svc.CreateProvider(r.Context(), tid, actor, req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, prov)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteProvider(r.Context(), tid, actor, chi.URLParam(r, "providerId")); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleDiscover(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	res, err := h.svc.DiscoverByEmail(r.Context(), req.Email)
	if errors.Is(err, ErrNotFound) {
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"sso_enabled": false})
		return
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{
		"sso_enabled": true,
		"provider":    res,
	})
}

func (h *Handler) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	authURL, err := h.svc.BeginOIDCLogin(r.Context(), chi.URLParam(r, "providerId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if r.URL.Query().Get("mode") == "json" {
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"redirect_url": authURL})
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound) //nolint:gosec // G710: redirect target comes strictly from tenant's verified IdP configuration
}

func (h *Handler) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	ip := httpserver.ClientIP(r, h.trustedProxies)
	ua := r.UserAgent()
	res, err := h.svc.HandleOIDCCallback(
		r.Context(),
		chi.URLParam(r, "providerId"),
		r.URL.Query().Get("code"),
		r.URL.Query().Get("state"),
		&ip, &ua, httpserver.RequestIDFromContext(r.Context()),
	)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.setSessionCookie(w, res)
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"user_id":         res.UserID,
		"organization_id": res.OrganizationID,
		"csrf_token":      res.CSRFToken,
	})
}

func (h *Handler) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	metaXML, err := h.svc.GetSAMLMetadataXML(r.Context(), chi.URLParam(r, "providerId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(metaXML) //nolint:gosec // G705: server-generated SAML SP EntityDescriptor XML served with nosniff
}

func (h *Handler) handleSAMLStart(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	redirectURL, reqID, err := h.svc.BeginSAMLLogin(r.Context(), chi.URLParam(r, "providerId"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if r.URL.Query().Get("mode") == "json" {
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"redirect_url": redirectURL,
			"request_id":   reqID,
		})
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound) //nolint:gosec // G710: redirect target comes strictly from tenant's verified IdP SSO URL
}

func (h *Handler) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	if !h.checkPublicRateLimit(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxSAMLResponseB64+16*1024)
	if err := r.ParseForm(); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid SAML ACS form payload.")
		return
	}
	ip := httpserver.ClientIP(r, h.trustedProxies)
	ua := r.UserAgent()
	res, err := h.svc.HandleSAMLACS(
		r.Context(),
		chi.URLParam(r, "providerId"),
		r.PostFormValue("SAMLResponse"),
		&ip, &ua, httpserver.RequestIDFromContext(r.Context()),
	)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.setSessionCookie(w, res)
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"user_id":         res.UserID,
		"organization_id": res.OrganizationID,
		"csrf_token":      res.CSRFToken,
	})
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, res LoginResult) {
	cookieName := session.CookieNameDev
	if h.sessions != nil {
		cookieName = h.sessions.CookieName()
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure=true outside development; SameSite=Lax required for top-level IdP SSO redirects
		Name:     cookieName,
		Value:    res.SessionToken,
		Path:     "/",
		Expires:  res.ExpiresAt,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrReauthRequired):
		httpserver.WriteError(w, r, http.StatusUnauthorized, "REAUTH_REQUIRED", "Recent authentication is required to manage SSO providers.")
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "SSO management requires owner or admin role.")
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDisabled):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "SSO provider not found.")
	case errors.Is(err, ErrQuotaExceeded):
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Maximum number of SSO providers reached.")
	case errors.Is(err, ErrReplayDetected), errors.Is(err, ErrEmailNotVerified), errors.Is(err, ErrAuthFailed), errors.Is(err, ErrJITDisabled):
		// Never leak internal cryptographic verification details to external callers.
		httpserver.WriteError(w, r, http.StatusUnauthorized, "SSO_AUTH_FAILED", "SSO authentication failed.")
	case errors.Is(err, ErrServiceUnavailable):
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "SSO service temporarily unavailable.")
	default:
		if h.logger != nil {
			h.logger.Error("sso handler error", "error", err)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal error processing SSO request.")
	}
}
