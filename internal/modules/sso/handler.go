package sso

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso/idp"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	maxJSONBody = 4 << 10
	maxSAMLBody = 256 << 10 // ADR-040 §3.5

	retryAfterSeconds = "5"
)

// LoginResponder is the part of the identity handler that SSO shares, so that a
// login by SSO answers exactly like one by password.
type LoginResponder interface {
	OriginAllowed(r *http.Request) bool
	RequestMeta(r *http.Request) identity.RequestMeta
	WriteLogin(w http.ResponseWriter, res identity.AuthResult)
}

// Handler serves the SSO endpoints.
type Handler struct {
	svc            *Service
	login          LoginResponder
	trustedProxies []netip.Prefix
	secureCookie   bool
	logger         *slog.Logger
}

// NewHandler builds a Handler. secureCookie is off only in development.
func NewHandler(svc *Service, login LoginResponder, trustedProxies []netip.Prefix, secureCookie bool, logger *slog.Logger) (*Handler, error) {
	if svc == nil || login == nil || logger == nil {
		return nil, errors.New("sso handler: a required dependency is missing")
	}
	return &Handler{svc: svc, login: login, trustedProxies: trustedProxies, secureCookie: secureCookie, logger: logger}, nil
}

// MountPublic registers the login flow outside the session middleware: the user
// has no session yet, and the SAML response is a POST from another site.
func (h *Handler) MountPublic(r chi.Router) {
	r.Post("/api/v1/auth/sso/start", h.handleStart)
	r.Get("/api/v1/auth/sso/oidc/callback", h.handleOIDCCallback)
	r.Post("/api/v1/auth/sso/saml/acs", h.handleSAMLResponse)
	r.Post("/api/v1/auth/sso/exchange", h.handleExchange)
}

// Mount registers the administration on the authenticated /api/v1 router.
func (h *Handler) Mount(v1 chi.Router) {
	v1.Get("/organizations/{orgId}/sso", h.handleGet)
	v1.Put("/organizations/{orgId}/sso", h.handleSave)
	v1.Delete("/organizations/{orgId}/sso", h.handleDelete)
	v1.Post("/organizations/{orgId}/sso/test", h.handleTest)
	v1.Post("/organizations/{orgId}/sso/activate", h.handleActivate)
	v1.Post("/organizations/{orgId}/sso/deactivate", h.handleDeactivate)
	v1.Post("/organizations/{orgId}/sso/domains", h.handleAddDomain)
	v1.Post("/organizations/{orgId}/sso/domains/{domainId}/verify", h.handleVerifyDomain)
	v1.Delete("/organizations/{orgId}/sso/domains/{domainId}", h.handleDeleteDomain)
}

// StartRequest is the body of POST /auth/sso/start.
type StartRequest struct {
	Email string `json:"email"`
	// Reauthenticate asks the provider to authenticate the user again.
	Reauthenticate bool `json:"reauthenticate,omitempty"`
}

// RedirectResponse tells the page where to send the browser.
type RedirectResponse struct {
	RedirectURL string `json:"redirect_url"`
}

// ExchangeRequest is the body of POST /auth/sso/exchange.
type ExchangeRequest struct {
	Code string `json:"code"`
}

func (h *Handler) handleStart(w http.ResponseWriter, r *http.Request) {
	var req StartRequest
	if !h.publicJSON(w, r, &req) {
		return
	}
	start, err := h.svc.StartLogin(r.Context(), req.Email, req.Reauthenticate, h.login.RequestMeta(r).ClientIP)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	http.SetCookie(w, h.cookie(start.BrowserToken, int((requestTTL+codeTTL)/time.Second)))
	httpserver.WriteJSON(w, http.StatusOK, RedirectResponse{RedirectURL: start.RedirectURL})
}

func (h *Handler) handleExchange(w http.ResponseWriter, r *http.Request) {
	var req ExchangeRequest
	if !h.publicJSON(w, r, &req) {
		return
	}
	var browser string
	if c, err := r.Cookie(h.cookieName()); err == nil {
		browser = c.Value
	}
	res, err := h.svc.Exchange(r.Context(), req.Code, browser, h.login.RequestMeta(r))
	http.SetCookie(w, h.cookie("", -1)) // works once, whatever the result
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.login.WriteLogin(w, res)
}

// publicJSON checks the Origin, against login CSRF, and reads the body.
func (h *Handler) publicJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !h.login.OriginAllowed(r) {
		httpserver.WriteError(w, r, http.StatusForbidden, "CSRF_INVALID", "Invalid or missing request origin.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	return httpserver.DecodeJSON(w, r, dst)
}

func (h *Handler) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	out, err := h.svc.CompleteOIDC(r.Context(), OIDCCallback{
		State: q.Get("state"), Code: q.Get("code"), Issuer: q.Get("iss"), Error: q.Get("error"),
	}, h.login.RequestMeta(r).ClientIP)
	h.finishCallback(w, r, out, err)
}

func (h *Handler) handleSAMLResponse(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLBody)
	if err := r.ParseForm(); err != nil {
		h.finishCallback(w, r, Outcome{}, idp.Reject("unreadable form", err))
		return
	}
	out, err := h.svc.CompleteSAML(r.Context(), r.PostForm.Get("SAMLResponse"), r.PostForm.Get("RelayState"), h.login.RequestMeta(r).ClientIP)
	h.finishCallback(w, r, out, err)
}

// finishCallback sends the browser back to the page. The result goes in the
// fragment, which browsers send neither to servers nor in Referer.
func (h *Handler) finishCallback(w http.ResponseWriter, r *http.Request, out Outcome, err error) {
	result := url.Values{}
	switch {
	case err != nil:
		h.log(r, "sso callback failed", err)
		if out.Test {
			result.Set("test", failureReason(err))
		} else {
			result.Set("error", failureReason(err))
		}
	case out.Test:
		result.Set("test", "ok")
	default:
		result.Set("code", out.Code)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, h.svc.appURL+"/sso/complete#"+result.Encode(), http.StatusSeeOther)
}

// failureReason is all that the page learns about a refused callback. What the
// provider sent is never shown (ADR-040 §3.6).
func failureReason(err error) string {
	var limited *RateLimitError
	switch {
	case errors.As(err, &limited):
		return "rate_limited"
	case errors.Is(err, ErrLoginExpired):
		return "expired"
	case errors.Is(err, ErrDomainNotAllowed):
		return "domain_not_allowed"
	case errors.Is(err, idp.ErrRejected):
		return "rejected"
	default:
		return "unavailable"
	}
}

func (h *Handler) cookieName() string {
	if h.secureCookie {
		return "__Host-vigia_sso"
	}
	return "vigia_sso"
}

func (h *Handler) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // G124: same rule as the session cookie (ADR-005 §3.1): Secure is false only in development, over HTTP
		Name: h.cookieName(), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: h.secureCookie, SameSite: http.SameSiteLaxMode,
	}
}

// ConnectionRequest is the body of PUT /organizations/{orgId}/sso.
type ConnectionRequest struct {
	Protocol         string `json:"protocol"`
	DefaultRole      string `json:"default_role"`
	OIDCIssuer       string `json:"oidc_issuer,omitempty"`
	OIDCClientID     string `json:"oidc_client_id,omitempty"`
	OIDCClientSecret string `json:"oidc_client_secret,omitempty"`
	SAMLIDPEntityID  string `json:"saml_idp_entity_id,omitempty"`
	SAMLSSOURL       string `json:"saml_sso_url,omitempty"`
	SAMLCertificates string `json:"saml_certificates,omitempty"`
}

// DomainRequest is the body of POST /organizations/{orgId}/sso/domains.
type DomainRequest struct {
	Domain string `json:"domain"`
}

func (h *Handler) actorAndTenant(w http.ResponseWriter, r *http.Request) (organizations.Actor, database.TenantID, bool) {
	return organizations.ActorAndTenant(w, r, chi.URLParam(r, "orgId"), h.trustedProxies)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	out, err := h.svc.GetSettings(r.Context(), tid, actor)
	h.respond(w, r, http.StatusOK, out, err)
}

func (h *Handler) handleSave(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req ConnectionRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	out, err := h.svc.SaveConnection(r.Context(), tid, actor, ConnectionInput(req))
	h.respond(w, r, http.StatusOK, out, err)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	h.respondEmpty(w, r, h.svc.DeleteConnection(r.Context(), tid, actor))
}

func (h *Handler) handleTest(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	location, err := h.svc.StartTest(r.Context(), tid, actor)
	h.respond(w, r, http.StatusOK, RedirectResponse{RedirectURL: location}, err)
}

func (h *Handler) handleActivate(w http.ResponseWriter, r *http.Request)   { h.setActive(w, r, true) }
func (h *Handler) handleDeactivate(w http.ResponseWriter, r *http.Request) { h.setActive(w, r, false) }

func (h *Handler) setActive(w http.ResponseWriter, r *http.Request, active bool) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	out, err := h.svc.SetActive(r.Context(), tid, actor, active)
	h.respond(w, r, http.StatusOK, out, err)
}

func (h *Handler) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	var req DomainRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	out, err := h.svc.AddDomain(r.Context(), tid, actor, req.Domain)
	h.respond(w, r, http.StatusCreated, out, err)
}

func (h *Handler) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	out, err := h.svc.VerifyDomain(r.Context(), tid, actor, chi.URLParam(r, "domainId"))
	h.respond(w, r, http.StatusOK, out, err)
}

func (h *Handler) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r)
	if !ok {
		return
	}
	h.respondEmpty(w, r, h.svc.DeleteDomain(r.Context(), tid, actor, chi.URLParam(r, "domainId")))
}

func (h *Handler) respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, status, body)
}

func (h *Handler) respondEmpty(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) log(r *http.Request, msg string, err error) {
	level := slog.LevelError
	var limited *RateLimitError
	if userError(err) || errors.As(err, &limited) {
		level = slog.LevelWarn
	}
	h.logger.Log(r.Context(), level, msg, "request_id", httpserver.RequestIDFromContext(r.Context()), "error", err)
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var (
		invalid *ValidationError
		limited *RateLimitError
	)
	switch {
	case errors.As(err, &invalid):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "One or more fields are invalid.",
			httpserver.ErrorDetail{Field: invalid.Field, Message: invalid.Message})
	case errors.As(err, &limited):
		ratelimit.WriteHeaders(w, limited.Result)
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Rate limit exceeded. Please try again later.")
	case errors.Is(err, ErrReauthRequired):
		httpserver.WriteError(w, r, http.StatusUnauthorized, "REAUTH_REQUIRED", "Recent authentication is required for this operation.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	case errors.Is(err, ErrNotAvailable):
		httpserver.WriteError(w, r, http.StatusNotFound, "SSO_NOT_AVAILABLE", "Single sign-on is not available for this email address.")
	case errors.Is(err, ErrDomainExists), errors.Is(err, ErrDomainTaken):
		httpserver.WriteError(w, r, http.StatusConflict, "CONFLICT", "The domain is already in use.")
	case errors.Is(err, ErrDomainLimit):
		httpserver.WriteError(w, r, http.StatusConflict, "INVALID_STATE", "The organization has reached the maximum number of domains.")
	case errors.Is(err, ErrNotReady):
		httpserver.WriteError(w, r, http.StatusConflict, "INVALID_STATE", "Verify a domain and pass a test before activating single sign-on.")
	case errors.Is(err, ErrDNSRecordMissing):
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "SSO_DNS_RECORD_NOT_FOUND", "The DNS record was not found. It may take a few hours to appear.")
	case errors.Is(err, ErrLoginExpired):
		httpserver.WriteError(w, r, http.StatusUnauthorized, "SSO_LOGIN_EXPIRED", "The login request expired or was already used. Start again.")
	case errors.Is(err, ErrDomainNotAllowed), errors.Is(err, ErrAccessRemoved), errors.Is(err, ErrAccountConflict),
		errors.Is(err, identity.ErrInvalidCredentials):
		// One answer for all: the account may belong to somebody else.
		h.log(r, "sso login refused", err)
		httpserver.WriteError(w, r, http.StatusForbidden, "SSO_ACCESS_DENIED", "This account cannot sign in with this provider. Contact the owner of the organization.")
	case errors.Is(err, ErrMemberLimit):
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "The organization has reached the member limit of its plan.")
	case errors.Is(err, idp.ErrUnavailable), errors.Is(err, idp.ErrRejected):
		h.log(r, "identity provider failed", err)
		httpserver.WriteError(w, r, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "The identity provider did not answer correctly.")
	case errors.Is(err, ErrServiceUnavailable):
		h.log(r, "sso dependency unavailable", err)
		w.Header().Set("Retry-After", retryAfterSeconds)
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Service temporarily unavailable.")
	case errors.Is(err, organizations.ErrNotFound), errors.Is(err, organizations.ErrForbidden), errors.Is(err, organizations.ErrMFASetupRequired):
		organizations.WriteAuthorizeError(w, r, err)
	default:
		h.log(r, "sso internal error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}
