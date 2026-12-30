// Package sso implements Phase 10 Enterprise SSO (OIDC + SAML 2.0) per ADR-023:
//   - Cryptographic verification strictly via maintained libraries
//     (coreos/go-oidc/v3 + golang.org/x/oauth2 for OIDC; crewjam/saml +
//     russellhaering/goxmldsig for SAML 2.0 XML-DSig/C14N).
//   - All outbound OIDC discovery/JWKS/token HTTP traffic routes strictly
//     through internal/platform/ssrf.
//   - One-time CSPRNG state, nonce, PKCE S256, InResponseTo, and SAML
//     AssertionID anti-replay persisted in Redis (or in-memory store in tests).
//   - Tenant isolation via RLS ENABLE+FORCE on sso_providers and sso_identities.
package sso

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	KindOIDC = "oidc"
	KindSAML = "saml"

	AuthStateTTL       = 5 * time.Minute
	MaxSAMLResponseB64 = 350 * 1024 // ~256 KiB decoded XML cap (anti-DoS)
	MaxProvidersPerOrg = 5
	SAMLClockSkew      = 2 * time.Minute
)

var (
	ErrInvalidInput       = errors.New("sso: invalid input")
	ErrForbidden          = errors.New("sso: forbidden")
	ErrReauthRequired     = errors.New("sso: recent authentication required")
	ErrNotFound           = errors.New("sso: provider not found")
	ErrDisabled           = errors.New("sso: provider is disabled")
	ErrQuotaExceeded      = errors.New("sso: maximum providers per organization reached")
	ErrAuthFailed         = errors.New("sso: authentication verification failed")
	ErrReplayDetected     = errors.New("sso: replay detected")
	ErrEmailNotVerified   = errors.New("sso: identity provider did not verify email")
	ErrJITDisabled        = errors.New("sso: user not provisioned and JIT provisioning is disabled")
	ErrServiceUnavailable = errors.New("sso: service unavailable")
)

// Provider is the safe API representation of an SSO provider.
// NEVER exposes encrypted or plaintext OIDC client secret or SAML SP private key.
type Provider struct {
	ID              string    `json:"id"`
	OrganizationID  string    `json:"organization_id"`
	Name            string    `json:"name"`
	Kind            string    `json:"kind"` // oidc | saml
	Enabled         bool      `json:"enabled"`
	EnforceSSO      bool      `json:"enforce_sso"`
	JITProvisioning bool      `json:"jit_provisioning"`
	DefaultRole     string    `json:"default_role"`
	Domains         []string  `json:"domains"`
	OIDCIssuer      string    `json:"oidc_issuer,omitempty"`
	OIDCClientID    string    `json:"oidc_client_id,omitempty"`
	OIDCScopes      []string  `json:"oidc_scopes,omitempty"`
	HasClientSecret bool      `json:"has_client_secret,omitempty"`
	SAMLIdPEntityID string    `json:"saml_idp_entity_id,omitempty"`
	SAMLIdPSSOURL   string    `json:"saml_idp_sso_url,omitempty"`
	SAMLIdPCertPEM  string    `json:"saml_idp_cert_pem,omitempty"`
	SAMLSPEntityID  string    `json:"saml_sp_entity_id,omitempty"`
	SAMLSPCertPEM   string    `json:"saml_sp_cert_pem,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// CreateProviderInput holds parameters for creating an OIDC or SAML 2.0 provider.
type CreateProviderInput struct {
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	Enabled         *bool    `json:"enabled,omitempty"`
	EnforceSSO      bool     `json:"enforce_sso,omitempty"`
	JITProvisioning *bool    `json:"jit_provisioning,omitempty"`
	DefaultRole     string   `json:"default_role,omitempty"`
	Domains         []string `json:"domains"`
	// OIDC fields
	OIDCIssuer     string   `json:"oidc_issuer,omitempty"`
	OIDCClientID   string   `json:"oidc_client_id,omitempty"`
	OIDCClientCred string   `json:"oidc_client_secret,omitempty"`
	OIDCScopes     []string `json:"oidc_scopes,omitempty"`
	// SAML 2.0 fields
	SAMLIdPEntityID string `json:"saml_idp_entity_id,omitempty"`
	SAMLIdPSSOURL   string `json:"saml_idp_sso_url,omitempty"`
	SAMLIdPCertPEM  string `json:"saml_idp_cert_pem,omitempty"`
}

// UpdateProviderInput holds mutable fields for an existing SSO provider.
type UpdateProviderInput struct {
	Name            *string  `json:"name,omitempty"`
	Enabled         *bool    `json:"enabled,omitempty"`
	EnforceSSO      *bool    `json:"enforce_sso,omitempty"`
	JITProvisioning *bool    `json:"jit_provisioning,omitempty"`
	DefaultRole     *string  `json:"default_role,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	OIDCIssuer      *string  `json:"oidc_issuer,omitempty"`
	OIDCClientID    *string  `json:"oidc_client_id,omitempty"`
	OIDCClientCred  *string  `json:"oidc_client_secret,omitempty"`
	SAMLIdPEntityID *string  `json:"saml_idp_entity_id,omitempty"`
	SAMLIdPSSOURL   *string  `json:"saml_idp_sso_url,omitempty"`
	SAMLIdPCertPEM  *string  `json:"saml_idp_cert_pem,omitempty"`
}

// DiscoveryResult is the minimal pre-session discovery response for a domain.
type DiscoveryResult struct {
	ProviderID     string `json:"provider_id"`
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
}

// VerifiedIdentity is the cryptographically verified user identity extracted
// from an OIDC ID token or SAML 2.0 assertion.
type VerifiedIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	AssertionID   string
	NotOnOrAfter  time.Time
}

// LoginResult is returned after a successful OIDC or SAML callback.
type LoginResult struct {
	UserID         string
	OrganizationID string
	Email          string
	SessionToken   string
	CSRFToken      string
	ExpiresAt      time.Time
}

// StateStore stores single-use OIDC state/nonce/PKCE, SAML InResponseTo IDs,
// and SAML AssertionID anti-replay markers.
type StateStore interface {
	SaveAuthState(ctx context.Context, key string, data []byte, ttl time.Duration) error
	ConsumeAuthState(ctx context.Context, key string) ([]byte, bool, error)
	RecordAssertionID(ctx context.Context, assertionID string, ttl time.Duration) (alreadySeen bool, err error)
}

// ssrfRoundTripper adapts *ssrf.Client to http.RoundTripper so OIDC discovery,
// JWKS fetches, and token exchanges NEVER bypass internal/platform/ssrf.
type ssrfRoundTripper struct {
	c *ssrf.Client
}

func (rt ssrfRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt.c.Do(req)
}

func ssrfHTTPClient(c *ssrf.Client) *http.Client {
	return &http.Client{
		Transport: ssrfRoundTripper{c: c},
		Timeout:   15 * time.Second,
	}
}
