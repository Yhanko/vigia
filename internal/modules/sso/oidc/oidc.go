// Package oidc authenticates users with the OpenID Connect authorization code
// flow (ADR-040 §3.5). Token signatures are verified by go-oidc.
package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Yhanko/vigia/internal/modules/sso/idp"
)

const (
	clockSkew      = time.Minute
	maxTokenAge    = 10 * time.Minute
	requestTimeout = 10 * time.Second
)

// allowedAlgs excludes "none" and every HMAC algorithm: with HMAC, anybody
// holding the client secret, or the public key by confusion, could sign.
var allowedAlgs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

// Doer sends HTTP requests. In production it must be the ssrf client: issuer,
// token and key URLs are chosen by the customer (ADR-012 §3.2).
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Config identifies one OIDC connection.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

// AuthRequest holds the per-login secrets created by the caller. They are stored
// server side until the callback.
type AuthRequest struct {
	State        string
	Nonce        string
	PKCEVerifier string
}

// Client talks to one identity provider.
type Client struct {
	cfg  Config
	http *http.Client
	now  func() time.Time
}

type roundTripper struct{ doer Doer }

func (rt roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return rt.doer.Do(req) }

// New validates cfg and builds a Client. It performs no network request.
func New(cfg Config, doer Doer, now func() time.Time) (*Client, error) {
	if doer == nil || now == nil {
		return nil, errors.New("oidc: http client and clock are required")
	}
	u, err := idp.ValidateHTTPSURL(cfg.Issuer)
	if err != nil || u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("oidc: issuer must be an https URL without query")
	}
	if strings.TrimSpace(cfg.ClientID) == "" || cfg.ClientSecret == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidc: client id, client secret and redirect url are required")
	}
	return &Client{cfg: cfg, now: now, http: &http.Client{
		Transport:     roundTripper{doer: doer},
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) discover(ctx context.Context) (*gooidc.Provider, oauth2.Config, error) {
	// NewProvider refuses a document whose issuer differs from the configured one.
	p, err := gooidc.NewProvider(gooidc.ClientContext(ctx, c.http), c.cfg.Issuer)
	if err != nil {
		return nil, oauth2.Config{}, unavailable("discovery", err)
	}
	var doc struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := p.Claims(&doc); err != nil {
		return nil, oauth2.Config{}, idp.Reject("discovery document", nil)
	}
	ep := p.Endpoint()
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, doc.JWKS} {
		if _, err := idp.ValidateHTTPSURL(raw); err != nil {
			return nil, oauth2.Config{}, idp.Reject("discovery document has an endpoint that is not https", nil)
		}
	}
	return p, oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret, Endpoint: ep,
		RedirectURL: c.cfg.RedirectURL, Scopes: []string{gooidc.ScopeOpenID, "email", "profile"},
	}, nil
}

// AuthURL returns where to send the browser. forceLogin asks the provider to
// authenticate again, for reauthentication.
func (c *Client) AuthURL(ctx context.Context, r AuthRequest, forceLogin bool) (string, error) {
	if r.State == "" || r.Nonce == "" || r.PKCEVerifier == "" {
		return "", errors.New("oidc: state, nonce and PKCE verifier are required")
	}
	_, conf, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(r.Nonce), oauth2.S256ChallengeOption(r.PKCEVerifier)}
	if forceLogin {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return conf.AuthCodeURL(r.State, opts...), nil
}

type claims struct {
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	Name          string          `json:"name"`
	AZP           string          `json:"azp"`
	AuthTime      int64           `json:"auth_time"`
}

// Exchange trades the authorization code for an ID token and verifies it. The
// caller has already matched the callback state with r.State.
func (c *Client) Exchange(ctx context.Context, code string, r AuthRequest) (idp.Identity, error) {
	if code == "" || r.Nonce == "" || r.PKCEVerifier == "" {
		return idp.Identity{}, idp.Reject("incomplete callback", nil)
	}
	p, conf, err := c.discover(ctx)
	if err != nil {
		return idp.Identity{}, err
	}
	ctx = gooidc.ClientContext(ctx, c.http)
	tok, err := conf.Exchange(ctx, code, oauth2.VerifierOption(r.PKCEVerifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil && re.Response.StatusCode < 500 {
			// The error of the library carries the response body: drop it.
			return idp.Identity{}, idp.Reject(fmt.Sprintf("token endpoint answered %d", re.Response.StatusCode), nil)
		}
		return idp.Identity{}, unavailable("token endpoint", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return idp.Identity{}, idp.Reject("no id_token", nil)
	}
	now := c.now()
	idt, err := p.VerifierContext(ctx, &gooidc.Config{
		ClientID:             c.cfg.ClientID,
		SupportedSigningAlgs: allowedAlgs,
		Now:                  func() time.Time { return now.Add(-clockSkew) },
	}).Verify(ctx, raw)
	if err != nil {
		return idp.Identity{}, idp.Reject("id_token verification", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(r.Nonce)) != 1 {
		return idp.Identity{}, idp.Reject("nonce mismatch", nil)
	}
	if idt.IssuedAt.After(now.Add(clockSkew)) || idt.IssuedAt.Before(now.Add(-maxTokenAge)) {
		return idp.Identity{}, idp.Reject("id_token issued at an unexpected time", nil)
	}
	var cl claims
	if err := idt.Claims(&cl); err != nil {
		return idp.Identity{}, idp.Reject("claims", nil)
	}
	if (len(idt.Audience) > 1 && cl.AZP == "") || (cl.AZP != "" && cl.AZP != c.cfg.ClientID) {
		return idp.Identity{}, idp.Reject("unexpected authorized party", nil)
	}
	// Some providers never send email_verified; the verified domain of the
	// connection covers them (ADR-040 §3.2). Some send it as a string.
	if v := strings.Trim(string(cl.EmailVerified), `"`); v != "" && v != "true" {
		return idp.Identity{}, idp.Reject("email not verified by the provider", nil)
	}
	id, err := idp.NewIdentity(idt.Subject, cl.Email, cl.Name)
	if err == nil && cl.AuthTime > 0 {
		id.AuthenticatedAt = time.Unix(cl.AuthTime, 0).UTC()
	}
	return id, err
}

func unavailable(step string, err error) error {
	var mismatch *gooidc.IssuerMismatchError
	if errors.As(err, &mismatch) {
		return idp.Reject("discovery issuer mismatch", nil)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %s: %w", idp.ErrUnavailable, step, err)
	}
	// Other errors may include response bodies or resolved addresses.
	return fmt.Errorf("%w: %s", idp.ErrUnavailable, step)
}
