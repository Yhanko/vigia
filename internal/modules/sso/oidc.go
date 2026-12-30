package sso

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

type oidcPendingState struct {
	ProviderID   string `json:"provider_id"`
	OrgID        string `json:"org_id"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
}

// ValidateOIDCIssuer checks that an OIDC issuer URL is syntactically valid,
// contains no userinfo, and uses HTTPS outside test mode.
func ValidateOIDCIssuer(rawURL string, requireHTTPS bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || len(rawURL) > 512 {
		return fmt.Errorf("%w: oidc_issuer is required", ErrInvalidInput)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid oidc_issuer URL", ErrInvalidInput)
	}
	if requireHTTPS && u.Scheme != "https" {
		return fmt.Errorf("%w: oidc_issuer must use https", ErrInvalidInput)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%w: oidc_issuer must use http or https", ErrInvalidInput)
	}
	return nil
}

// StartOIDC discovers the provider endpoints via ssrf.Client, creates
// single-use CSPRNG state + nonce + PKCE S256 verifier, and returns the
// IdP authorization redirect URL (ADR-023 §2.1).
func StartOIDC(
	ctx context.Context,
	httpClient *ssrf.Client,
	store StateStore,
	providerID, orgID, issuer, clientID string,
	scopes []string,
	callbackURL string,
) (string, error) {
	if httpClient == nil || store == nil {
		return "", ErrServiceUnavailable
	}
	oidcCtx := oidc.ClientContext(ctx, ssrfHTTPClient(httpClient))
	prov, err := oidc.NewProvider(oidcCtx, issuer)
	if err != nil {
		return "", fmt.Errorf("%w: oidc discovery failed", ErrAuthFailed)
	}

	state, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()

	pendingBytes, _ := json.Marshal(oidcPendingState{
		ProviderID:   providerID,
		OrgID:        orgID,
		Nonce:        nonce,
		CodeVerifier: verifier,
	})
	if err := store.SaveAuthState(ctx, "oidc:"+state, pendingBytes, AuthStateTTL); err != nil {
		return "", err
	}

	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}
	oauthCfg := oauth2.Config{
		ClientID:    clientID,
		RedirectURL: callbackURL,
		Endpoint:    prov.Endpoint(),
		Scopes:      scopes,
	}
	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
	)
	return authURL, nil
}

// CompleteOIDC consumes the single-use state, exchanges the authorization code
// with PKCE verifier strictly through ssrf.Client, cryptographically verifies
// the ID token signature + iss + aud + exp via coreos/go-oidc/v3, validates
// nonce in constant time, and enforces email_verified == true (ADR-023 §2.1).
func CompleteOIDC(
	ctx context.Context,
	httpClient *ssrf.Client,
	store StateStore,
	providerID, orgID, issuer, clientID, clientSecret string,
	callbackURL, code, state string,
) (VerifiedIdentity, error) {
	if httpClient == nil || store == nil {
		return VerifiedIdentity{}, ErrServiceUnavailable
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(state) == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: missing code or state", ErrAuthFailed)
	}

	rawPending, ok, err := store.ConsumeAuthState(ctx, "oidc:"+state)
	if err != nil {
		return VerifiedIdentity{}, err
	}
	if !ok {
		return VerifiedIdentity{}, fmt.Errorf("%w: invalid or already used state", ErrReplayDetected)
	}
	var pending oidcPendingState
	if err := json.Unmarshal(rawPending, &pending); err != nil {
		return VerifiedIdentity{}, ErrAuthFailed
	}
	if pending.ProviderID != providerID || pending.OrgID != orgID {
		return VerifiedIdentity{}, fmt.Errorf("%w: state provider mismatch", ErrAuthFailed)
	}

	oidcCtx := oidc.ClientContext(ctx, ssrfHTTPClient(httpClient))
	prov, err := oidc.NewProvider(oidcCtx, issuer)
	if err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: oidc discovery failed", ErrAuthFailed)
	}

	oauthCfg := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  callbackURL,
		Endpoint:     prov.Endpoint(),
	}
	tok, err := oauthCfg.Exchange(oidcCtx, code, oauth2.VerifierOption(pending.CodeVerifier))
	if err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: token exchange failed", ErrAuthFailed)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: missing id_token", ErrAuthFailed)
	}

	verifier := prov.Verifier(&oidc.Config{
		ClientID: clientID,
	})
	idToken, err := verifier.Verify(oidcCtx, rawIDToken)
	if err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: id_token verification failed", ErrAuthFailed)
	}

	// Constant-time nonce verification (anti-replay / token substitution).
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(pending.Nonce)) != 1 {
		return VerifiedIdentity{}, fmt.Errorf("%w: id_token nonce mismatch", ErrAuthFailed)
	}

	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: invalid id_token claims", ErrAuthFailed)
	}
	claims.Subject = strings.TrimSpace(claims.Subject)
	claims.Email = strings.ToLower(strings.TrimSpace(claims.Email))
	if claims.Subject == "" || claims.Email == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: missing subject or email claim", ErrAuthFailed)
	}
	if !claims.EmailVerified {
		return VerifiedIdentity{}, ErrEmailNotVerified
	}

	return VerifiedIdentity{
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: true,
		Name:          strings.TrimSpace(claims.Name),
	}, nil
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
