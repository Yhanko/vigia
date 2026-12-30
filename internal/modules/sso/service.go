package sso

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Authorizer validates RBAC permissions (`sso:manage` = owner/admin).
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// SecretCipher encrypts/decrypts OIDC client secrets and SAML SP private keys.
type SecretCipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, ciphertext []byte) ([]byte, error)
}

// ServiceConfig wires explicit dependencies for sso.Service.
type ServiceConfig struct {
	Pool         *pgxpool.Pool
	Authorizer   Authorizer
	Cipher       SecretCipher
	StateStore   StateStore
	Sessions     *session.Codec
	HTTPClient   *ssrf.Client
	PublicAppURL string
	RequireHTTPS bool
	Clock        clock.Clock
	Logger       *slog.Logger
}

// Service manages enterprise SSO providers (OIDC & SAML 2.0), cryptographic
// login flows, JIT provisioning, and Vigia session issuance (ADR-023 §2.1).
type Service struct {
	pool         *pgxpool.Pool
	authz        Authorizer
	cipher       SecretCipher
	stateStore   StateStore
	sessions     *session.Codec
	httpClient   *ssrf.Client
	publicAppURL string
	requireHTTPS bool
	clk          clock.Clock
	logger       *slog.Logger
}

// NewService constructs an sso.Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("sso: pool is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("sso: cipher is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		var err error
		httpClient, err = ssrf.NewClient(ssrf.Options{
			Timeout:          15 * time.Second,
			AllowRedirects:   false,
			MaxResponseBytes: 1 << 20, // 1 MiB for OIDC discovery/JWKS
			RequireHTTPS:     cfg.RequireHTTPS,
		})
		if err != nil {
			return nil, fmt.Errorf("sso: init ssrf client: %w", err)
		}
	}
	return &Service{
		pool:         cfg.Pool,
		authz:        cfg.Authorizer,
		cipher:       cfg.Cipher,
		stateStore:   cfg.StateStore,
		sessions:     cfg.Sessions,
		httpClient:   httpClient,
		publicAppURL: strings.TrimRight(strings.TrimSpace(cfg.PublicAppURL), "/"),
		requireHTTPS: cfg.RequireHTTPS,
		clk:          clk,
		logger:       logger,
	}, nil
}

func ssoSecretScope(orgID, providerID, column string) crypto.Scope {
	return crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgID,
		Table:     "sso_providers",
		Column:    column,
		RecordID:  providerID,
	}
}

func (s *Service) authorizeManage(ctx context.Context, tid database.TenantID, actor organizations.Actor, requireReauth bool) error {
	if s.authz != nil {
		if _, err := s.authz.Authorize(ctx, tid, actor, organizations.PermSSOManage); err != nil {
			return ErrForbidden
		}
	}
	if requireReauth && !actor.LastAuthAt.IsZero() && s.clk.Now().UTC().Sub(actor.LastAuthAt) > organizations.ReauthWindow {
		return ErrReauthRequired
	}
	return nil
}

// CreateProvider validates input, encrypts secrets/keys, persists an OIDC or
// SAML 2.0 provider, and writes a secret-free audit log entry.
func (s *Service) CreateProvider(ctx context.Context, tid database.TenantID, actor organizations.Actor, in CreateProviderInput) (Provider, error) {
	if err := s.authorizeManage(ctx, tid, actor, true); err != nil {
		return Provider{}, err
	}
	in.Name = strings.TrimSpace(redaction.ScrubString(in.Name))
	if in.Name == "" || len(in.Name) > 120 {
		return Provider{}, fmt.Errorf("%w: name must be 1..120 chars", ErrInvalidInput)
	}
	if in.Kind != KindOIDC && in.Kind != KindSAML {
		return Provider{}, fmt.Errorf("%w: kind must be oidc or saml", ErrInvalidInput)
	}
	domains, err := normalizeDomains(in.Domains)
	if err != nil {
		return Provider{}, err
	}
	defaultRole := strings.TrimSpace(in.DefaultRole)
	if defaultRole == "" {
		defaultRole = organizations.RoleMember
	}
	if defaultRole != organizations.RoleAdmin && defaultRole != organizations.RoleMember && defaultRole != organizations.RoleViewer {
		return Provider{}, fmt.Errorf("%w: default_role must be admin, member, or viewer", ErrInvalidInput)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	jit := true
	if in.JITProvisioning != nil {
		jit = *in.JITProvisioning
	}

	orgUUID, err := uuid.Parse(tid.String())
	if err != nil {
		return Provider{}, ErrInvalidInput
	}
	provID, err := uuid.NewV7()
	if err != nil {
		return Provider{}, err
	}

	var (
		oidcIssuer, oidcClientID *string
		oidcScopes               = []string{"openid", "email", "profile"}
		oidcSecretEnc            []byte
		samlIdPEntity, samlSSO   *string
		samlIdPCert              *string
		samlSPEntity, samlSPCert *string
		samlSPKeyEnc             []byte
	)

	if in.Kind == KindOIDC {
		if err := ValidateOIDCIssuer(in.OIDCIssuer, s.requireHTTPS); err != nil {
			return Provider{}, err
		}
		cid := strings.TrimSpace(in.OIDCClientID)
		if cid == "" || len(cid) > 256 {
			return Provider{}, fmt.Errorf("%w: oidc_client_id is required", ErrInvalidInput)
		}
		iss := strings.TrimRight(strings.TrimSpace(in.OIDCIssuer), "/")
		oidcIssuer = &iss
		oidcClientID = &cid
		if len(in.OIDCScopes) > 0 {
			oidcScopes = in.OIDCScopes
		}
		if strings.TrimSpace(in.OIDCClientCred) != "" {
			enc, eErr := s.cipher.Encrypt(ssoSecretScope(orgUUID.String(), provID.String(), "oidc_client_secret_encrypted"), []byte(in.OIDCClientCred))
			if eErr != nil {
				return Provider{}, eErr
			}
			oidcSecretEnc = enc
		}
	} else {
		if err := ValidateSAMLConfig(in.SAMLIdPEntityID, in.SAMLIdPSSOURL, in.SAMLIdPCertPEM, s.requireHTTPS); err != nil {
			return Provider{}, err
		}
		ie := strings.TrimSpace(in.SAMLIdPEntityID)
		iu := strings.TrimSpace(in.SAMLIdPSSOURL)
		ic := strings.TrimSpace(in.SAMLIdPCertPEM)
		spEnt := s.samlMetadataURL(provID.String())
		privPEM, certPEM, kErr := GenerateSPKeyAndCert(spEnt)
		if kErr != nil {
			return Provider{}, kErr
		}
		encKey, eErr := s.cipher.Encrypt(ssoSecretScope(orgUUID.String(), provID.String(), "saml_sp_private_key_encrypted"), privPEM)
		if eErr != nil {
			return Provider{}, eErr
		}
		certStr := string(certPEM)
		samlIdPEntity, samlSSO, samlIdPCert = &ie, &iu, &ic
		samlSPEntity, samlSPCert, samlSPKeyEnc = &spEnt, &certStr, encKey
	}

	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var out Provider
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		var count int
		if qErr := tx.QueryRow(ctx, `SELECT count(*) FROM sso_providers WHERE organization_id = $1`, orgUUID).Scan(&count); qErr != nil {
			return qErr
		}
		if count >= MaxProvidersPerOrg {
			return ErrQuotaExceeded
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO sso_providers (
				id, organization_id, name, kind, enabled, enforce_sso, jit_provisioning,
				default_role, domains, oidc_issuer, oidc_client_id, oidc_client_secret_encrypted,
				oidc_scopes, saml_idp_entity_id, saml_idp_sso_url, saml_idp_cert_pem,
				saml_sp_entity_id, saml_sp_private_key_encrypted, saml_sp_cert_pem, created_by
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7,
				$8, $9, $10, $11, $12,
				$13, $14, $15, $16,
				$17, $18, $19, $20
			)
			RETURNING id, organization_id, name, kind, enabled, enforce_sso, jit_provisioning,
			          default_role, domains, COALESCE(oidc_issuer, ''), COALESCE(oidc_client_id, ''),
			          oidc_scopes, (oidc_client_secret_encrypted IS NOT NULL),
			          COALESCE(saml_idp_entity_id, ''), COALESCE(saml_idp_sso_url, ''),
			          COALESCE(saml_idp_cert_pem, ''), COALESCE(saml_sp_entity_id, ''),
			          COALESCE(saml_sp_cert_pem, ''), created_at, updated_at
		`, provID, orgUUID, in.Name, in.Kind, enabled, in.EnforceSSO, jit,
			defaultRole, domains, oidcIssuer, oidcClientID, oidcSecretEnc,
			oidcScopes, samlIdPEntity, samlSSO, samlIdPCert,
			samlSPEntity, samlSPKeyEnc, samlSPCert, actorPtr)
		p, sErr := scanProvider(row)
		if sErr != nil {
			return sErr
		}
		out = p
		return writeSSOAuditTx(ctx, tx, &orgUUID, actor, "sso.provider_created", provID.String(), "success", map[string]any{
			"kind":    in.Kind,
			"domains": domains,
		})
	})
	return out, err
}

// ListProviders lists SSO providers for an organization without secrets.
func (s *Service) ListProviders(ctx context.Context, tid database.TenantID, actor organizations.Actor) ([]Provider, error) {
	if err := s.authorizeManage(ctx, tid, actor, false); err != nil {
		return nil, err
	}
	orgUUID, _ := uuid.Parse(tid.String())
	var out []Provider
	err := database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, organization_id, name, kind, enabled, enforce_sso, jit_provisioning,
			       default_role, domains, COALESCE(oidc_issuer, ''), COALESCE(oidc_client_id, ''),
			       oidc_scopes, (oidc_client_secret_encrypted IS NOT NULL),
			       COALESCE(saml_idp_entity_id, ''), COALESCE(saml_idp_sso_url, ''),
			       COALESCE(saml_idp_cert_pem, ''), COALESCE(saml_sp_entity_id, ''),
			       COALESCE(saml_sp_cert_pem, ''), created_at, updated_at
			FROM sso_providers
			WHERE organization_id = $1
			ORDER BY created_at DESC
		`, orgUUID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		out = make([]Provider, 0)
		for rows.Next() {
			p, sErr := scanProvider(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteProvider removes an SSO provider and logs the audit event.
func (s *Service) DeleteProvider(ctx context.Context, tid database.TenantID, actor organizations.Actor, providerID string) error {
	if err := s.authorizeManage(ctx, tid, actor, true); err != nil {
		return err
	}
	orgUUID, _ := uuid.Parse(tid.String())
	provUUID, err := uuid.Parse(providerID)
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		tag, dErr := tx.Exec(ctx, `DELETE FROM sso_providers WHERE organization_id = $1 AND id = $2`, orgUUID, provUUID)
		if dErr != nil {
			return dErr
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return writeSSOAuditTx(ctx, tx, &orgUUID, actor, "sso.provider_deleted", providerID, "success", nil)
	})
}

// DiscoverByEmail looks up an enabled SSO provider for the email's domain via
// SECURITY DEFINER lookup_sso_provider_by_domain (no secrets exposed).
func (s *Service) DiscoverByEmail(ctx context.Context, email string) (DiscoveryResult, error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || !domainRe.MatchString(parts[1]) {
		return DiscoveryResult{}, ErrNotFound
	}
	var res DiscoveryResult
	var pid, oid uuid.UUID
	err := s.pool.QueryRow(ctx, `
		SELECT provider_id, organization_id, name, kind
		FROM lookup_sso_provider_by_domain($1)
	`, parts[1]).Scan(&pid, &oid, &res.Name, &res.Kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return DiscoveryResult{}, ErrNotFound
	}
	if err != nil {
		return DiscoveryResult{}, err
	}
	res.ProviderID = pid.String()
	res.OrganizationID = oid.String()
	return res, nil
}

// BeginOIDCLogin starts SP-initiated OIDC authentication and returns the redirect URL.
func (s *Service) BeginOIDCLogin(ctx context.Context, providerID string) (string, error) {
	lp, err := s.loadProviderForLogin(ctx, providerID, KindOIDC)
	if err != nil {
		return "", err
	}
	return StartOIDC(
		ctx, s.httpClient, s.stateStore,
		lp.id.String(), lp.orgID.String(),
		lp.oidcIssuer, lp.oidcClientID, lp.oidcScopes,
		s.oidcCallbackURL(lp.id.String()),
	)
}

// HandleOIDCCallback verifies the OIDC callback and issues a Vigia session.
func (s *Service) HandleOIDCCallback(ctx context.Context, providerID, code, state string, ipPrefix, userAgent *string, requestID string) (LoginResult, error) {
	lp, err := s.loadProviderForLogin(ctx, providerID, KindOIDC)
	if err != nil {
		return LoginResult{}, err
	}
	verified, err := CompleteOIDC(
		ctx, s.httpClient, s.stateStore,
		lp.id.String(), lp.orgID.String(),
		lp.oidcIssuer, lp.oidcClientID, lp.oidcClientSecret,
		s.oidcCallbackURL(lp.id.String()),
		code, state,
	)
	if err != nil {
		return LoginResult{}, err
	}
	return s.provisionAndIssueSession(ctx, lp, verified, ipPrefix, userAgent, requestID)
}

// GetSAMLMetadataXML returns the SAML 2.0 SP Metadata XML for providerID.
func (s *Service) GetSAMLMetadataXML(ctx context.Context, providerID string) ([]byte, error) {
	lp, err := s.loadProviderForLogin(ctx, providerID, KindSAML)
	if err != nil {
		return nil, err
	}
	sp, err := BuildSAMLServiceProvider(
		lp.samlSPEntityID,
		s.samlACSURL(lp.id.String()),
		s.samlMetadataURL(lp.id.String()),
		lp.samlSPPrivKeyPEM,
		[]byte(lp.samlSPCertPEM),
		lp.samlIdPEntityID,
		lp.samlIdPSSOURL,
		lp.samlIdPCertPEM,
	)
	if err != nil {
		return nil, err
	}
	return xml.MarshalIndent(sp.Metadata(), "", "  ")
}

// BeginSAMLLogin generates a SAML AuthnRequest and returns the IdP redirect URL.
func (s *Service) BeginSAMLLogin(ctx context.Context, providerID string) (string, string, error) {
	lp, err := s.loadProviderForLogin(ctx, providerID, KindSAML)
	if err != nil {
		return "", "", err
	}
	sp, err := BuildSAMLServiceProvider(
		lp.samlSPEntityID,
		s.samlACSURL(lp.id.String()),
		s.samlMetadataURL(lp.id.String()),
		lp.samlSPPrivKeyPEM,
		[]byte(lp.samlSPCertPEM),
		lp.samlIdPEntityID,
		lp.samlIdPSSOURL,
		lp.samlIdPCertPEM,
	)
	if err != nil {
		return "", "", err
	}
	return StartSAML(ctx, sp, s.stateStore, lp.id.String(), lp.orgID.String(), lp.samlIdPSSOURL)
}

// HandleSAMLACS validates a SAMLResponse posted to ACS and issues a Vigia session.
func (s *Service) HandleSAMLACS(ctx context.Context, providerID, rawSAMLResponseB64 string, ipPrefix, userAgent *string, requestID string) (LoginResult, error) {
	lp, err := s.loadProviderForLogin(ctx, providerID, KindSAML)
	if err != nil {
		return LoginResult{}, err
	}
	acsStr := s.samlACSURL(lp.id.String())
	acsURL, err := url.Parse(acsStr)
	if err != nil {
		return LoginResult{}, err
	}
	sp, err := BuildSAMLServiceProvider(
		lp.samlSPEntityID,
		acsStr,
		s.samlMetadataURL(lp.id.String()),
		lp.samlSPPrivKeyPEM,
		[]byte(lp.samlSPCertPEM),
		lp.samlIdPEntityID,
		lp.samlIdPSSOURL,
		lp.samlIdPCertPEM,
	)
	if err != nil {
		return LoginResult{}, err
	}
	verified, err := CompleteSAML(
		ctx, sp, s.stateStore,
		lp.id.String(), lp.orgID.String(),
		rawSAMLResponseB64, *acsURL, s.clk.Now().UTC(),
	)
	if err != nil {
		return LoginResult{}, err
	}
	return s.provisionAndIssueSession(ctx, lp, verified, ipPrefix, userAgent, requestID)
}

type loadedProvider struct {
	id               uuid.UUID
	orgID            uuid.UUID
	kind             string
	enabled          bool
	jitProvisioning  bool
	defaultRole      string
	oidcIssuer       string
	oidcClientID     string
	oidcClientSecret string
	oidcScopes       []string
	samlIdPEntityID  string
	samlIdPSSOURL    string
	samlIdPCertPEM   string
	samlSPEntityID   string
	samlSPPrivKeyPEM []byte
	samlSPCertPEM    string
}

func (s *Service) loadProviderForLogin(ctx context.Context, providerID, expectedKind string) (loadedProvider, error) {
	provUUID, err := uuid.Parse(providerID)
	if err != nil {
		return loadedProvider{}, ErrNotFound
	}
	var (
		orgUUID uuid.UUID
		kind    string
		enabled bool
	)
	err = s.pool.QueryRow(ctx, `
		SELECT organization_id, kind, enabled
		FROM lookup_sso_provider_org($1)
	`, provUUID).Scan(&orgUUID, &kind, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return loadedProvider{}, ErrNotFound
	}
	if err != nil {
		return loadedProvider{}, err
	}
	if !enabled {
		return loadedProvider{}, ErrDisabled
	}
	if kind != expectedKind {
		return loadedProvider{}, ErrNotFound
	}
	tid, err := database.ParseTenantID(orgUUID.String())
	if err != nil {
		return loadedProvider{}, err
	}

	var (
		lp            loadedProvider
		oidcSecretEnc []byte
		samlKeyEnc    []byte
	)
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, organization_id, kind, enabled, jit_provisioning, default_role,
			       COALESCE(oidc_issuer, ''), COALESCE(oidc_client_id, ''), oidc_client_secret_encrypted,
			       oidc_scopes, COALESCE(saml_idp_entity_id, ''), COALESCE(saml_idp_sso_url, ''),
			       COALESCE(saml_idp_cert_pem, ''), COALESCE(saml_sp_entity_id, ''),
			       saml_sp_private_key_encrypted, COALESCE(saml_sp_cert_pem, '')
			FROM sso_providers
			WHERE organization_id = $1 AND id = $2
		`, orgUUID, provUUID).Scan(
			&lp.id, &lp.orgID, &lp.kind, &lp.enabled, &lp.jitProvisioning, &lp.defaultRole,
			&lp.oidcIssuer, &lp.oidcClientID, &oidcSecretEnc, &lp.oidcScopes,
			&lp.samlIdPEntityID, &lp.samlIdPSSOURL, &lp.samlIdPCertPEM,
			&lp.samlSPEntityID, &samlKeyEnc, &lp.samlSPCertPEM,
		)
	})
	if err != nil {
		return loadedProvider{}, err
	}
	if len(oidcSecretEnc) > 0 {
		plain, dErr := s.cipher.Decrypt(ssoSecretScope(orgUUID.String(), provUUID.String(), "oidc_client_secret_encrypted"), oidcSecretEnc)
		if dErr != nil {
			return loadedProvider{}, dErr
		}
		lp.oidcClientSecret = string(plain)
	}
	if len(samlKeyEnc) > 0 {
		plain, dErr := s.cipher.Decrypt(ssoSecretScope(orgUUID.String(), provUUID.String(), "saml_sp_private_key_encrypted"), samlKeyEnc)
		if dErr != nil {
			return loadedProvider{}, dErr
		}
		lp.samlSPPrivKeyPEM = plain
	}
	return lp, nil
}

func (s *Service) provisionAndIssueSession(
	ctx context.Context,
	lp loadedProvider,
	id VerifiedIdentity,
	ipPrefix, userAgent *string,
	requestID string,
) (LoginResult, error) {
	if s.sessions == nil {
		return LoginResult{}, ErrServiceUnavailable
	}
	tid, err := database.ParseTenantID(lp.orgID.String())
	if err != nil {
		return LoginResult{}, err
	}

	now := s.clk.Now().UTC()
	sessToken, tokHash, err := s.sessions.NewToken()
	if err != nil {
		return LoginResult{}, err
	}
	csrfToken, csrfHash, err := s.sessions.NewCSRFToken()
	if err != nil {
		return LoginResult{}, err
	}
	sessID, err := uuid.NewV7()
	if err != nil {
		return LoginResult{}, err
	}
	expiresAt := now.Add(session.DefaultIdleTTL)
	absExpiresAt := now.Add(session.DefaultAbsoluteTTL)

	var userUUID uuid.UUID
	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		// 1. Check existing sso_identities binding by immutable external subject.
		qErr := tx.QueryRow(ctx, `
			SELECT user_id FROM sso_identities
			WHERE organization_id = $1 AND provider_id = $2 AND external_subject = $3
		`, lp.orgID, lp.id, id.Subject).Scan(&userUUID)

		if errors.Is(qErr, pgx.ErrNoRows) {
			// 2. Try matching verified email on existing Vigia user.
			uErr := tx.QueryRow(ctx, `
				SELECT id FROM users WHERE lower(email) = lower($1) AND status = 'active'
			`, id.Email).Scan(&userUUID)
			if errors.Is(uErr, pgx.ErrNoRows) {
				if !lp.jitProvisioning {
					return ErrJITDisabled
				}
				userUUID, err = uuid.NewV7()
				if err != nil {
					return err
				}
				displayName := id.Name
				if displayName == "" {
					displayName = strings.Split(id.Email, "@")[0]
				}
				if len(displayName) > 120 {
					displayName = displayName[:120]
				}
				// SSO-only user gets unusable random marker as password_hash.
				if _, iErr := tx.Exec(ctx, `
					INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
					VALUES ($1, $2, $3, '!sso-only', 'active', $4)
				`, userUUID, id.Email, displayName, now); iErr != nil {
					return iErr
				}
			} else if uErr != nil {
				return uErr
			}

			identID, _ := uuid.NewV7()
			if _, iErr := tx.Exec(ctx, `
				INSERT INTO sso_identities (id, organization_id, provider_id, user_id, external_subject, external_email, last_login_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
			`, identID, lp.orgID, lp.id, userUUID, id.Subject, id.Email, now); iErr != nil {
				return iErr
			}
		} else if qErr != nil {
			return qErr
		} else {
			_, _ = tx.Exec(ctx, `
				UPDATE sso_identities SET last_login_at = $4, external_email = $5
				WHERE organization_id = $1 AND provider_id = $2 AND external_subject = $3
			`, lp.orgID, lp.id, id.Subject, now, id.Email)
		}

		// 3. Ensure organization membership (JIT provisioning when enabled).
		var exists bool
		if mErr := tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM memberships WHERE organization_id = $1 AND user_id = $2 AND status = 'active')
		`, lp.orgID, userUUID).Scan(&exists); mErr != nil {
			return mErr
		}
		if !exists {
			if !lp.jitProvisioning {
				return ErrJITDisabled
			}
			memID, _ := uuid.NewV7()
			if _, iErr := tx.Exec(ctx, `
				INSERT INTO memberships (id, organization_id, user_id, role, status)
				VALUES ($1, $2, $3, $4, 'active')
				ON CONFLICT (organization_id, user_id) DO UPDATE SET status = 'active', updated_at = now()
			`, memID, lp.orgID, userUUID, lp.defaultRole); iErr != nil {
				return iErr
			}
		}

		// 4. Create Vigia session (reuses Phase 1 sessions table).
		if _, sErr := tx.Exec(ctx, `
			INSERT INTO sessions (
				id, user_id, token_hash, csrf_token_hash, last_auth_at,
				expires_at, absolute_expires_at, ip_prefix, user_agent, mfa_pending
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, false)
		`, sessID, userUUID, tokHash, csrfHash, now, expiresAt, absExpiresAt, ipPrefix, userAgent); sErr != nil {
			return sErr
		}

		actor := organizations.Actor{
			UserID:    userUUID.String(),
			Email:     id.Email,
			IPPrefix:  ipPrefix,
			UserAgent: userAgent,
			RequestID: requestID,
		}
		return writeSSOAuditTx(ctx, tx, &lp.orgID, actor, "auth.sso_login", lp.id.String(), "success", map[string]any{
			"kind": lp.kind,
		})
	})
	if err != nil {
		return LoginResult{}, err
	}

	return LoginResult{
		UserID:         userUUID.String(),
		OrganizationID: lp.orgID.String(),
		Email:          id.Email,
		SessionToken:   sessToken,
		CSRFToken:      csrfToken,
		ExpiresAt:      expiresAt,
	}, nil
}

func (s *Service) oidcCallbackURL(providerID string) string {
	return s.publicAppURL + "/api/v1/auth/sso/oidc/" + providerID + "/callback"
}

func (s *Service) samlACSURL(providerID string) string {
	return s.publicAppURL + "/api/v1/auth/sso/saml/" + providerID + "/acs"
}

func (s *Service) samlMetadataURL(providerID string) string {
	return s.publicAppURL + "/api/v1/auth/sso/saml/" + providerID + "/metadata"
}

func normalizeDomains(raw []string) ([]string, error) {
	if len(raw) == 0 || len(raw) > 20 {
		return nil, fmt.Errorf("%w: domains must contain 1..20 valid domain names", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		clean := strings.ToLower(strings.TrimSpace(d))
		if !domainRe.MatchString(clean) {
			return nil, fmt.Errorf("%w: invalid domain %q", ErrInvalidInput, d)
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	return out, nil
}

func writeSSOAuditTx(ctx context.Context, tx pgx.Tx, orgID *uuid.UUID, actor organizations.Actor, action, resourceID, result string, meta map[string]any) error {
	aid, err := uuid.NewV7()
	if err != nil {
		return err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}
	reqID := strings.TrimSpace(actor.RequestID)
	if reqID == "" {
		reqID = "req_internal"
	}
	if meta == nil {
		meta = map[string]any{}
	}
	metaBytes, _ := json.Marshal(meta)
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			id, organization_id, actor_type, actor_id, action,
			resource_type, resource_id, result, ip_prefix, user_agent, request_id, changes
		) VALUES ($1, $2, 'user', $3, $4, 'sso_provider', $5, $6, $7, $8, $9, $10)
	`, aid, orgID, actorPtr, action, resourceID, result, actor.IPPrefix, actor.UserAgent, reqID, metaBytes)
	return err
}

type providerScanner interface {
	Scan(dest ...any) error
}

func scanProvider(row providerScanner) (Provider, error) {
	var (
		p       Provider
		id, oid uuid.UUID
		domains []string
		scopes  []string
	)
	if err := row.Scan(
		&id, &oid, &p.Name, &p.Kind, &p.Enabled, &p.EnforceSSO, &p.JITProvisioning,
		&p.DefaultRole, &domains, &p.OIDCIssuer, &p.OIDCClientID, &scopes, &p.HasClientSecret,
		&p.SAMLIdPEntityID, &p.SAMLIdPSSOURL, &p.SAMLIdPCertPEM, &p.SAMLSPEntityID,
		&p.SAMLSPCertPEM, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return Provider{}, err
	}
	p.ID = id.String()
	p.OrganizationID = oid.String()
	p.Domains = domains
	if p.Kind == KindOIDC {
		p.OIDCScopes = scopes
	}
	return p, nil
}
