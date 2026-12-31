package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso/idp"
	"github.com/Yhanko/vigia/internal/modules/sso/saml"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// ConnectionInput is the configuration sent by the owner.
type ConnectionInput struct {
	Protocol         string
	DefaultRole      string
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string // empty keeps the stored secret
	SAMLIDPEntityID  string
	SAMLSSOURL       string
	SAMLCertificates string
}

// authorizeRead allows owners. authorizeWrite also asks for a recent login.
func (s *Service) authorizeRead(ctx context.Context, tid database.TenantID, actor organizations.Actor) error {
	_, err := s.cfg.Authorizer.Authorize(ctx, tid, actor, organizations.PermSSOManage)
	return err
}

func (s *Service) authorizeWrite(ctx context.Context, tid database.TenantID, actor organizations.Actor) error {
	if err := s.authorizeRead(ctx, tid, actor); err != nil {
		return err
	}
	if s.now().Sub(actor.LastAuthAt) > reauthWindow {
		return ErrReauthRequired
	}
	return nil
}

// GetSettings returns the configuration and what to enter at the provider.
func (s *Service) GetSettings(ctx context.Context, tid database.TenantID, actor organizations.Actor) (Settings, error) {
	if err := s.authorizeRead(ctx, tid, actor); err != nil {
		return Settings{}, err
	}
	out := Settings{ServiceProvider: s.serviceProvider(tid.String()), Domains: []Domain{}}
	err := s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		row, err := q.GetSSOConnection(ctx, org)
		switch {
		case err == nil:
			c := toConnection(row)
			out.Connection = &c
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("sso: get connection: %w", err)
		}
		domains, err := q.ListSSODomains(ctx, org)
		if err != nil {
			return fmt.Errorf("sso: list domains: %w", err)
		}
		for _, d := range domains {
			out.Domains = append(out.Domains, toDomain(d))
		}
		return nil
	})
	return out, err
}

type connectionFields struct {
	issuer, clientID, entityID, ssoURL, certs *string
	secret                                    string
}

func validateConnection(in ConnectionInput) (connectionFields, error) {
	var f connectionFields
	invalid := func(field, msg string) (connectionFields, error) {
		return connectionFields{}, &ValidationError{Field: field, Message: msg}
	}
	if in.DefaultRole != organizations.RoleViewer && in.DefaultRole != organizations.RoleMember {
		return invalid("default_role", "must be viewer or member")
	}
	switch in.Protocol {
	case ProtocolOIDC:
		issuer, clientID := strings.TrimSpace(in.OIDCIssuer), strings.TrimSpace(in.OIDCClientID)
		if u, err := idp.ValidateHTTPSURL(issuer); err != nil || u.RawQuery != "" || u.ForceQuery || len(issuer) > 512 {
			return invalid("oidc_issuer", "must be an https URL without query or fragment")
		}
		if clientID == "" || len(clientID) > 255 {
			return invalid("oidc_client_id", "is required, with at most 255 characters")
		}
		if len(in.OIDCClientSecret) > 1024 {
			return invalid("oidc_client_secret", "must have at most 1024 characters")
		}
		f.issuer, f.clientID, f.secret = &issuer, &clientID, in.OIDCClientSecret
	case ProtocolSAML:
		entityID, ssoURL := strings.TrimSpace(in.SAMLIDPEntityID), strings.TrimSpace(in.SAMLSSOURL)
		if entityID == "" || len(entityID) > 1024 {
			return invalid("saml_idp_entity_id", "is required, with at most 1024 characters")
		}
		if _, err := idp.ValidateHTTPSURL(ssoURL); err != nil || len(ssoURL) > 2048 {
			return invalid("saml_sso_url", "must be an https URL")
		}
		if len(in.SAMLCertificates) > 32<<10 {
			return invalid("saml_certificates", "is too large")
		}
		certs, err := saml.ParseCertificates(in.SAMLCertificates)
		if err != nil {
			return invalid("saml_certificates", strings.TrimPrefix(err.Error(), "saml: "))
		}
		// Stored in canonical form, so that whitespace is not a configuration change.
		var b strings.Builder
		for _, c := range certs {
			b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		normalized := b.String()
		f.entityID, f.ssoURL, f.certs = &entityID, &ssoURL, &normalized
	default:
		return invalid("protocol", "must be oidc or saml")
	}
	return f, nil
}

// SaveConnection creates or replaces the configuration. Any change to the
// identity provider disables the connection until it passes a new test; a change
// of who identifies the users also removes the linked identities, because the
// same subject at another provider is another person.
func (s *Service) SaveConnection(ctx context.Context, tid database.TenantID, actor organizations.Actor, in ConnectionInput) (Connection, error) {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return Connection{}, err
	}
	f, err := validateConnection(in)
	if err != nil {
		return Connection{}, err
	}
	var out Connection
	err = s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		old, err := q.GetSSOConnectionForUpdate(ctx, org)
		if errors.Is(err, pgx.ErrNoRows) {
			row, err := s.createConnection(ctx, q, org, tid, in, f)
			if err != nil {
				return err
			}
			out = toConnection(row)
			return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.connection_created", "sso_connection", out.ID,
				map[string]any{"protocol": in.Protocol, "default_role": in.DefaultRole}})
		}
		if err != nil {
			return fmt.Errorf("sso: get connection: %w", err)
		}

		secret := old.OidcClientSecretEncrypted
		if in.Protocol != ProtocolOIDC {
			secret = nil
		}
		identityChanged := old.Protocol != in.Protocol || deref(old.OidcIssuer) != deref(f.issuer) ||
			deref(old.OidcClientID) != deref(f.clientID) || deref(old.SamlIdpEntityID) != deref(f.entityID)
		if in.Protocol == ProtocolOIDC && f.secret == "" && identityChanged {
			// Otherwise the stored secret could be sent to a server of the owner's choice.
			return &ValidationError{Field: "oidc_client_secret", Message: "is required when the provider changes"}
		}
		if f.secret != "" {
			if secret, err = s.cfg.Cipher.Encrypt(secretScope(tid.String(), old.ID.String()), []byte(f.secret)); err != nil {
				return fmt.Errorf("sso: encrypt client secret: %w", err)
			}
		}
		configChanged := identityChanged || f.secret != "" || deref(old.SamlSsoUrl) != deref(f.ssoURL) ||
			deref(old.SamlCertificates) != deref(f.certs)
		status, version := old.Status, old.ConfigVersion
		if configChanged {
			status, version = StatusDisabled, version+1
		}
		if identityChanged {
			if _, err := q.DeleteSSOIdentities(ctx, sqlcgen.DeleteSSOIdentitiesParams{OrganizationID: org, ConnectionID: old.ID}); err != nil {
				return fmt.Errorf("sso: delete identities: %w", err)
			}
		}
		row, err := q.UpdateSSOConnection(ctx, sqlcgen.UpdateSSOConnectionParams{
			OrganizationID: org, Protocol: in.Protocol, Status: status, DefaultRole: in.DefaultRole,
			OidcIssuer: f.issuer, OidcClientID: f.clientID, OidcClientSecretEncrypted: secret,
			SamlIdpEntityID: f.entityID, SamlSsoUrl: f.ssoURL, SamlCertificates: f.certs,
			ConfigVersion: version, Now: ts(s.now()),
		})
		if err != nil {
			return fmt.Errorf("sso: update connection: %w", err)
		}
		out = toConnection(row)
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.connection_updated", "sso_connection", out.ID,
			map[string]any{"protocol": in.Protocol, "default_role": in.DefaultRole, "provider_changed": identityChanged, "disabled_until_tested": configChanged}})
	})
	return out, err
}

func (s *Service) createConnection(ctx context.Context, q *sqlcgen.Queries, org pgtype.UUID, tid database.TenantID, in ConnectionInput, f connectionFields) (sqlcgen.SsoConnection, error) {
	id := newUUID()
	var secret []byte
	if in.Protocol == ProtocolOIDC {
		if f.secret == "" {
			return sqlcgen.SsoConnection{}, &ValidationError{Field: "oidc_client_secret", Message: "is required"}
		}
		var err error
		if secret, err = s.cfg.Cipher.Encrypt(secretScope(tid.String(), id.String()), []byte(f.secret)); err != nil {
			return sqlcgen.SsoConnection{}, fmt.Errorf("sso: encrypt client secret: %w", err)
		}
	}
	row, err := q.CreateSSOConnection(ctx, sqlcgen.CreateSSOConnectionParams{
		ID: id, OrganizationID: org, Protocol: in.Protocol, DefaultRole: in.DefaultRole,
		OidcIssuer: f.issuer, OidcClientID: f.clientID, OidcClientSecretEncrypted: secret,
		SamlIdpEntityID: f.entityID, SamlSsoUrl: f.ssoURL, SamlCertificates: f.certs,
	})
	if err != nil {
		return sqlcgen.SsoConnection{}, fmt.Errorf("sso: create connection: %w", err)
	}
	return row, nil
}

// DeleteConnection removes the configuration and the linked identities. Users,
// memberships and domains stay.
func (s *Service) DeleteConnection(ctx context.Context, tid database.TenantID, actor organizations.Actor) error {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return err
	}
	return s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		n, err := q.DeleteSSOConnection(ctx, org)
		if err != nil {
			return fmt.Errorf("sso: delete connection: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.connection_deleted", "sso_connection", tid.String(), nil})
	})
}

// SetActive turns SSO login on or off. Turning on requires a successful test of
// the current configuration and at least one verified domain.
func (s *Service) SetActive(ctx context.Context, tid database.TenantID, actor organizations.Actor, active bool) (Connection, error) {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return Connection{}, err
	}
	var out Connection
	err := s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		c, err := q.GetSSOConnectionForUpdate(ctx, org)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("sso: get connection: %w", err)
		}
		status, action := StatusDisabled, "sso.connection_disabled"
		if active {
			n, err := q.CountVerifiedSSODomains(ctx, org)
			if err != nil {
				return fmt.Errorf("sso: count domains: %w", err)
			}
			if n == 0 || c.TestedVersion == nil || *c.TestedVersion != c.ConfigVersion {
				return ErrNotReady
			}
			status, action = StatusActive, "sso.connection_enabled"
		}
		row, err := q.SetSSOConnectionStatus(ctx, sqlcgen.SetSSOConnectionStatusParams{OrganizationID: org, Status: status, Now: ts(s.now())})
		if err != nil {
			return fmt.Errorf("sso: set status: %w", err)
		}
		out = toConnection(row)
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{action, "sso_connection", out.ID, nil})
	})
	return out, err
}

// AddDomain registers a domain and returns the DNS record that proves control.
func (s *Service) AddDomain(ctx context.Context, tid database.TenantID, actor organizations.Actor, raw string) (Domain, error) {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return Domain{}, err
	}
	name, err := normalizeDomain(raw)
	if err != nil {
		return Domain{}, err
	}
	var out Domain
	err = s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		existing, err := q.ListSSODomains(ctx, org)
		if err != nil {
			return fmt.Errorf("sso: list domains: %w", err)
		}
		if len(existing) >= maxDomains {
			return ErrDomainLimit
		}
		row, err := q.CreateSSODomain(ctx, sqlcgen.CreateSSODomainParams{ID: newUUID(), OrganizationID: org, Domain: name, VerificationToken: newToken()})
		if isUniqueViolation(err) {
			return ErrDomainExists
		}
		if err != nil {
			return fmt.Errorf("sso: create domain: %w", err)
		}
		out = toDomain(row)
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.domain_added", "sso_domain", out.ID, map[string]any{"domain": name}})
	})
	return out, err
}

// VerifyDomain looks for the DNS record. The lookup runs outside the transaction.
func (s *Service) VerifyDomain(ctx context.Context, tid database.TenantID, actor organizations.Actor, domainID string) (Domain, error) {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return Domain{}, err
	}
	if err := s.rateLimit(ctx, "sso:verify:org:"+tid.String(), 30, rateWindow); err != nil {
		return Domain{}, err
	}
	d, err := s.getDomain(ctx, tid, domainID)
	if err != nil {
		return Domain{}, err
	}
	found, err := checkDNS(ctx, s.cfg.DNS, d.Domain, d.VerificationToken)
	if err != nil {
		return Domain{}, err
	}
	if !found {
		return Domain{}, ErrDNSRecordMissing
	}
	var out Domain
	err = s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		row, err := q.MarkSSODomainVerified(ctx, sqlcgen.MarkSSODomainVerifiedParams{OrganizationID: org, ID: d.ID, Now: ts(s.now())})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case isUniqueViolation(err):
			return ErrDomainTaken
		case err != nil:
			return fmt.Errorf("sso: verify domain: %w", err)
		}
		out = toDomain(row)
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.domain_verified", "sso_domain", out.ID, map[string]any{"domain": out.Domain}})
	})
	return out, err
}

// DeleteDomain stops accepting logins from the domain at once.
func (s *Service) DeleteDomain(ctx context.Context, tid database.TenantID, actor organizations.Actor, domainID string) error {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return err
	}
	id, err := toUUID(domainID)
	if err != nil {
		return ErrNotFound
	}
	return s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		n, err := q.DeleteSSODomain(ctx, sqlcgen.DeleteSSODomainParams{OrganizationID: org, ID: id})
		if err != nil {
			return fmt.Errorf("sso: delete domain: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return audit(ctx, q, org, actor.UserID, actorMeta(actor), auditEntry{"sso.domain_removed", "sso_domain", domainID, nil})
	})
}

func (s *Service) getDomain(ctx context.Context, tid database.TenantID, domainID string) (sqlcgen.SsoDomain, error) {
	id, err := toUUID(domainID)
	if err != nil {
		return sqlcgen.SsoDomain{}, ErrNotFound
	}
	var d sqlcgen.SsoDomain
	err = s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		var err error
		d, err = q.GetSSODomain(ctx, sqlcgen.GetSSODomainParams{OrganizationID: org, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return d, err
}

func toConnection(c sqlcgen.SsoConnection) Connection {
	out := Connection{
		ID: c.ID.String(), Protocol: c.Protocol, Status: c.Status, DefaultRole: c.DefaultRole,
		OIDCIssuer: deref(c.OidcIssuer), OIDCClientID: deref(c.OidcClientID),
		SAMLIDPEntityID: deref(c.SamlIdpEntityID), SAMLSSOURL: deref(c.SamlSsoUrl),
		Tested: c.TestedVersion != nil && *c.TestedVersion == c.ConfigVersion, UpdatedAt: c.UpdatedAt.Time.UTC(),
	}
	if c.SamlCertificates != nil {
		// Validated before it was stored, so an error here means no certificates to show.
		certs, _ := saml.ParseCertificates(*c.SamlCertificates)
		for _, cert := range certs {
			sum := sha256.Sum256(cert.Raw)
			out.SAMLCertificates = append(out.SAMLCertificates, Certificate{
				PEM:         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
				Fingerprint: hex.EncodeToString(sum[:]), ExpiresAt: cert.NotAfter.UTC(),
			})
		}
	}
	return out
}

func toDomain(d sqlcgen.SsoDomain) Domain {
	out := Domain{ID: uuid.UUID(d.ID.Bytes).String(), Domain: d.Domain, RecordName: dnsRecordPrefix + d.Domain, RecordValue: dnsValuePrefix + d.VerificationToken}
	if d.VerifiedAt.Valid {
		t := d.VerifiedAt.Time.UTC()
		out.VerifiedAt = &t
	}
	if d.FailingSince.Valid {
		t := d.FailingSince.Time.UTC()
		out.FailingSince = &t
	}
	return out
}
