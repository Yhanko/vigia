package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso/idp"
	"github.com/Yhanko/vigia/internal/modules/sso/oidc"
	"github.com/Yhanko/vigia/internal/modules/sso/saml"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"

	StatusActive   = "active"
	StatusDisabled = "disabled"

	maxDomains   = 20
	reauthWindow = organizations.ReauthWindow
	// domainGrace is how long a verified domain survives without its DNS record.
	domainGrace = 7 * 24 * time.Hour

	basePath = "/api/v1/auth/sso"
)

// Authorizer checks the permission of a member of the organization.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// SessionIssuer opens the session once the identity is accepted.
type SessionIssuer interface {
	LoginFederated(ctx context.Context, userID string, authenticatedAt time.Time, meta identity.RequestMeta) (identity.AuthResult, error)
}

// PasswordHasher creates the unusable password of new accounts.
type PasswordHasher interface {
	Hash(ctx context.Context, plain string) (string, error)
}

// Cipher encrypts the OIDC client secret (ADR-015).
type Cipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, envelope []byte) ([]byte, error)
}

// Mailer sends the notice of a newly linked account.
type Mailer interface {
	Send(ctx context.Context, to, subject, textBody string) error
}

// RateLimiter limits the public endpoints.
type RateLimiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (ratelimit.Result, error)
}

// Config holds the dependencies of Service. Only Mailer and Logger are optional.
type Config struct {
	Pool       *pgxpool.Pool
	Redis      redis.Cmdable
	Authorizer Authorizer
	Sessions   SessionIssuer
	Hasher     PasswordHasher
	Cipher     Cipher
	Quota      organizations.MemberQuotaChecker
	Limiter    RateLimiter
	HTTP       oidc.Doer // must be the ssrf client
	DNS        TXTResolver
	Mailer     Mailer
	AppURL     string
	Clock      clock.Clock
	Logger     *slog.Logger
}

// Service implements SSO administration and login.
type Service struct {
	cfg    Config
	q      *sqlcgen.Queries
	state  stateStore
	appURL string
}

// NewService validates cfg and builds a Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.Pool == nil || cfg.Redis == nil || cfg.Authorizer == nil || cfg.Sessions == nil || cfg.Hasher == nil ||
		cfg.Cipher == nil || cfg.Quota == nil || cfg.Limiter == nil || cfg.HTTP == nil || cfg.DNS == nil {
		return nil, errors.New("sso: a required dependency is missing")
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.AppURL), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("sso: APP_URL must be an absolute URL")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{cfg: cfg, q: sqlcgen.New(cfg.Pool), state: stateStore{rdb: cfg.Redis}, appURL: u.String()}, nil
}

// ServiceProvider holds what the customer enters at the identity provider.
type ServiceProvider struct {
	OIDCRedirectURI string `json:"oidc_redirect_uri"`
	SAMLEntityID    string `json:"saml_entity_id"`
	SAMLACSURL      string `json:"saml_acs_url"`
}

// Connection is the SSO configuration of an organization. It never contains the
// client secret.
type Connection struct {
	ID               string        `json:"id"`
	Protocol         string        `json:"protocol"`
	Status           string        `json:"status"`
	DefaultRole      string        `json:"default_role"`
	OIDCIssuer       string        `json:"oidc_issuer,omitempty"`
	OIDCClientID     string        `json:"oidc_client_id,omitempty"`
	SAMLIDPEntityID  string        `json:"saml_idp_entity_id,omitempty"`
	SAMLSSOURL       string        `json:"saml_sso_url,omitempty"`
	SAMLCertificates []Certificate `json:"saml_certificates,omitempty"`
	Tested           bool          `json:"tested"` // this exact configuration passed a test
	UpdatedAt        time.Time     `json:"updated_at"`
}

// Certificate describes a configured SAML signing certificate.
type Certificate struct {
	PEM         string    `json:"pem"`
	Fingerprint string    `json:"fingerprint"` // SHA-256, hexadecimal
	ExpiresAt   time.Time `json:"expires_at"`
}

// Domain is an email domain of the organization.
type Domain struct {
	ID           string     `json:"id"`
	Domain       string     `json:"domain"`
	RecordName   string     `json:"record_name"`
	RecordValue  string     `json:"record_value"`
	VerifiedAt   *time.Time `json:"verified_at,omitempty"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
}

// Settings is everything shown to the owner.
type Settings struct {
	ServiceProvider ServiceProvider `json:"service_provider"`
	Connection      *Connection     `json:"connection,omitempty"`
	Domains         []Domain        `json:"domains"`
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

func (s *Service) serviceProvider(orgID string) ServiceProvider {
	return ServiceProvider{
		OIDCRedirectURI: s.appURL + basePath + "/oidc/callback",
		// One entity ID per organization: an assertion for one is never valid for another.
		SAMLEntityID: s.appURL + basePath + "/saml/" + orgID,
		SAMLACSURL:   s.appURL + basePath + "/saml/acs",
	}
}

func secretScope(orgID, connectionID string) crypto.Scope {
	return crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: orgID, Table: "sso_connections",
		Column: "oidc_client_secret_encrypted", RecordID: connectionID}
}

func (s *Service) oidcClient(c sqlcgen.SsoConnection) (*oidc.Client, error) {
	orgID := c.OrganizationID.String()
	secret, err := s.cfg.Cipher.Decrypt(secretScope(orgID, c.ID.String()), c.OidcClientSecretEncrypted)
	if err != nil {
		return nil, fmt.Errorf("sso: decrypt client secret: %w", err)
	}
	return oidc.New(oidc.Config{Issuer: deref(c.OidcIssuer), ClientID: deref(c.OidcClientID), ClientSecret: string(secret),
		RedirectURL: s.serviceProvider(orgID).OIDCRedirectURI}, s.cfg.HTTP, s.now)
}

func (s *Service) samlClient(c sqlcgen.SsoConnection) (*saml.Client, error) {
	certs, err := saml.ParseCertificates(deref(c.SamlCertificates))
	if err != nil {
		return nil, err
	}
	sp := s.serviceProvider(c.OrganizationID.String())
	return saml.New(saml.Config{SPEntityID: sp.SAMLEntityID, ACSURL: sp.SAMLACSURL, IDPEntityID: deref(c.SamlIdpEntityID),
		IDPSSOURL: deref(c.SamlSsoUrl), Certificates: certs}, s.now)
}

// tenantTx runs fn in a transaction restricted to the organization.
func (s *Service) tenantTx(ctx context.Context, tid database.TenantID, fn func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error) error {
	org, err := toUUID(tid.String())
	if err != nil {
		return err
	}
	return database.WithTenantTx(ctx, s.cfg.Pool, tid, func(tx pgx.Tx) error { return fn(tx, s.q.WithTx(tx), org) })
}

type auditEntry struct {
	action, resourceType, resourceID string
	changes                          map[string]any
}

// audit fails the transaction if the entry cannot be written: no change to SSO
// may happen without a trace.
func audit(ctx context.Context, q *sqlcgen.Queries, org pgtype.UUID, actorID string, meta auditMeta, e auditEntry) error {
	actor, err := toUUID(actorID)
	if err != nil {
		return err
	}
	changes := []byte("{}")
	if len(e.changes) > 0 {
		if changes, err = json.Marshal(e.changes); err != nil {
			return fmt.Errorf("sso: encode audit entry: %w", err)
		}
	}
	reqID := meta.requestID
	if reqID == "" {
		reqID = "unknown"
	}
	actorType := "user"
	if actorID == "" {
		actorType = "system"
	}
	if err := q.InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID: newUUID(), OrganizationID: org, ActorType: actorType, ActorID: actor, Action: e.action,
		ResourceType: e.resourceType, ResourceID: &e.resourceID, Result: "success",
		IpPrefix: meta.ipPrefix, UserAgent: meta.userAgent, RequestID: reqID, Changes: changes,
	}); err != nil {
		return fmt.Errorf("sso: write audit entry: %w", err)
	}
	return nil
}

type auditMeta struct {
	requestID           string
	ipPrefix, userAgent *string
}

func actorMeta(a organizations.Actor) auditMeta {
	return auditMeta{requestID: a.RequestID, ipPrefix: a.IPPrefix, userAgent: a.UserAgent}
}

func (s *Service) rateLimit(ctx context.Context, key string, limit int, window time.Duration) error {
	res, err := s.cfg.Limiter.Allow(ctx, key, limit, window)
	if err != nil {
		s.cfg.Logger.Error("sso rate limiter unavailable; failing closed", "error", err)
		return ErrServiceUnavailable
	}
	if !res.Allowed {
		return &RateLimitError{Result: res}
	}
	return nil
}

func (s *Service) sendMail(ctx context.Context, to, subject, body string) {
	if s.cfg.Mailer == nil {
		return
	}
	if err := s.cfg.Mailer.Send(ctx, to, subject, body); err != nil {
		s.cfg.Logger.Warn("failed to send sso email", "subject", subject, "error", err)
	}
}

// userError reports whether err was caused by the provider or the user, so it is
// logged as a warning and not as a failure of Vigia.
func userError(err error) bool {
	for _, target := range []error{idp.ErrRejected, idp.ErrUnavailable, ErrLoginExpired, ErrDomainNotAllowed, ErrNotAvailable} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func newUUID() pgtype.UUID { return pgtype.UUID{Bytes: uuid.New(), Valid: true} }

// toUUID converts an empty string to NULL.
func toUUID(raw string) (pgtype.UUID, error) {
	if raw == "" {
		return pgtype.UUID{}, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("sso: invalid id: %w", err)
	}
	return pgtype.UUID{Bytes: id, Valid: true}, nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
