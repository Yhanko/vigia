package sso

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso/idp"
	"github.com/Yhanko/vigia/internal/modules/sso/oidc"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

const (
	rateWindow = 15 * time.Minute
	// A whole office may share one address, so the limits per IP are generous.
	startLimitPerIP     = 100
	startLimitPerDomain = 600
	callbackLimitPerIP  = 100
	exchangeLimitPerIP  = 100
)

// Start is where to send the browser, and the token to keep in its cookie.
type Start struct {
	RedirectURL  string
	BrowserToken string
}

// StartLogin begins a login for the organization that owns the email domain.
// forceLogin asks the provider to authenticate the user again.
func (s *Service) StartLogin(ctx context.Context, email string, forceLogin bool, clientIP string) (Start, error) {
	if err := s.rateLimit(ctx, "sso:start:ip:"+clientIP, startLimitPerIP, rateWindow); err != nil {
		return Start{}, err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 1 || len(email) > 254 || !domainPattern.MatchString(email[at+1:]) {
		return Start{}, &ValidationError{Field: "email", Message: "must be a valid email address"}
	}
	domain := email[at+1:]
	if err := s.rateLimit(ctx, "sso:start:domain:"+domain, startLimitPerDomain, rateWindow); err != nil {
		return Start{}, err
	}
	var org pgtype.UUID
	err := s.cfg.Pool.QueryRow(ctx, "SELECT organization_id FROM lookup_sso_organization_by_domain($1)", domain).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) {
		return Start{}, ErrNotAvailable
	}
	if err != nil {
		return Start{}, fmt.Errorf("sso: lookup domain: %w", err)
	}
	tid, err := database.ParseTenantID(org.String())
	if err != nil {
		return Start{}, err
	}
	c, err := s.loadConnection(ctx, tid)
	if err != nil {
		return Start{}, err
	}
	if c.Status != StatusActive {
		return Start{}, ErrNotAvailable
	}
	browser := newToken()
	location, err := s.begin(ctx, c, loginRequest{BrowserHash: hashToken(browser)}, forceLogin)
	if err != nil {
		return Start{}, err
	}
	return Start{RedirectURL: location, BrowserToken: browser}, nil
}

// StartTest begins a login that only checks the configuration.
func (s *Service) StartTest(ctx context.Context, tid database.TenantID, actor organizations.Actor) (string, error) {
	if err := s.authorizeWrite(ctx, tid, actor); err != nil {
		return "", err
	}
	if err := s.rateLimit(ctx, "sso:test:org:"+tid.String(), 30, rateWindow); err != nil {
		return "", err
	}
	c, err := s.loadConnection(ctx, tid)
	if err != nil {
		return "", err
	}
	return s.begin(ctx, c, loginRequest{TestedBy: actor.UserID}, false)
}

func (s *Service) loadConnection(ctx context.Context, tid database.TenantID) (sqlcgen.SsoConnection, error) {
	var c sqlcgen.SsoConnection
	err := s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		var err error
		c, err = q.GetSSOConnection(ctx, org)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return c, err
}

func (s *Service) begin(ctx context.Context, c sqlcgen.SsoConnection, req loginRequest, forceLogin bool) (string, error) {
	state := newToken()
	req.OrgID, req.ConnectionID = c.OrganizationID.String(), c.ID.String()
	req.ConfigVersion, req.Protocol = c.ConfigVersion, c.Protocol
	var location string
	switch c.Protocol {
	case ProtocolOIDC:
		client, err := s.oidcClient(c)
		if err != nil {
			return "", err
		}
		req.Nonce, req.PKCEVerifier = newToken(), newToken()
		location, err = client.AuthURL(ctx, oidc.AuthRequest{State: state, Nonce: req.Nonce, PKCEVerifier: req.PKCEVerifier}, forceLogin)
		if err != nil {
			return "", err
		}
	case ProtocolSAML:
		client, err := s.samlClient(c)
		if err != nil {
			return "", err
		}
		location, req.SAMLRequestID, err = client.AuthURL(state, forceLogin)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("sso: unknown protocol %q", c.Protocol)
	}
	return location, s.state.save(ctx, requestPrefix, state, req, requestTTL)
}

// OIDCCallback holds the query parameters sent by the provider.
type OIDCCallback struct {
	State, Code, Issuer, Error string
}

// Outcome is the result of a callback: a code to exchange, or a finished test.
type Outcome struct {
	Code string
	Test bool
}

// CompleteOIDC validates the redirect from an OIDC provider.
func (s *Service) CompleteOIDC(ctx context.Context, cb OIDCCallback, clientIP string) (Outcome, error) {
	req, c, err := s.resume(ctx, cb.State, ProtocolOIDC, clientIP)
	if err != nil {
		return Outcome{Test: req.TestedBy != ""}, err
	}
	out := Outcome{Test: req.TestedBy != ""}
	if cb.Error != "" {
		return out, idp.Reject("the provider refused the login", nil)
	}
	// RFC 9207: detects a response that comes from another provider.
	if cb.Issuer != "" && cb.Issuer != deref(c.OidcIssuer) {
		return out, idp.Reject("callback issuer mismatch", nil)
	}
	client, err := s.oidcClient(c)
	if err != nil {
		return out, err
	}
	id, err := client.Exchange(ctx, cb.Code, oidc.AuthRequest{State: cb.State, Nonce: req.Nonce, PKCEVerifier: req.PKCEVerifier})
	if err != nil {
		return out, err
	}
	return s.finish(ctx, req, id)
}

// CompleteSAML validates the form posted by a SAML provider.
func (s *Service) CompleteSAML(ctx context.Context, samlResponse, relayState, clientIP string) (Outcome, error) {
	req, c, err := s.resume(ctx, relayState, ProtocolSAML, clientIP)
	if err != nil {
		return Outcome{Test: req.TestedBy != ""}, err
	}
	out := Outcome{Test: req.TestedBy != ""}
	client, err := s.samlClient(c)
	if err != nil {
		return out, err
	}
	id, err := client.Verify(samlResponse, req.SAMLRequestID, func(assertionID string, expiresAt time.Time) error {
		return s.state.consumeAssertion(ctx, req.ConnectionID, assertionID, expiresAt.Sub(s.now())+2*time.Minute)
	})
	if err != nil {
		return out, err
	}
	return s.finish(ctx, req, id)
}

// resume consumes the login request and loads the connection it was made for.
func (s *Service) resume(ctx context.Context, state, protocol, clientIP string) (loginRequest, sqlcgen.SsoConnection, error) {
	if err := s.rateLimit(ctx, "sso:callback:ip:"+clientIP, callbackLimitPerIP, rateWindow); err != nil {
		return loginRequest{}, sqlcgen.SsoConnection{}, err
	}
	var req loginRequest
	if err := s.state.take(ctx, requestPrefix, state, &req); err != nil {
		return loginRequest{}, sqlcgen.SsoConnection{}, err
	}
	if req.Protocol != protocol {
		return req, sqlcgen.SsoConnection{}, ErrLoginExpired
	}
	tid, err := database.ParseTenantID(req.OrgID)
	if err != nil {
		return req, sqlcgen.SsoConnection{}, err
	}
	c, err := s.loadConnection(ctx, tid)
	if errors.Is(err, ErrNotFound) {
		return req, c, ErrLoginExpired
	}
	if err != nil {
		return req, c, err
	}
	if c.ID.String() != req.ConnectionID || c.ConfigVersion != req.ConfigVersion || (req.TestedBy == "" && c.Status != StatusActive) {
		return req, c, ErrLoginExpired
	}
	return req, c, nil
}

func (s *Service) finish(ctx context.Context, req loginRequest, id idp.Identity) (Outcome, error) {
	if req.TestedBy != "" {
		return Outcome{Test: true}, s.recordTest(ctx, req, id)
	}
	code := newToken()
	err := s.state.save(ctx, codePrefix, code, loginGrant{OrgID: req.OrgID, ConnectionID: req.ConnectionID,
		ConfigVersion: req.ConfigVersion, BrowserHash: req.BrowserHash, Identity: id}, codeTTL)
	return Outcome{Code: code}, err
}

func (s *Service) recordTest(ctx context.Context, req loginRequest, id idp.Identity) error {
	tid, err := database.ParseTenantID(req.OrgID)
	if err != nil {
		return err
	}
	conn, err := toUUID(req.ConnectionID)
	if err != nil {
		return err
	}
	return s.tenantTx(ctx, tid, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		ok, err := q.IsVerifiedSSODomain(ctx, sqlcgen.IsVerifiedSSODomainParams{OrganizationID: org, Domain: emailDomain(id.Email)})
		if err != nil {
			return fmt.Errorf("sso: check domain: %w", err)
		}
		if !ok {
			return ErrDomainNotAllowed
		}
		n, err := q.MarkSSOConnectionTested(ctx, sqlcgen.MarkSSOConnectionTestedParams{OrganizationID: org, ID: conn, ConfigVersion: req.ConfigVersion, Now: ts(s.now())})
		if err != nil {
			return fmt.Errorf("sso: record test: %w", err)
		}
		if n == 0 {
			return ErrLoginExpired
		}
		return audit(ctx, q, org, req.TestedBy, auditMeta{}, auditEntry{"sso.connection_tested", "sso_connection", req.ConnectionID, nil})
	})
}

// Exchange turns the code into a session, if it is claimed by the browser that
// started the login. Nothing is created or linked before this point.
func (s *Service) Exchange(ctx context.Context, code, browserToken string, meta identity.RequestMeta) (identity.AuthResult, error) {
	if err := s.rateLimit(ctx, "sso:exchange:ip:"+meta.ClientIP, exchangeLimitPerIP, rateWindow); err != nil {
		return identity.AuthResult{}, err
	}
	var g loginGrant
	if err := s.state.take(ctx, codePrefix, code, &g); err != nil {
		return identity.AuthResult{}, err
	}
	if g.BrowserHash == "" || len(browserToken) != tokenLen ||
		subtle.ConstantTimeCompare([]byte(hashToken(browserToken)), []byte(g.BrowserHash)) != 1 {
		return identity.AuthResult{}, ErrLoginExpired
	}
	userID, err := s.provision(ctx, g, meta)
	if err != nil {
		return identity.AuthResult{}, err
	}
	return s.cfg.Sessions.LoginFederated(ctx, userID, g.Identity.AuthenticatedAt, meta)
}

// provision finds or creates the user, the link and the membership (ADR-040 §3.3).
func (s *Service) provision(ctx context.Context, g loginGrant, meta identity.RequestMeta) (string, error) {
	tid, err := database.ParseTenantID(g.OrgID)
	if err != nil {
		return "", err
	}
	// Hashed before the transaction, because Argon2id is slow on purpose. A real
	// hash of a discarded secret makes password logins take the usual time.
	unusable, err := s.cfg.Hasher.Hash(ctx, newToken())
	if err != nil {
		return "", fmt.Errorf("%w: hash password: %w", ErrServiceUnavailable, err)
	}
	var (
		userID, orgName string
		linked          bool
		am              = auditMeta{requestID: meta.RequestID}
	)
	if meta.UserAgent != "" {
		ua := strings.ToValidUTF8(strings.ReplaceAll(meta.UserAgent, "\x00", ""), "")
		if len(ua) > 200 {
			ua = strings.ToValidUTF8(ua[:200], "")
		}
		am.userAgent = &ua
	}
	err = s.tenantTx(ctx, tid, func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		o, err := q.GetOrganizationForSSO(ctx, org)
		if err != nil {
			return fmt.Errorf("sso: get organization: %w", err)
		}
		orgName = o.Name
		// The lock serializes logins of one organization with configuration changes,
		// and first logins of the same user with each other.
		c, err := q.GetSSOConnectionForUpdate(ctx, org)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLoginExpired
		}
		if err != nil {
			return fmt.Errorf("sso: get connection: %w", err)
		}
		if o.Status != "active" || c.Status != StatusActive || c.ID.String() != g.ConnectionID || c.ConfigVersion != g.ConfigVersion {
			return ErrLoginExpired
		}
		ok, err := q.IsVerifiedSSODomain(ctx, sqlcgen.IsVerifiedSSODomainParams{OrganizationID: org, Domain: emailDomain(g.Identity.Email)})
		if err != nil {
			return fmt.Errorf("sso: check domain: %w", err)
		}
		if !ok {
			return ErrDomainNotAllowed
		}
		user, isNew, err := s.linkUser(ctx, q, org, c.ID, g.Identity, unusable)
		if err != nil {
			return err
		}
		userID, linked = user.String(), isNew
		if err := s.ensureMembership(ctx, tx, q, org, user, c.DefaultRole, am); err != nil {
			return err
		}
		if !linked {
			return nil
		}
		return audit(ctx, q, org, userID, am, auditEntry{"sso.identity_linked", "user", userID, nil})
	})
	if err != nil {
		return "", err
	}
	if linked {
		s.sendMail(ctx, g.Identity.Email, "Single sign-on is now active on your Vigia account",
			fmt.Sprintf("Hello,\n\nYour Vigia account can now be accessed through the identity provider of %q.\n\nIf you do not work with this organization, contact support.\n",
				strings.Join(strings.Fields(orgName), " ")))
	}
	return userID, nil
}

// linkUser returns the user for the identity and whether the link is new.
func (s *Service) linkUser(ctx context.Context, q *sqlcgen.Queries, org, conn pgtype.UUID, id idp.Identity, unusableHash string) (pgtype.UUID, bool, error) {
	now := ts(s.now())
	link, err := q.GetSSOIdentityBySubject(ctx, sqlcgen.GetSSOIdentityBySubjectParams{OrganizationID: org, ConnectionID: conn, Subject: id.Subject})
	if err == nil {
		u, err := q.GetUserForSSOByID(ctx, link.UserID)
		if err != nil {
			return pgtype.UUID{}, false, fmt.Errorf("sso: get linked user: %w", err)
		}
		if u.Status != "active" {
			return pgtype.UUID{}, false, ErrAccessRemoved
		}
		if err := q.TouchSSOIdentity(ctx, sqlcgen.TouchSSOIdentityParams{OrganizationID: org, ID: link.ID, Now: now}); err != nil {
			return pgtype.UUID{}, false, fmt.Errorf("sso: update identity: %w", err)
		}
		return link.UserID, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, false, fmt.Errorf("sso: get identity: %w", err)
	}

	name := id.Name
	if name == "" {
		name, _, _ = strings.Cut(id.Email, "@")
	}
	var userID pgtype.UUID
	u, err := q.GetUserForSSOByEmail(ctx, id.Email)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		userID = newUUID()
		err := q.CreateSSOUser(ctx, sqlcgen.CreateSSOUserParams{ID: userID, Email: id.Email, Name: name, PasswordHash: unusableHash, Now: now})
		if isUniqueViolation(err) {
			return pgtype.UUID{}, false, ErrLoginExpired // registered in the meantime: the user tries again
		}
		if err != nil {
			return pgtype.UUID{}, false, fmt.Errorf("sso: create user: %w", err)
		}
	case err != nil:
		return pgtype.UUID{}, false, fmt.Errorf("sso: get user by email: %w", err)
	case u.Status != "active":
		return pgtype.UUID{}, false, ErrAccessRemoved
	default:
		userID = u.ID
		if !u.EmailVerifiedAt.Valid {
			if err := takeOver(ctx, q, userID, name, unusableHash, now); err != nil {
				return pgtype.UUID{}, false, err
			}
		}
	}
	err = q.CreateSSOIdentity(ctx, sqlcgen.CreateSSOIdentityParams{ID: newUUID(), OrganizationID: org, ConnectionID: conn, UserID: userID, Subject: id.Subject, LastLoginAt: now})
	if isUniqueViolation(err) {
		// The address was given to somebody else at the provider. Linking would
		// hand over the account of the previous person.
		return pgtype.UUID{}, false, ErrAccountConflict
	}
	if err != nil {
		return pgtype.UUID{}, false, fmt.Errorf("sso: create identity: %w", err)
	}
	return userID, true, nil
}

func takeOver(ctx context.Context, q *sqlcgen.Queries, userID pgtype.UUID, name, unusableHash string, now pgtype.Timestamptz) error {
	if err := q.TakeOverUnverifiedUser(ctx, sqlcgen.TakeOverUnverifiedUserParams{ID: userID, PasswordHash: unusableHash, Name: name, Now: now}); err != nil {
		return fmt.Errorf("sso: reset unverified user: %w", err)
	}
	if err := q.DeleteUserTokens(ctx, userID); err != nil {
		return fmt.Errorf("sso: delete user tokens: %w", err)
	}
	if _, err := q.RevokeAllUserSessions(ctx, sqlcgen.RevokeAllUserSessionsParams{UserID: userID, RevokedAt: now}); err != nil {
		return fmt.Errorf("sso: revoke sessions: %w", err)
	}
	return nil
}

// ensureMembership adds the user to the organization of the connection only, and
// never restores or changes an existing membership.
func (s *Service) ensureMembership(ctx context.Context, tx pgx.Tx, q *sqlcgen.Queries, org, user pgtype.UUID, role string, am auditMeta) error {
	m, err := q.GetMembershipForSSO(ctx, sqlcgen.GetMembershipForSSOParams{OrganizationID: org, UserID: user})
	if err == nil {
		if m.Status != "active" {
			return ErrAccessRemoved
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("sso: get membership: %w", err)
	}
	if err := s.cfg.Quota.CheckMemberLimitTx(ctx, tx, org); err != nil {
		s.cfg.Logger.Warn("sso login refused by member limit", "organization_id", org.String(), "error", err)
		return ErrMemberLimit
	}
	row, err := q.CreateMembership(ctx, sqlcgen.CreateMembershipParams{ID: newUUID(), OrganizationID: org, UserID: user, Role: role})
	if err != nil {
		return fmt.Errorf("sso: create membership: %w", err)
	}
	return audit(ctx, q, org, user.String(), am, auditEntry{"member.joined", "membership", row.ID.String(), map[string]any{"method": "sso", "role": role}})
}
