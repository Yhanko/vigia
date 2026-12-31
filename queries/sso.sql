-- Enterprise SSO queries (ADR-040). Tenant-scoped tables run inside WithTenantTx.

-- name: GetSSOConnection :one
SELECT * FROM sso_connections WHERE organization_id = $1;

-- name: GetSSOConnectionForUpdate :one
SELECT * FROM sso_connections WHERE organization_id = $1 FOR UPDATE;

-- name: CreateSSOConnection :one
INSERT INTO sso_connections (
    id, organization_id, protocol, default_role, oidc_issuer, oidc_client_id, oidc_client_secret_encrypted,
    saml_idp_entity_id, saml_sso_url, saml_certificates
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING *;

-- name: UpdateSSOConnection :one
UPDATE sso_connections
SET protocol = $2,
    status = $3,
    default_role = $4,
    oidc_issuer = $5,
    oidc_client_id = $6,
    oidc_client_secret_encrypted = $7,
    saml_idp_entity_id = $8,
    saml_sso_url = $9,
    saml_certificates = $10,
    config_version = $11,
    updated_at = sqlc.arg(now)::timestamptz
WHERE organization_id = $1
RETURNING *;

-- name: SetSSOConnectionStatus :one
UPDATE sso_connections
SET status = $2, updated_at = sqlc.arg(now)::timestamptz
WHERE organization_id = $1
RETURNING *;

-- name: MarkSSOConnectionTested :execrows
UPDATE sso_connections
SET tested_version = config_version, updated_at = sqlc.arg(now)::timestamptz
WHERE organization_id = $1 AND id = $2 AND config_version = $3;

-- name: DeleteSSOConnection :execrows
DELETE FROM sso_connections WHERE organization_id = $1;

-- name: DeleteSSOIdentities :execrows
DELETE FROM sso_identities WHERE organization_id = $1 AND connection_id = $2;

-- name: ListSSODomains :many
SELECT * FROM sso_domains WHERE organization_id = $1 ORDER BY domain;

-- name: GetSSODomain :one
SELECT * FROM sso_domains WHERE organization_id = $1 AND id = $2;

-- name: CreateSSODomain :one
INSERT INTO sso_domains (id, organization_id, domain, verification_token)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: DeleteSSODomain :execrows
DELETE FROM sso_domains WHERE organization_id = $1 AND id = $2;

-- name: MarkSSODomainVerified :one
UPDATE sso_domains
SET verified_at = COALESCE(verified_at, sqlc.arg(now)::timestamptz),
    last_checked_at = sqlc.arg(now)::timestamptz,
    failing_since = NULL
WHERE organization_id = $1 AND id = $2
RETURNING *;

-- name: MarkSSODomainFailing :one
UPDATE sso_domains
SET last_checked_at = sqlc.arg(now)::timestamptz,
    failing_since = COALESCE(failing_since, sqlc.arg(now)::timestamptz),
    verified_at = CASE
        WHEN failing_since IS NOT NULL AND failing_since <= sqlc.arg(revoke_before)::timestamptz THEN NULL
        ELSE verified_at
    END
WHERE organization_id = $1 AND id = $2
RETURNING *;

-- name: CountVerifiedSSODomains :one
SELECT count(*) FROM sso_domains WHERE organization_id = $1 AND verified_at IS NOT NULL;

-- name: IsVerifiedSSODomain :one
SELECT EXISTS (
    SELECT 1 FROM sso_domains WHERE organization_id = $1 AND domain = $2 AND verified_at IS NOT NULL
);

-- name: GetSSOIdentityBySubject :one
SELECT * FROM sso_identities WHERE organization_id = $1 AND connection_id = $2 AND subject = $3;

-- name: CreateSSOIdentity :exec
INSERT INTO sso_identities (id, organization_id, connection_id, user_id, subject, last_login_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: TouchSSOIdentity :exec
UPDATE sso_identities SET last_login_at = sqlc.arg(now)::timestamptz WHERE organization_id = $1 AND id = $2;

-- name: GetUserForSSOByEmail :one
SELECT id, email, name, status, email_verified_at FROM users WHERE email = $1 FOR UPDATE;

-- name: GetUserForSSOByID :one
SELECT id, email, name, status, email_verified_at FROM users WHERE id = $1;

-- name: CreateSSOUser :exec
INSERT INTO users (id, email, name, password_hash, email_verified_at)
VALUES ($1, $2, $3, $4, sqlc.arg(now)::timestamptz);

-- name: TakeOverUnverifiedUser :exec
-- The account may have been created by somebody else waiting for the real owner:
-- nothing that person set up may survive (ADR-040 §3.3).
UPDATE users
SET password_hash = $2,
    name = $3,
    email_verified_at = sqlc.arg(now)::timestamptz,
    mfa_enabled = false,
    mfa_secret_encrypted = NULL,
    mfa_last_used_step = NULL,
    updated_at = sqlc.arg(now)::timestamptz
WHERE id = $1 AND email_verified_at IS NULL;

-- name: DeleteUserTokens :exec
DELETE FROM user_tokens WHERE user_id = $1;

-- name: GetMembershipForSSO :one
SELECT id, role, status FROM memberships WHERE organization_id = $1 AND user_id = $2;

-- name: GetOrganizationForSSO :one
SELECT name, status FROM organizations WHERE id = $1;
