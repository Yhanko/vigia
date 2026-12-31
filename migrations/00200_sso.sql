-- +goose Up
-- Enterprise SSO (ADR-040): one connection per organization, DNS-verified email
-- domains, and the (connection, subject) identities linked to global users.

CREATE TABLE sso_connections (
    id                           uuid        PRIMARY KEY,
    organization_id              uuid        NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
    protocol                     text        NOT NULL CHECK (protocol IN ('oidc', 'saml')),
    status                       text        NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled', 'active')),
    default_role                 text        NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('viewer', 'member')),
    oidc_issuer                  text,
    oidc_client_id               text,
    oidc_client_secret_encrypted bytea,
    saml_idp_entity_id           text,
    saml_sso_url                 text,
    saml_certificates            text,
    -- Incremented when the identity provider settings change. The connection can
    -- only be active if this exact version passed a test login.
    config_version               integer     NOT NULL DEFAULT 1 CHECK (config_version > 0),
    tested_version               integer,
    created_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    CHECK (status = 'disabled' OR tested_version IS NOT DISTINCT FROM config_version),
    CHECK (
        (protocol = 'oidc'
            AND oidc_issuer IS NOT NULL AND oidc_client_id IS NOT NULL AND oidc_client_secret_encrypted IS NOT NULL
            AND saml_idp_entity_id IS NULL AND saml_sso_url IS NULL AND saml_certificates IS NULL)
        OR
        (protocol = 'saml'
            AND saml_idp_entity_id IS NOT NULL AND saml_sso_url IS NOT NULL AND saml_certificates IS NOT NULL
            AND oidc_issuer IS NULL AND oidc_client_id IS NULL AND oidc_client_secret_encrypted IS NULL)
    )
);

CREATE TABLE sso_domains (
    id                 uuid        PRIMARY KEY,
    organization_id    uuid        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domain             text        NOT NULL CHECK (domain = lower(domain) AND domain <> '' AND length(domain) <= 253),
    verification_token text        NOT NULL CHECK (length(verification_token) >= 43),
    verified_at        timestamptz,
    last_checked_at    timestamptz,
    failing_since      timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, domain)
);

-- A verified domain belongs to exactly one organization.
CREATE UNIQUE INDEX sso_domains_verified_domain_idx ON sso_domains (domain) WHERE verified_at IS NOT NULL;
CREATE INDEX sso_domains_recheck_idx ON sso_domains (last_checked_at) WHERE verified_at IS NOT NULL;

CREATE TABLE sso_identities (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connection_id   uuid        NOT NULL,
    user_id         uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject         text        NOT NULL CHECK (subject <> '' AND octet_length(subject) <= 255),
    last_login_at   timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, connection_id) REFERENCES sso_connections (organization_id, id) ON DELETE CASCADE,
    UNIQUE (connection_id, subject),
    UNIQUE (connection_id, user_id)
);

CREATE INDEX sso_identities_user_idx ON sso_identities (user_id);

ALTER TABLE sso_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_connections_tenant_isolation ON sso_connections
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE sso_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_domains_tenant_isolation ON sso_domains
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE sso_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_identities_tenant_isolation ON sso_identities
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sso_connections, sso_domains, sso_identities TO vigia_app;

GRANT SELECT (organization_id, status) ON TABLE sso_connections TO vigia_definer;
GRANT SELECT (id, organization_id, domain, verified_at, last_checked_at) ON TABLE sso_domains TO vigia_definer;

-- Before login only the email domain is known. Returns ONLY the organization;
-- callers must enter WithTenantTx to read the connection.
-- +goose StatementBegin
CREATE FUNCTION lookup_sso_organization_by_domain(p_domain text)
RETURNS TABLE (organization_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT d.organization_id
    FROM public.sso_domains d
    JOIN public.sso_connections c ON c.organization_id = d.organization_id
    JOIN public.organizations o ON o.id = d.organization_id
    WHERE d.domain = p_domain
      AND d.verified_at IS NOT NULL
      AND c.status = 'active'
      AND o.status = 'active'
    LIMIT 1;
$$;
-- +goose StatementEnd

ALTER FUNCTION lookup_sso_organization_by_domain(text) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_sso_organization_by_domain(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_sso_organization_by_domain(text) TO vigia_app;

-- Verified domains whose DNS record was last checked more than 24 hours ago.
-- +goose StatementBegin
CREATE FUNCTION list_sso_domains_due_for_check()
RETURNS TABLE (organization_id uuid, domain_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT d.organization_id, d.id
    FROM public.sso_domains d
    WHERE d.verified_at IS NOT NULL
      AND d.last_checked_at < now() - interval '24 hours'
    ORDER BY d.last_checked_at
    LIMIT 200;
$$;
-- +goose StatementEnd

ALTER FUNCTION list_sso_domains_due_for_check() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_sso_domains_due_for_check() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_sso_domains_due_for_check() TO vigia_app;

-- +goose Down
DROP FUNCTION IF EXISTS list_sso_domains_due_for_check();
DROP FUNCTION IF EXISTS lookup_sso_organization_by_domain(text);
DROP TABLE IF EXISTS sso_identities;
DROP TABLE IF EXISTS sso_domains;
DROP TABLE IF EXISTS sso_connections;
