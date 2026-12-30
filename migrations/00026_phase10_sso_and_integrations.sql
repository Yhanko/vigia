-- +goose Up
-- Phase 10: Enterprise SSO (OIDC + SAML 2.0, ADR-023) and native Slack /
-- Microsoft Teams notification channels (ADR-020).
-- All tenant tables enforce ENABLE + FORCE ROW LEVEL SECURITY, encrypted
-- secrets via envelope encryption (ADR-015), and minimal SECURITY DEFINER
-- lookup helpers (returning NO secrets) for pre-session login discovery.

-- +goose StatementBegin

-- 1. Extend notification channels to include native Slack and Teams adapters.
ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));

-- 2. SSO Providers (per organization, OIDC or SAML 2.0).
CREATE TABLE sso_providers (
    id                            UUID PRIMARY KEY,
    organization_id               UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                          TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    kind                          TEXT NOT NULL CHECK (kind IN ('oidc', 'saml')),
    enabled                       BOOLEAN NOT NULL DEFAULT true,
    enforce_sso                   BOOLEAN NOT NULL DEFAULT false,
    jit_provisioning              BOOLEAN NOT NULL DEFAULT true,
    default_role                  TEXT NOT NULL DEFAULT 'member' CHECK (default_role IN ('admin', 'member', 'viewer')),
    domains                       TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    -- OIDC fields
    oidc_issuer                   TEXT,
    oidc_client_id                TEXT,
    oidc_client_secret_encrypted  BYTEA,
    oidc_scopes                   TEXT[] NOT NULL DEFAULT ARRAY['openid', 'email', 'profile']::TEXT[],
    -- SAML 2.0 fields
    saml_idp_entity_id            TEXT,
    saml_idp_sso_url              TEXT,
    saml_idp_cert_pem             TEXT,
    saml_sp_entity_id             TEXT,
    saml_sp_private_key_encrypted BYTEA,
    saml_sp_cert_pem              TEXT,
    created_by                    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    CHECK (
        (kind = 'oidc' AND oidc_issuer IS NOT NULL AND oidc_client_id IS NOT NULL)
        OR
        (kind = 'saml' AND saml_idp_entity_id IS NOT NULL AND saml_idp_sso_url IS NOT NULL AND saml_idp_cert_pem IS NOT NULL)
    )
);

CREATE INDEX idx_sso_providers_org ON sso_providers (organization_id, created_at DESC);
CREATE INDEX idx_sso_providers_domains ON sso_providers USING GIN (domains);

ALTER TABLE sso_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_providers FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_providers_tenant_isolation ON sso_providers
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE sso_providers FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sso_providers TO vigia_app;
GRANT SELECT ON TABLE sso_providers TO vigia_definer;

-- 3. SSO Identities: binds immutable external IdP subject (sub / NameID) to a Vigia user.
CREATE TABLE sso_identities (
    id               UUID PRIMARY KEY,
    organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider_id      UUID NOT NULL,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_subject TEXT NOT NULL CHECK (length(btrim(external_subject)) BETWEEN 1 AND 512),
    external_email   TEXT NOT NULL CHECK (length(btrim(external_email)) BETWEEN 3 AND 320),
    last_login_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, provider_id)
        REFERENCES sso_providers (organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, provider_id, external_subject)
);

CREATE INDEX idx_sso_identities_user ON sso_identities (organization_id, user_id);

ALTER TABLE sso_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_identities_tenant_isolation ON sso_identities
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE sso_identities FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sso_identities TO vigia_app;

-- 4. Minimal pre-session SECURITY DEFINER discovery helpers (NEVER return secrets).
CREATE OR REPLACE FUNCTION lookup_sso_provider_by_domain(p_domain TEXT)
RETURNS TABLE (
    provider_id     UUID,
    organization_id UUID,
    name            TEXT,
    kind            TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT p.id, p.organization_id, p.name, p.kind
    FROM public.sso_providers p
    JOIN public.organizations o ON o.id = p.organization_id
    WHERE p.enabled = true
      AND o.status = 'active'
      AND lower(btrim(p_domain)) = ANY(p.domains)
    ORDER BY p.created_at ASC
    LIMIT 1;
$$;

ALTER FUNCTION lookup_sso_provider_by_domain(TEXT) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_sso_provider_by_domain(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_sso_provider_by_domain(TEXT) TO vigia_app;

CREATE OR REPLACE FUNCTION lookup_sso_provider_org(p_provider_id UUID)
RETURNS TABLE (
    organization_id UUID,
    kind            TEXT,
    enabled         BOOLEAN
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT p.organization_id, p.kind, p.enabled
    FROM public.sso_providers p
    JOIN public.organizations o ON o.id = p.organization_id
    WHERE p.id = p_provider_id
      AND o.status = 'active'
    LIMIT 1;
$$;

ALTER FUNCTION lookup_sso_provider_org(UUID) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_sso_provider_org(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_sso_provider_org(UUID) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS lookup_sso_provider_org(UUID);
DROP FUNCTION IF EXISTS lookup_sso_provider_by_domain(TEXT);
DROP TABLE IF EXISTS sso_identities;
DROP TABLE IF EXISTS sso_providers;

DELETE FROM notifications WHERE channel IN ('slack', 'teams');
DELETE FROM notification_destinations WHERE channel IN ('slack', 'teams');

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

-- +goose StatementEnd
