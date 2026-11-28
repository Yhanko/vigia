-- +goose Up
-- +goose StatementBegin

-- CTO #65: Blind HMAC address index on notification_destinations for pre-tenant
-- inbound webhook correlation (opt-out, bounces, complaints, unsubscribes),
-- soft-bounce 72h rolling counter, WhatsApp opt-in challenges (ADR-018 §3.4),
-- and minimal SECURITY DEFINER lookup helpers returning ONLY tenant/record IDs.

ALTER TABLE notification_destinations
    ADD COLUMN address_hmac BYTEA CHECK (address_hmac IS NULL OR octet_length(address_hmac) = 32),
    ADD COLUMN soft_bounce_count INT NOT NULL DEFAULT 0 CHECK (soft_bounce_count >= 0),
    ADD COLUMN soft_bounce_window_start TIMESTAMPTZ;

CREATE INDEX idx_notification_destinations_channel_hmac
    ON notification_destinations (channel, address_hmac)
    WHERE address_hmac IS NOT NULL;

CREATE TABLE whatsapp_optin_challenges (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    destination_id  UUID        NOT NULL,
    phone_hmac      BYTEA       NOT NULL CHECK (octet_length(phone_hmac) = 32),
    code_hash       BYTEA       NOT NULL CHECK (octet_length(code_hash) = 32),
    attempts        INT         NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 5),
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, destination_id)
        REFERENCES notification_destinations (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_whatsapp_optin_phone_hmac
    ON whatsapp_optin_challenges (phone_hmac)
    WHERE used_at IS NULL;

CREATE INDEX idx_whatsapp_optin_user_created
    ON whatsapp_optin_challenges (organization_id, user_id, created_at DESC);

ALTER TABLE whatsapp_optin_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE whatsapp_optin_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY whatsapp_optin_challenges_tenant_isolation ON whatsapp_optin_challenges
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE whatsapp_optin_challenges FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE whatsapp_optin_challenges TO vigia_app;

-- Minimal SECURITY DEFINER helpers for pre-tenant webhook lookup (ADR-008, CTO #65).
GRANT SELECT (id, organization_id, channel, address_hmac) ON TABLE notification_destinations TO vigia_definer;
GRANT SELECT (id, organization_id, destination_id, phone_hmac, used_at, expires_at, created_at) ON TABLE whatsapp_optin_challenges TO vigia_definer;

CREATE OR REPLACE FUNCTION lookup_destinations_by_address_hmac(p_channel text, p_address_hmac bytea)
RETURNS TABLE (
    organization_id UUID,
    destination_id  UUID
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT d.organization_id, d.id AS destination_id
    FROM public.notification_destinations d
    WHERE d.channel = p_channel
      AND d.address_hmac = p_address_hmac;
$$;

ALTER FUNCTION lookup_destinations_by_address_hmac(text, bytea) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_destinations_by_address_hmac(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_destinations_by_address_hmac(text, bytea) TO vigia_app;

CREATE OR REPLACE FUNCTION lookup_whatsapp_optin_by_phone_hmac(p_phone_hmac bytea)
RETURNS TABLE (
    organization_id UUID,
    challenge_id    UUID,
    destination_id  UUID
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT c.organization_id, c.id AS challenge_id, c.destination_id
    FROM public.whatsapp_optin_challenges c
    WHERE c.phone_hmac = p_phone_hmac
      AND c.used_at IS NULL
      AND c.expires_at > now()
    ORDER BY c.created_at DESC;
$$;

ALTER FUNCTION lookup_whatsapp_optin_by_phone_hmac(bytea) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_whatsapp_optin_by_phone_hmac(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_whatsapp_optin_by_phone_hmac(bytea) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS lookup_whatsapp_optin_by_phone_hmac(bytea);
DROP FUNCTION IF EXISTS lookup_destinations_by_address_hmac(text, bytea);
REVOKE SELECT ON TABLE notification_destinations FROM vigia_definer;
DROP TABLE IF EXISTS whatsapp_optin_challenges;
DROP INDEX IF EXISTS idx_notification_destinations_channel_hmac;
ALTER TABLE notification_destinations
    DROP COLUMN IF EXISTS soft_bounce_window_start,
    DROP COLUMN IF EXISTS soft_bounce_count,
    DROP COLUMN IF EXISTS address_hmac;

-- +goose StatementEnd
