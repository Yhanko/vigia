-- +goose Up
-- Notification policies, encrypted destinations, user subscriptions, delivery
-- history (no notification_outbox: River is the transactional outbox per ADR-004 §3.3),
-- Telegram link tokens, and CTO #61 composite FK + CHECK on alert_rules
-- (TASKS 2.6 & 2.7, ADR-008, ADR-015, CTO #57, #61).

-- +goose StatementBegin

CREATE TABLE notification_policies (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL CHECK (btrim(name) <> ''),
    config          JSONB NOT NULL DEFAULT '{"version":1}'::jsonb
        CHECK (jsonb_typeof(config) = 'object'),
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);

ALTER TABLE notification_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_policies_tenant_isolation ON notification_policies
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE notification_destinations (
    id               UUID PRIMARY KEY,
    organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    channel          TEXT NOT NULL CHECK (channel IN ('email', 'telegram', 'whatsapp')),
    name             TEXT NOT NULL CHECK (btrim(name) <> ''),
    config_encrypted BYTEA NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'pending_verification')),
    disabled_reason  TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);

CREATE INDEX idx_notification_destinations_org_channel
    ON notification_destinations (organization_id, channel, status);

ALTER TABLE notification_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_destinations FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_destinations_tenant_isolation ON notification_destinations
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE notification_subscriptions (
    id                UUID PRIMARY KEY,
    organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    destination_id    UUID NOT NULL,
    severity_filter   TEXT[] NOT NULL DEFAULT ARRAY['warning', 'critical']::text[],
    project_filter    UUID[] NOT NULL DEFAULT ARRAY[]::uuid[],
    quiet_hours_start SMALLINT CHECK (quiet_hours_start IS NULL OR quiet_hours_start BETWEEN 0 AND 23),
    quiet_hours_end   SMALLINT CHECK (quiet_hours_end IS NULL OR quiet_hours_end BETWEEN 0 AND 23),
    quiet_hours_tz    TEXT NOT NULL DEFAULT 'UTC',
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, destination_id)
        REFERENCES notification_destinations (organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, user_id, destination_id)
);

ALTER TABLE notification_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_subscriptions FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_subscriptions_tenant_isolation ON notification_subscriptions
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE notifications (
    id                  UUID PRIMARY KEY,
    organization_id     UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id          UUID,
    alert_rule_id       UUID,
    issue_id            UUID,
    idempotency_key     TEXT NOT NULL CHECK (btrim(idempotency_key) <> ''),
    channel             TEXT NOT NULL CHECK (channel IN ('email', 'telegram', 'whatsapp')),
    destination_id      UUID,
    destination_label   TEXT NOT NULL DEFAULT '',
    trigger_type        TEXT NOT NULL CHECK (btrim(trigger_type) <> ''),
    status              TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed', 'suppressed')),
    suppression_reason  TEXT,
    provider_message_id TEXT,
    attempt_count       INT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_error_code     TEXT,
    sent_at             TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, idempotency_key),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE SET NULL (project_id),
    FOREIGN KEY (organization_id, alert_rule_id)
        REFERENCES alert_rules (organization_id, id) ON DELETE SET NULL (alert_rule_id),
    FOREIGN KEY (organization_id, issue_id)
        REFERENCES issues (organization_id, id) ON DELETE SET NULL (issue_id),
    FOREIGN KEY (organization_id, destination_id)
        REFERENCES notification_destinations (organization_id, id) ON DELETE SET NULL (destination_id)
);

CREATE INDEX idx_notifications_org_created
    ON notifications (organization_id, created_at DESC, id DESC);

ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications FORCE ROW LEVEL SECURITY;
CREATE POLICY notifications_tenant_isolation ON notifications
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Single-use CSPRNG link tokens for Telegram /start and /link (TASKS 2.7, business-defaults.md §2).
CREATE TABLE telegram_link_tokens (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id      UUID,
    purpose         TEXT NOT NULL CHECK (purpose IN ('user_chat', 'group_project')),
    token_hash      BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

ALTER TABLE telegram_link_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_link_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_link_tokens_tenant_isolation ON telegram_link_tokens
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- CTO #61: composite FK from alert_rules.notification_policy_id -> notification_policies
-- with column-scoped ON DELETE SET NULL and CHECK when target_kind = 'policy'.
ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_org_policy_fkey
    FOREIGN KEY (organization_id, notification_policy_id)
    REFERENCES notification_policies (organization_id, id)
    ON DELETE SET NULL (notification_policy_id);

ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_target_policy_check
    CHECK (target_kind <> 'policy' OR notification_policy_id IS NOT NULL);

-- Explicit least-privilege grants (ADR-008).
REVOKE ALL ON TABLE
    notification_policies,
    notification_destinations,
    notification_subscriptions,
    notifications,
    telegram_link_tokens
FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    notification_policies,
    notification_destinations,
    notification_subscriptions,
    telegram_link_tokens
TO vigia_app;

GRANT SELECT, INSERT, UPDATE ON TABLE notifications TO vigia_app;

-- Pre-tenant Telegram webhook link token lookup (owned by vigia_definer, pinned search_path).
GRANT SELECT ON TABLE telegram_link_tokens TO vigia_definer;

CREATE OR REPLACE FUNCTION lookup_telegram_link_token(p_token_hash bytea)
RETURNS TABLE (
    token_id        UUID,
    organization_id UUID,
    user_id         UUID,
    project_id      UUID,
    purpose         TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT t.id AS token_id, t.organization_id, t.user_id, t.project_id, t.purpose
    FROM public.telegram_link_tokens t
    WHERE t.token_hash = p_token_hash
      AND t.used_at IS NULL
      AND t.expires_at > now()
    LIMIT 1;
$$;

ALTER FUNCTION lookup_telegram_link_token(bytea) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_telegram_link_token(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_telegram_link_token(bytea) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS lookup_telegram_link_token(bytea);
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_target_policy_check;
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_org_policy_fkey;
DROP TABLE IF EXISTS telegram_link_tokens;
DROP TABLE IF EXISTS notifications;
DROP TABLE IF EXISTS notification_subscriptions;
DROP TABLE IF EXISTS notification_destinations;
DROP TABLE IF EXISTS notification_policies;

-- +goose StatementEnd
