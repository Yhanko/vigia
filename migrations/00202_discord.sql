-- +goose Up
-- Discord replaces Telegram as a channel of alerts (ADR-045).

-- +goose StatementBegin

-- The history of what was sent through Telegram stays until its retention ends,
-- so that notifications still accept the old channel.
DELETE FROM notification_destinations WHERE channel = 'telegram';
DROP FUNCTION lookup_telegram_link_token(bytea);

ALTER TABLE notification_destinations DROP CONSTRAINT notification_destinations_channel_check;
ALTER TABLE notification_destinations ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams', 'discord'));
ALTER TABLE notifications DROP CONSTRAINT notifications_channel_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams', 'discord'));

ALTER TABLE notification_destinations
    -- 'user': gets what its owner gets. 'organization': gets the alerts of the
    -- organization, or of one project, and its owner is only who answers for it.
    ADD COLUMN audience   TEXT NOT NULL DEFAULT 'user' CHECK (audience IN ('user', 'organization')),
    ADD COLUMN project_id UUID,
    ADD COLUMN invited_at TIMESTAMPTZ, -- somebody else added this person
    ADD CONSTRAINT notification_destinations_org_project_fkey
        FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT notification_destinations_project_check
        CHECK (project_id IS NULL OR audience = 'organization');

CREATE UNIQUE INDEX notification_destinations_discord_key
    ON notification_destinations (organization_id, address_hmac, project_id) NULLS NOT DISTINCT
    WHERE channel = 'discord' AND address_hmac IS NOT NULL;

-- Single-use codes that link an account or a room. Only the hash is stored.
CREATE TABLE notification_link_tokens (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id      UUID,
    channel         TEXT        NOT NULL CHECK (channel IN ('discord')),
    purpose         TEXT        NOT NULL CHECK (purpose IN ('person', 'room')),
    token_hash      BYTEA       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (project_id IS NULL OR purpose = 'room'),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_notification_link_tokens_expires_at ON notification_link_tokens (expires_at);

-- Who does not want invitations from an organization: only a keyed hash.
CREATE TABLE notification_refusals (
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    channel         TEXT        NOT NULL CHECK (channel IN ('discord')),
    address_hmac    BYTEA       NOT NULL CHECK (octet_length(address_hmac) = 32),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, channel, address_hmac)
);

ALTER TABLE notification_link_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_link_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_link_tokens_tenant_isolation ON notification_link_tokens
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);
ALTER TABLE notification_refusals ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_refusals FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_refusals_tenant_isolation ON notification_refusals
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE notification_link_tokens, notification_refusals FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE notification_link_tokens, notification_refusals TO vigia_app;
GRANT SELECT, DELETE ON TABLE notification_link_tokens, notification_refusals TO vigia_definer;

CREATE FUNCTION lookup_notification_link_token(p_channel text, p_token_hash bytea)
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
    FROM public.notification_link_tokens t
    WHERE t.token_hash = p_token_hash
      AND t.channel = p_channel
      AND t.used_at IS NULL
      AND t.expires_at > now()
    LIMIT 1;
$$;
ALTER FUNCTION lookup_notification_link_token(text, bytea) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION lookup_notification_link_token(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_notification_link_token(text, bytea) TO vigia_app;

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);

CREATE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids        bigint,
    deleted_issues           bigint,
    deleted_usage            bigint,
    deleted_sessions         bigint,
    deleted_user_tokens      bigint,
    deleted_alert_dispatches bigint,
    deleted_notifications    bigint,
    deleted_link_tokens      bigint,
    deleted_sourcemaps       bigint,
    deleted_artifact_chunks  bigint,
    deleted_invitations      bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit  int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref    timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_eids   bigint;
    v_iss    bigint;
    v_usg    bigint;
    v_sess   bigint;
    v_tok    bigint;
    v_disp   bigint;
    v_notif  bigint;
    v_links  bigint;
    v_smap   bigint;
    v_chunks bigint;
    v_invit  bigint;
BEGIN
    DELETE FROM public.issue_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.issue_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_eids = ROW_COUNT;

    DELETE FROM public.issues
    WHERE id IN (
        SELECT id FROM public.issues
        WHERE last_seen < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_iss = ROW_COUNT;

    DELETE FROM public.usage_aggregates
    WHERE ctid IN (
        SELECT ctid FROM public.usage_aggregates
        WHERE period_start < (v_ref - INTERVAL '13 months')::date
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_usg = ROW_COUNT;

    DELETE FROM public.sessions
    WHERE id IN (
        SELECT id FROM public.sessions
        WHERE expires_at < v_ref - INTERVAL '30 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_sess = ROW_COUNT;

    DELETE FROM public.user_tokens
    WHERE id IN (
        SELECT id FROM public.user_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tok = ROW_COUNT;

    DELETE FROM public.alert_dispatches
    WHERE id IN (
        SELECT id FROM public.alert_dispatches
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_disp = ROW_COUNT;

    DELETE FROM public.notifications
    WHERE id IN (
        SELECT id FROM public.notifications
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_notif = ROW_COUNT;

    DELETE FROM public.notification_link_tokens
    WHERE id IN (
        SELECT id FROM public.notification_link_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_links = ROW_COUNT;

    DELETE FROM public.sourcemap_artifacts
    WHERE id IN (
        SELECT id FROM public.sourcemap_artifacts
        WHERE last_used_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_smap = ROW_COUNT;

    DELETE FROM public.artifact_chunks
    WHERE ctid IN (
        SELECT ctid FROM public.artifact_chunks
        WHERE created_at < v_ref - INTERVAL '24 hours'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_chunks = ROW_COUNT;

    -- People invited to Discord who never answered.
    DELETE FROM public.notification_destinations
    WHERE id IN (
        SELECT id FROM public.notification_destinations
        WHERE status = 'pending_verification'
          AND invited_at < v_ref - INTERVAL '30 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_invit = ROW_COUNT;

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp, v_notif, v_links, v_smap, v_chunks, v_invit;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

DROP TABLE telegram_link_tokens;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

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

CREATE INDEX idx_telegram_link_tokens_expires_at ON telegram_link_tokens (expires_at);
REVOKE ALL ON TABLE telegram_link_tokens FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE telegram_link_tokens TO vigia_app;
GRANT SELECT, DELETE ON TABLE telegram_link_tokens TO vigia_definer;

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

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);

CREATE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids        bigint,
    deleted_issues           bigint,
    deleted_usage            bigint,
    deleted_sessions         bigint,
    deleted_user_tokens      bigint,
    deleted_alert_dispatches bigint,
    deleted_notifications    bigint,
    deleted_telegram_tokens  bigint,
    deleted_sourcemaps       bigint,
    deleted_artifact_chunks  bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit  int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref    timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_eids   bigint;
    v_iss    bigint;
    v_usg    bigint;
    v_sess   bigint;
    v_tok    bigint;
    v_disp   bigint;
    v_notif  bigint;
    v_tgtok  bigint;
    v_smap   bigint;
    v_chunks bigint;
BEGIN
    DELETE FROM public.issue_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.issue_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_eids = ROW_COUNT;

    DELETE FROM public.issues
    WHERE id IN (
        SELECT id FROM public.issues
        WHERE last_seen < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_iss = ROW_COUNT;

    DELETE FROM public.usage_aggregates
    WHERE ctid IN (
        SELECT ctid FROM public.usage_aggregates
        WHERE period_start < (v_ref - INTERVAL '13 months')::date
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_usg = ROW_COUNT;

    DELETE FROM public.sessions
    WHERE id IN (
        SELECT id FROM public.sessions
        WHERE expires_at < v_ref - INTERVAL '30 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_sess = ROW_COUNT;

    DELETE FROM public.user_tokens
    WHERE id IN (
        SELECT id FROM public.user_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tok = ROW_COUNT;

    DELETE FROM public.alert_dispatches
    WHERE id IN (
        SELECT id FROM public.alert_dispatches
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_disp = ROW_COUNT;

    DELETE FROM public.notifications
    WHERE id IN (
        SELECT id FROM public.notifications
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_notif = ROW_COUNT;

    DELETE FROM public.telegram_link_tokens
    WHERE id IN (
        SELECT id FROM public.telegram_link_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tgtok = ROW_COUNT;

    DELETE FROM public.sourcemap_artifacts
    WHERE id IN (
        SELECT id FROM public.sourcemap_artifacts
        WHERE last_used_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_smap = ROW_COUNT;

    DELETE FROM public.artifact_chunks
    WHERE ctid IN (
        SELECT ctid FROM public.artifact_chunks
        WHERE created_at < v_ref - INTERVAL '24 hours'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_chunks = ROW_COUNT;

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp, v_notif, v_tgtok, v_smap, v_chunks;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

DROP FUNCTION lookup_notification_link_token(text, bytea);
DROP TABLE notification_refusals;
DROP TABLE notification_link_tokens;

DELETE FROM notifications WHERE channel = 'discord';
DELETE FROM notification_destinations WHERE channel = 'discord';
DROP INDEX notification_destinations_discord_key;
ALTER TABLE notification_destinations
    DROP CONSTRAINT notification_destinations_project_check,
    DROP CONSTRAINT notification_destinations_org_project_fkey,
    DROP COLUMN invited_at,
    DROP COLUMN project_id,
    DROP COLUMN audience;
ALTER TABLE notifications DROP CONSTRAINT notifications_channel_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));
ALTER TABLE notification_destinations DROP CONSTRAINT notification_destinations_channel_check;
ALTER TABLE notification_destinations ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));

-- +goose StatementEnd
