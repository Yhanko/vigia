-- +goose Up
-- +goose StatementBegin

-- TASKS 2.4 / ADR-017 §7: Releases, chunk-upload staging, async artifact bundle
-- assembly state, and encrypted source map artifacts indexed by Debug ID with
-- fail-closed RLS and 90-day last-used retention.

ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS max_artifact_bytes BIGINT NOT NULL DEFAULT 536870912
    CHECK (max_artifact_bytes > 0);

CREATE TABLE releases (
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID        NOT NULL,
    version         TEXT        NOT NULL CHECK (btrim(version) <> '' AND length(version) <= 200),
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_count     BIGINT      NOT NULL DEFAULT 0 CHECK (event_count >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, version),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_releases_org_proj_last_seen
    ON releases (organization_id, project_id, last_seen DESC);

ALTER TABLE releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE releases FORCE ROW LEVEL SECURITY;
CREATE POLICY releases_tenant_isolation ON releases
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE artifact_chunks (
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    sha1            TEXT        NOT NULL CHECK (sha1 ~ '^[0-9a-f]{40}$'),
    object_key      TEXT        NOT NULL CHECK (btrim(object_key) <> ''),
    size_bytes      BIGINT      NOT NULL CHECK (size_bytes >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, sha1)
);

CREATE INDEX idx_artifact_chunks_created_at
    ON artifact_chunks (created_at);

ALTER TABLE artifact_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE artifact_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY artifact_chunks_tenant_isolation ON artifact_chunks
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE artifact_bundles (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID        NOT NULL,
    checksum_sha1   TEXT        NOT NULL CHECK (checksum_sha1 ~ '^[0-9a-f]{40}$'),
    status          TEXT        NOT NULL CHECK (status IN ('created', 'assembling', 'ok', 'error')),
    error_detail    TEXT,
    file_count      INT         NOT NULL DEFAULT 0 CHECK (file_count >= 0),
    total_bytes     BIGINT      NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, project_id, checksum_sha1),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

ALTER TABLE artifact_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE artifact_bundles FORCE ROW LEVEL SECURITY;
CREATE POLICY artifact_bundles_tenant_isolation ON artifact_bundles
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE sourcemap_artifacts (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID        NOT NULL,
    debug_id        TEXT        NOT NULL CHECK (btrim(debug_id) <> '' AND length(debug_id) <= 128),
    release_version TEXT        NOT NULL DEFAULT '',
    abs_path        TEXT        NOT NULL DEFAULT '',
    sha256          TEXT        NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    object_key      TEXT        NOT NULL CHECK (btrim(object_key) <> ''),
    size_bytes      BIGINT      NOT NULL CHECK (size_bytes >= 0),
    last_used_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, project_id, debug_id),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_sourcemap_artifacts_org_proj_release_path
    ON sourcemap_artifacts (organization_id, project_id, release_version, abs_path)
    WHERE release_version <> '' AND abs_path <> '';

CREATE INDEX idx_sourcemap_artifacts_last_used_at
    ON sourcemap_artifacts (last_used_at);

ALTER TABLE sourcemap_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE sourcemap_artifacts FORCE ROW LEVEL SECURITY;
CREATE POLICY sourcemap_artifacts_tenant_isolation ON sourcemap_artifacts
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE releases, artifact_chunks, artifact_bundles, sourcemap_artifacts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE releases, artifact_chunks, artifact_bundles, sourcemap_artifacts TO vigia_app;

-- Extend purge_retention_batch with 90-day last_used_at retention for sourcemap_artifacts
-- and 24-hour expiry for staging artifact_chunks (ADR-017 §7.3, CTO #46/#47).
GRANT SELECT, DELETE ON TABLE sourcemap_artifacts, artifact_chunks TO vigia_definer;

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

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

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
    deleted_telegram_tokens  bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref   timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_eids  bigint;
    v_iss   bigint;
    v_usg   bigint;
    v_sess  bigint;
    v_tok   bigint;
    v_disp  bigint;
    v_notif bigint;
    v_tgtok bigint;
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

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp, v_notif, v_tgtok;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

DROP TABLE IF EXISTS sourcemap_artifacts;
DROP TABLE IF EXISTS artifact_bundles;
DROP TABLE IF EXISTS artifact_chunks;
DROP TABLE IF EXISTS releases;
ALTER TABLE plans DROP COLUMN IF EXISTS max_artifact_bytes;

-- +goose StatementEnd
