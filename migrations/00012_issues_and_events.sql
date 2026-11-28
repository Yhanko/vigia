-- +goose Up
-- Issues, TimescaleDB issue_events hypertable in private vigia_event_chunks schema
-- (RLS ENABLE+FORCE, NO columnstore, TOAST LZ4 on payload/tags), durable
-- issue_event_ids deduplication, and retention helpers
-- (TASKS 2.3, ADR-003 §3/§6/§7.4, ADR-009 §3.5, CTO #43).

-- +goose StatementBegin

CREATE SCHEMA vigia_event_chunks;
REVOKE ALL ON SCHEMA vigia_event_chunks FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA vigia_event_chunks TO vigia_definer;

CREATE TABLE issues (
    id                      UUID PRIMARY KEY,
    organization_id         UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id              UUID NOT NULL,
    fingerprint             BYTEA NOT NULL CHECK (octet_length(fingerprint) = 32),
    grouping_version        TEXT NOT NULL DEFAULT 'v1',
    title                   TEXT NOT NULL CHECK (btrim(title) <> ''),
    culprit                 TEXT NOT NULL DEFAULT '',
    level                   TEXT NOT NULL DEFAULT 'error'
        CHECK (level IN ('fatal', 'error', 'warning', 'info', 'debug')),
    status                  TEXT NOT NULL DEFAULT 'unresolved'
        CHECK (status IN ('unresolved', 'resolved', 'ignored', 'regressed')),
    assigned_to             UUID REFERENCES users(id) ON DELETE SET NULL,
    first_seen              TIMESTAMPTZ NOT NULL,
    last_seen               TIMESTAMPTZ NOT NULL,
    resolved_at             TIMESTAMPTZ,
    event_count             BIGINT NOT NULL DEFAULT 1 CHECK (event_count >= 0),
    affected_users_estimate BIGINT NOT NULL DEFAULT 0 CHECK (affected_users_estimate >= 0),
    last_environment        TEXT NOT NULL DEFAULT 'production',
    last_release            TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, project_id, fingerprint)
) WITH (fillfactor = 80);

CREATE INDEX idx_issues_org_proj_status_last_seen
    ON issues (organization_id, project_id, status, last_seen DESC, id DESC);
CREATE INDEX idx_issues_org_proj_last_seen
    ON issues (organization_id, project_id, last_seen DESC, id DESC);
CREATE INDEX idx_issues_last_seen_retention
    ON issues (last_seen);

ALTER TABLE issues ENABLE ROW LEVEL SECURITY;
ALTER TABLE issues FORCE ROW LEVEL SECURITY;
CREATE POLICY issues_tenant_isolation ON issues
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- TimescaleDB hypertable for error events: 1-day chunks in private schema
-- vigia_event_chunks, NO columnstore, TOAST LZ4 on payload and tags (ADR-003 §7.4, CTO #43a-c).
CREATE TABLE issue_events (
    id              UUID NOT NULL,
    organization_id UUID NOT NULL,
    project_id      UUID NOT NULL,
    issue_id        UUID NOT NULL,
    event_id        TEXT NOT NULL CHECK (length(event_id) = 32),
    environment     TEXT NOT NULL DEFAULT 'production',
    release         TEXT NOT NULL DEFAULT '',
    level           TEXT NOT NULL DEFAULT 'error'
        CHECK (level IN ('fatal', 'error', 'warning', 'info', 'debug')),
    platform        TEXT NOT NULL DEFAULT '',
    payload_size    INT NOT NULL DEFAULT 0 CHECK (payload_size >= 0),
    received_at     TIMESTAMPTZ NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL,
    tags            JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload         JSONB NOT NULL,
    PRIMARY KEY (id, received_at)
);

ALTER TABLE issue_events ALTER COLUMN tags SET COMPRESSION lz4;
ALTER TABLE issue_events ALTER COLUMN payload SET COMPRESSION lz4;

SELECT create_hypertable(
    'issue_events',
    'received_at',
    chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_event_chunks'
);

CREATE INDEX idx_issue_events_org_issue_received
    ON issue_events (organization_id, issue_id, received_at DESC);
CREATE INDEX idx_issue_events_org_proj_received
    ON issue_events (organization_id, project_id, received_at DESC);

ALTER TABLE issue_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE issue_events FORCE ROW LEVEL SECURITY;
CREATE POLICY issue_events_tenant_isolation ON issue_events
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Durable 7-day deduplication table (ADR-003 §3.4, ADR-009 §3.5).
CREATE TABLE issue_event_ids (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID NOT NULL,
    event_id        TEXT NOT NULL CHECK (length(event_id) = 32),
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, event_id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_issue_event_ids_received_at ON issue_event_ids (received_at);

ALTER TABLE issue_event_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE issue_event_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY issue_event_ids_tenant_isolation ON issue_event_ids
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Explicit privileges (ADR-008, ADR-003 §7.4). Never touch _timescaledb_internal.
REVOKE ALL ON TABLE issues, issue_events, issue_event_ids FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE issues, issue_events, issue_event_ids TO vigia_app;

-- Transfer issue_events ownership to vigia_definer so SECURITY DEFINER drop_old_issue_event_chunks
-- (owned by vigia_definer per CTO #33 catalog guard) can execute drop_chunks safely.
ALTER TABLE issue_events OWNER TO vigia_definer;

-- SECURITY DEFINER audit_logs purge (hardcoded 400-day threshold, ADR-009 §3.5).
-- vigia_app continues to have NO DELETE privilege on audit_logs.
GRANT SELECT, DELETE ON TABLE audit_logs TO vigia_definer;

CREATE OR REPLACE FUNCTION purge_audit_logs(p_batch_limit int DEFAULT 5000)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_deleted bigint;
BEGIN
    DELETE FROM public.audit_logs
    WHERE id IN (
        SELECT id FROM public.audit_logs
        WHERE created_at < now() - INTERVAL '400 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

ALTER FUNCTION purge_audit_logs(int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_audit_logs(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_audit_logs(int) TO vigia_app;

-- SECURITY DEFINER retention helper for dropping issue_events chunks older than >= 30 days
-- (ADR-003 §3.5, ADR-009 §3.5). Owned by vigia_definer (hypertable owner + CTO #33 guard).
CREATE OR REPLACE FUNCTION drop_old_issue_event_chunks(p_older_than timestamptz)
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_cutoff timestamptz := LEAST(p_older_than, now() - INTERVAL '30 days');
    v_dropped int := 0;
    v_chunk text;
BEGIN
    FOR v_chunk IN
        SELECT drop_chunks('public.issue_events'::regclass, older_than => v_cutoff)
    LOOP
        v_dropped := v_dropped + 1;
    END LOOP;
    RETURN v_dropped;
END;
$$;

ALTER FUNCTION drop_old_issue_event_chunks(timestamptz) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION drop_old_issue_event_chunks(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION drop_old_issue_event_chunks(timestamptz) TO vigia_app;

-- SECURITY DEFINER batch retention helpers for cross-tenant maintenance sweeps (ADR-009 §3.5).
GRANT SELECT, DELETE ON TABLE issue_event_ids, issues, usage_aggregates, sessions, user_tokens TO vigia_definer;

CREATE OR REPLACE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids   bigint,
    deleted_issues      bigint,
    deleted_usage       bigint,
    deleted_sessions    bigint,
    deleted_user_tokens bigint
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

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);
DROP FUNCTION IF EXISTS drop_old_issue_event_chunks(timestamptz);
DROP FUNCTION IF EXISTS purge_audit_logs(int);
REVOKE SELECT, DELETE ON TABLE audit_logs, sessions, user_tokens, usage_aggregates FROM vigia_definer;
DROP TABLE IF EXISTS issue_event_ids;
DROP TABLE IF EXISTS issue_events;
DROP TABLE IF EXISTS issues;
DROP SCHEMA IF EXISTS vigia_event_chunks;

-- +goose StatementEnd
