-- +goose Up
-- Error alert rules, per-rule/scope state (cooldowns & spike digests),
-- alert dispatch/suppression audit log, and parameterless SECURITY DEFINER
-- helper for cross-tenant periodic spike & digest evaluation
-- (TASKS 2.5, ADR-004 §3.3, ADR-008, business-defaults.md §4.1).

-- +goose StatementBegin

CREATE TABLE alert_rules (
    id                     UUID PRIMARY KEY,
    organization_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id             UUID NOT NULL,
    name                   TEXT NOT NULL CHECK (btrim(name) <> ''),
    rule_type              TEXT NOT NULL
        CHECK (rule_type IN ('new_issue', 'regression', 'spike')),
    spike_scope            TEXT NOT NULL DEFAULT 'project'
        CHECK (spike_scope IN ('project', 'issue')),
    environment            TEXT,
    min_level              TEXT NOT NULL DEFAULT 'error'
        CHECK (min_level IN ('debug', 'info', 'warning', 'error', 'fatal')),
    tags                   JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(tags) = 'object'),
    threshold              INT NOT NULL DEFAULT 1 CHECK (threshold >= 1),
    window_minutes         INT NOT NULL DEFAULT 5 CHECK (window_minutes BETWEEN 1 AND 60),
    cooldown_minutes       INT NOT NULL DEFAULT 15 CHECK (cooldown_minutes BETWEEN 5 AND 1440),
    digest_minutes         INT NOT NULL DEFAULT 15 CHECK (digest_minutes BETWEEN 1 AND 1440),
    target_kind            TEXT NOT NULL DEFAULT 'org_owners_email'
        CHECK (target_kind IN ('org_owners_email', 'policy')),
    notification_policy_id UUID,
    enabled                BOOLEAN NOT NULL DEFAULT true,
    created_by             UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, id)
);

CREATE INDEX idx_alert_rules_org_proj_enabled
    ON alert_rules (organization_id, project_id, rule_type)
    WHERE enabled = true;

ALTER TABLE alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_rules_tenant_isolation ON alert_rules
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE alert_rule_states (
    organization_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_rule_id         UUID NOT NULL,
    scope_key             TEXT NOT NULL CHECK (btrim(scope_key) <> ''),
    last_notified_at      TIMESTAMPTZ,
    cooldown_until        TIMESTAMPTZ,
    digest_pending_count  BIGINT NOT NULL DEFAULT 0 CHECK (digest_pending_count >= 0),
    digest_window_ends_at TIMESTAMPTZ,
    last_evaluated_at     TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, alert_rule_id, scope_key),
    FOREIGN KEY (organization_id, alert_rule_id) REFERENCES alert_rules (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_alert_rule_states_digest_pending
    ON alert_rule_states (organization_id, alert_rule_id, digest_window_ends_at)
    WHERE digest_pending_count > 0;

ALTER TABLE alert_rule_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rule_states FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_rule_states_tenant_isolation ON alert_rule_states
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

CREATE TABLE alert_dispatches (
    id                 UUID PRIMARY KEY,
    organization_id    UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id         UUID NOT NULL,
    alert_rule_id      UUID NOT NULL,
    issue_id           UUID,
    trigger_type       TEXT NOT NULL
        CHECK (trigger_type IN ('new_issue', 'regression', 'spike', 'digest', 'test')),
    destination_key    TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL
        CHECK (status IN ('queued', 'suppressed')),
    suppression_reason TEXT
        CHECK (suppression_reason IS NULL OR suppression_reason IN ('cooldown', 'rate_limited', 'ignored', 'no_recipient')),
    event_count        BIGINT NOT NULL DEFAULT 1 CHECK (event_count >= 0),
    payload            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, alert_rule_id) REFERENCES alert_rules (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, issue_id) REFERENCES issues (organization_id, id) ON DELETE SET NULL (issue_id)
);

CREATE INDEX idx_alert_dispatches_dest_rate
    ON alert_dispatches (organization_id, destination_key, created_at DESC)
    WHERE status = 'queued';
CREATE INDEX idx_alert_dispatches_org_rule_created
    ON alert_dispatches (organization_id, alert_rule_id, created_at DESC);
CREATE INDEX idx_alert_dispatches_created_at
    ON alert_dispatches (created_at);

ALTER TABLE alert_dispatches ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_dispatches FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_dispatches_tenant_isolation ON alert_dispatches
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Explicit least-privilege grants (ADR-008).
REVOKE ALL ON TABLE alert_rules, alert_rule_states, alert_dispatches FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE alert_rules, alert_rule_states TO vigia_app;
GRANT SELECT, INSERT ON TABLE alert_dispatches TO vigia_app;

-- Parameterless SECURITY DEFINER helper for periodic spike & pending-digest discovery.
-- Returns ONLY (organization_id, rule_id); actual evaluation runs inside WithTenantTx.
GRANT SELECT ON TABLE alert_rules, alert_rule_states TO vigia_definer;

CREATE OR REPLACE FUNCTION list_active_spike_alert_rules()
RETURNS TABLE (
    organization_id UUID,
    rule_id         UUID
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT r.organization_id, r.id AS rule_id
    FROM public.alert_rules r
    JOIN public.organizations o ON o.id = r.organization_id
    JOIN public.projects p ON p.organization_id = r.organization_id AND p.id = r.project_id
    WHERE r.enabled = true
      AND o.status = 'active'
      AND p.status = 'active'
      AND (
          r.rule_type = 'spike'
          OR EXISTS (
              SELECT 1
              FROM public.alert_rule_states s
              WHERE s.organization_id = r.organization_id
                AND s.alert_rule_id = r.id
                AND s.digest_pending_count > 0
          )
      );
$$;

ALTER FUNCTION list_active_spike_alert_rules() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_active_spike_alert_rules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_active_spike_alert_rules() TO vigia_app;

-- Extend purge_retention_batch with 90-day retention for alert_dispatches (CTO #60, #46, #47).
GRANT SELECT, DELETE ON TABLE alert_dispatches TO vigia_definer;

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);

CREATE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids        bigint,
    deleted_issues           bigint,
    deleted_usage            bigint,
    deleted_sessions         bigint,
    deleted_user_tokens      bigint,
    deleted_alert_dispatches bigint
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

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp;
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

DROP FUNCTION IF EXISTS list_active_spike_alert_rules();
DROP TABLE IF EXISTS alert_dispatches;
DROP TABLE IF EXISTS alert_rule_states;
DROP TABLE IF EXISTS alert_rules;

-- +goose StatementEnd
