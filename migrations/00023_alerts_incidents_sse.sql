-- +goose Up
-- Phase 4: Metric alert rules & state machine, incidents (with Dev B monitors
-- contract), append-only incident_events timeline, silences, maintenance_windows,
-- and in_app_notifications (ADR-008, ADR-011, README §7.5–7.6, §8.2).

-- +goose StatementBegin

-- 1. Dedicated versioned metric alert rules table (zero raw SQL, isolated from Phase 2 error alert_rules).
CREATE TABLE metric_alert_rules (
    id                          UUID PRIMARY KEY,
    organization_id             UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id                  UUID NOT NULL,
    environment_id              UUID,
    version                     INT NOT NULL DEFAULT 1 CHECK (version >= 1),
    name                        TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 160),
    query_definition            JSONB NOT NULL CHECK (jsonb_typeof(query_definition) = 'object'),
    operator                    TEXT NOT NULL CHECK (operator IN ('>', '>=', '<', '<=', '==', '!=')),
    threshold_value             DOUBLE PRECISION NOT NULL,
    for_seconds                 INT NOT NULL DEFAULT 0 CHECK (for_seconds BETWEEN 0 AND 86400),
    evaluation_interval_seconds INT NOT NULL DEFAULT 60 CHECK (evaluation_interval_seconds BETWEEN 15 AND 3600),
    severity                    TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    no_data_behavior            TEXT NOT NULL DEFAULT 'ok' CHECK (no_data_behavior IN ('alert', 'ok', 'keep')),
    repeat_interval_minutes     INT NOT NULL DEFAULT 60 CHECK (repeat_interval_minutes BETWEEN 5 AND 10080),
    enabled                     BOOLEAN NOT NULL DEFAULT true,
    created_by                  UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id)
);

CREATE INDEX idx_metric_alert_rules_org_proj_enabled
    ON metric_alert_rules (organization_id, project_id)
    WHERE enabled = true;

ALTER TABLE metric_alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE metric_alert_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY metric_alert_rules_tenant_isolation ON metric_alert_rules
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Extend alert_dispatches suppression reasons to include silence & maintenance.
ALTER TABLE alert_dispatches
    DROP CONSTRAINT IF EXISTS alert_dispatches_suppression_reason_check;
ALTER TABLE alert_dispatches
    ADD CONSTRAINT alert_dispatches_suppression_reason_check
    CHECK (
        suppression_reason IS NULL
        OR suppression_reason IN ('cooldown', 'rate_limited', 'ignored', 'no_recipient', 'silenced', 'maintenance')
    );

-- 2. Full state machine table for metric alert rules per (rule_id, scope_key).
CREATE TABLE metric_alert_states (
    organization_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_rule_id         UUID NOT NULL,
    scope_key             TEXT NOT NULL CHECK (btrim(scope_key) <> ''),
    state                 TEXT NOT NULL DEFAULT 'normal'
        CHECK (state IN ('normal', 'pending', 'firing', 'resolved')),
    pending_since         TIMESTAMPTZ,
    firing_since          TIMESTAMPTZ,
    resolved_at           TIMESTAMPTZ,
    last_value            DOUBLE PRECISION,
    last_evaluated_at     TIMESTAMPTZ,
    last_notified_at      TIMESTAMPTZ,
    last_evaluation_error TEXT NOT NULL DEFAULT '',
    consecutive_errors    INT NOT NULL DEFAULT 0 CHECK (consecutive_errors >= 0),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, alert_rule_id, scope_key),
    FOREIGN KEY (organization_id, alert_rule_id)
        REFERENCES metric_alert_rules (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_metric_alert_states_org_state
    ON metric_alert_states (organization_id, state);

ALTER TABLE metric_alert_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE metric_alert_states FORCE ROW LEVEL SECURITY;
CREATE POLICY metric_alert_states_tenant_isolation ON metric_alert_states
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 3. Incidents table (satisfies Phase 4 + Dev B Phase 7 monitors contract).
CREATE TABLE incidents (
    id               UUID PRIMARY KEY,
    organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id       UUID NOT NULL,
    environment_id   UUID,
    source_type      TEXT NOT NULL CHECK (source_type IN ('alert_rule', 'monitor', 'issue', 'platform')),
    source_id        UUID NOT NULL,
    dedup_key        TEXT NOT NULL CHECK (length(btrim(dedup_key)) BETWEEN 1 AND 256),
    title            TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 256),
    severity         TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    reopen_policy    TEXT NOT NULL DEFAULT 'reopen' CHECK (reopen_policy IN ('reopen', 'new_incident')),
    assigned_to      UUID REFERENCES users(id) ON DELETE SET NULL,
    linked_issue_id  UUID,
    opened_at        TIMESTAMPTZ NOT NULL,
    acknowledged_at  TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ,
    last_occurred_at TIMESTAMPTZ NOT NULL,
    occurrence_count BIGINT NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id),
    FOREIGN KEY (organization_id, linked_issue_id)
        REFERENCES issues (organization_id, id) ON DELETE SET NULL (linked_issue_id)
);

-- Guarantees atomic deduplication of active (open/acknowledged) incidents per org + dedup_key.
CREATE UNIQUE INDEX idx_incidents_active_dedup
    ON incidents (organization_id, dedup_key)
    WHERE status IN ('open', 'acknowledged');

CREATE INDEX idx_incidents_org_status_opened
    ON incidents (organization_id, status, opened_at DESC, id DESC);
CREATE INDEX idx_incidents_org_proj_opened
    ON incidents (organization_id, project_id, opened_at DESC, id DESC);

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY incidents_tenant_isolation ON incidents
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 4. Append-only incident timeline (vigia_app gets SELECT, INSERT only — NO UPDATE/DELETE).
CREATE TABLE incident_events (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id     UUID NOT NULL,
    event_type      TEXT NOT NULL CHECK (event_type IN (
        'opened', 'reopened', 'acknowledged', 'resolved', 'assigned',
        'note', 'issue_linked', 'notification_sent', 'notification_failed', 'notification_suppressed'
    )),
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    body            TEXT NOT NULL DEFAULT '',
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_incident_events_org_inc_created
    ON incident_events (organization_id, incident_id, created_at ASC, id ASC);

ALTER TABLE incident_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_events FORCE ROW LEVEL SECURITY;
CREATE POLICY incident_events_tenant_isolation ON incident_events
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 5. Silences (suppress alert notifications for matching scope/rule/labels).
CREATE TABLE silences (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID,
    environment_id  UUID,
    alert_rule_id   UUID,
    match_labels    JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(match_labels) = 'object'),
    reason          TEXT NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 512),
    starts_at       TIMESTAMPTZ NOT NULL,
    ends_at         TIMESTAMPTZ NOT NULL,
    created_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    cancelled_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id)
);

CREATE INDEX idx_silences_org_active_window
    ON silences (organization_id, starts_at, ends_at)
    WHERE cancelled_at IS NULL;

ALTER TABLE silences ENABLE ROW LEVEL SECURITY;
ALTER TABLE silences FORCE ROW LEVEL SECURITY;
CREATE POLICY silences_tenant_isolation ON silences
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 6. Maintenance windows (suppress alerts & exclude uptime checks per scope).
CREATE TABLE maintenance_windows (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID,
    environment_id  UUID,
    title           TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 160),
    description     TEXT NOT NULL DEFAULT '',
    starts_at       TIMESTAMPTZ NOT NULL,
    ends_at         TIMESTAMPTZ NOT NULL,
    created_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    cancelled_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id)
);

CREATE INDEX idx_maintenance_windows_org_active_window
    ON maintenance_windows (organization_id, starts_at, ends_at)
    WHERE cancelled_at IS NULL;

ALTER TABLE maintenance_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE maintenance_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY maintenance_windows_tenant_isolation ON maintenance_windows
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 7. In-app notifications (delivered via SSE + read via REST API, ADR-011).
CREATE TABLE in_app_notifications (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id      UUID,
    incident_id     UUID,
    event_type      TEXT NOT NULL CHECK (length(btrim(event_type)) BETWEEN 1 AND 64),
    severity        TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'critical')),
    title           TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 256),
    body            TEXT NOT NULL DEFAULT '',
    resource_url    TEXT NOT NULL DEFAULT '',
    read_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE SET NULL (project_id),
    FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents (organization_id, id) ON DELETE SET NULL (incident_id)
);

CREATE INDEX idx_in_app_notifications_org_user_created
    ON in_app_notifications (organization_id, user_id, created_at DESC, id DESC);
CREATE INDEX idx_in_app_notifications_org_user_unread
    ON in_app_notifications (organization_id, user_id, created_at DESC)
    WHERE read_at IS NULL;

ALTER TABLE in_app_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE in_app_notifications FORCE ROW LEVEL SECURITY;
CREATE POLICY in_app_notifications_tenant_isolation ON in_app_notifications
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Explicit least-privilege grants (ADR-008).
REVOKE ALL ON TABLE
    metric_alert_rules,
    metric_alert_states,
    incidents,
    incident_events,
    silences,
    maintenance_windows,
    in_app_notifications
FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    metric_alert_rules,
    metric_alert_states,
    silences,
    maintenance_windows,
    in_app_notifications
TO vigia_app;

-- Incidents: no hard DELETE by runtime role; incident_events: strictly append-only.
GRANT SELECT, INSERT, UPDATE ON TABLE incidents TO vigia_app;
GRANT SELECT, INSERT ON TABLE incident_events TO vigia_app;
GRANT SELECT ON TABLE metric_alert_rules TO vigia_definer;

-- Parameterless SECURITY DEFINER helper for vigia evaluator metric rule discovery.
-- Returns ONLY (organization_id, rule_id, evaluation_interval_seconds); actual
-- evaluation runs inside WithTenantTx.
CREATE OR REPLACE FUNCTION list_active_metric_alert_rules()
RETURNS TABLE (
    organization_id             UUID,
    rule_id                     UUID,
    evaluation_interval_seconds INT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT r.organization_id, r.id AS rule_id, r.evaluation_interval_seconds
    FROM public.metric_alert_rules r
    JOIN public.organizations o ON o.id = r.organization_id
    JOIN public.projects p ON p.organization_id = r.organization_id AND p.id = r.project_id
    WHERE r.enabled = true
      AND o.status = 'active'
      AND p.status = 'active';
$$;

ALTER FUNCTION list_active_metric_alert_rules() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_active_metric_alert_rules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_active_metric_alert_rules() TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS list_active_metric_alert_rules();
DROP TABLE IF EXISTS in_app_notifications;
DROP TABLE IF EXISTS maintenance_windows;
DROP TABLE IF EXISTS silences;
DROP TABLE IF EXISTS incident_events;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS metric_alert_states;
DROP TABLE IF EXISTS metric_alert_rules;

ALTER TABLE alert_dispatches
    DROP CONSTRAINT IF EXISTS alert_dispatches_suppression_reason_check;
ALTER TABLE alert_dispatches
    ADD CONSTRAINT alert_dispatches_suppression_reason_check
    CHECK (
        suppression_reason IS NULL
        OR suppression_reason IN ('cooldown', 'rate_limited', 'ignored', 'no_recipient')
    );

-- +goose StatementEnd
