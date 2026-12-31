-- +goose Up
-- Escalation of incidents and on-call schedules (ADR-044).

CREATE TABLE escalation_policies (
    organization_id UUID        PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enabled         BOOLEAN     NOT NULL DEFAULT FALSE,
    min_severity    TEXT        NOT NULL DEFAULT 'warning' CHECK (min_severity IN ('info', 'warning', 'critical')),
    repeat_count    SMALLINT    NOT NULL DEFAULT 0 CHECK (repeat_count BETWEEN 0 AND 5),
    -- [{"wait_minutes": 5, "targets": [{"type": "user", "id": "..."}]}]. The
    -- engine checks every target again when it uses it.
    levels          JSONB       NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(levels) = 'array' AND jsonb_array_length(levels) <= 10),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (NOT enabled OR jsonb_array_length(levels) > 0)
);

CREATE TABLE oncall_schedules (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT        NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    timezone        TEXT        NOT NULL CHECK (length(timezone) BETWEEN 1 AND 64),
    rotation        TEXT        NOT NULL CHECK (rotation IN ('daily', 'weekly')),
    handover_time   TEXT        NOT NULL CHECK (handover_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    start_date      DATE        NOT NULL,
    participants    UUID[]      NOT NULL CHECK (cardinality(participants) BETWEEN 1 AND 50),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);
CREATE UNIQUE INDEX oncall_schedules_org_name_key ON oncall_schedules (organization_id, lower(name));

CREATE TABLE oncall_overrides (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    schedule_id     UUID        NOT NULL,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    starts_at       TIMESTAMPTZ NOT NULL,
    ends_at         TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    FOREIGN KEY (organization_id, schedule_id) REFERENCES oncall_schedules (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_oncall_overrides_schedule ON oncall_overrides (organization_id, schedule_id, ends_at);
CREATE INDEX idx_oncall_overrides_user ON oncall_overrides (user_id);

-- Where the escalation of an incident is. It is written in the transaction
-- that opens the incident and moves together with the notifications it queues.
CREATE TABLE incident_escalations (
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id     UUID        NOT NULL,
    status          TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ended')),
    level           SMALLINT    NOT NULL DEFAULT 0 CHECK (level >= 0),
    round           SMALLINT    NOT NULL DEFAULT 0 CHECK (round >= 0),
    next_at         TIMESTAMPTZ NOT NULL,
    held            BOOLEAN     NOT NULL DEFAULT FALSE, -- waits for a silence or a maintenance window
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, incident_id),
    FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_incident_escalations_due ON incident_escalations (next_at) WHERE status = 'active';

-- +goose StatementBegin
DO $$
DECLARE
    v_table text;
BEGIN
    FOREACH v_table IN ARRAY ARRAY['escalation_policies', 'oncall_schedules', 'oncall_overrides', 'incident_escalations'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', v_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', v_table);
        EXECUTE format('CREATE POLICY %I ON %I
            USING (organization_id = NULLIF(current_setting(''app.organization_id'', true), '''')::uuid)
            WITH CHECK (organization_id = NULLIF(current_setting(''app.organization_id'', true), '''')::uuid)',
            v_table || '_tenant_isolation', v_table);
        EXECUTE format('REVOKE ALL ON TABLE %I FROM PUBLIC', v_table);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO vigia_app', v_table);
        -- purge_tenant_batch, and the function below.
        EXECUTE format('GRANT SELECT, DELETE ON TABLE %I TO vigia_definer', v_table);
    END LOOP;
END;
$$;

-- What is due, across organizations. Only identifiers leave the function: each
-- step runs in the transaction of its organization.
CREATE FUNCTION list_due_escalations(p_now TIMESTAMPTZ, p_limit INT)
RETURNS TABLE (organization_id UUID, incident_id UUID)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT e.organization_id, e.incident_id
    FROM public.incident_escalations e
    JOIN public.incidents i ON i.organization_id = e.organization_id AND i.id = e.incident_id
    JOIN public.organizations o ON o.id = e.organization_id AND o.status = 'active'
    JOIN public.projects p ON p.organization_id = i.organization_id AND p.id = i.project_id AND p.status = 'active'
    WHERE e.status = 'active' AND e.next_at <= p_now
    ORDER BY e.next_at, e.incident_id
    LIMIT least(greatest(p_limit, 0), 1000);
$$;
ALTER FUNCTION list_due_escalations(TIMESTAMPTZ, INT) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_due_escalations(TIMESTAMPTZ, INT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_due_escalations(TIMESTAMPTZ, INT) TO vigia_app;
-- +goose StatementEnd

ALTER TABLE incident_events
    DROP CONSTRAINT incident_events_event_type_check,
    ADD CONSTRAINT incident_events_event_type_check CHECK (event_type IN (
        'opened', 'reopened', 'acknowledged', 'resolved', 'assigned', 'note', 'issue_linked',
        'notification_sent', 'notification_failed', 'notification_suppressed',
        'escalated', 'escalation_skipped', 'escalation_ended'));

ALTER TABLE alert_dispatches
    DROP CONSTRAINT alert_dispatches_trigger_type_check,
    ADD CONSTRAINT alert_dispatches_trigger_type_check CHECK (trigger_type IN (
        'new_issue', 'regression', 'spike', 'digest', 'test',
        'metric', 'monitor', 'platform', 'recovered', 'escalation'));

-- +goose Down
-- Rows that the previous schema cannot represent.
DELETE FROM alert_dispatches WHERE trigger_type = 'escalation';
ALTER TABLE alert_dispatches
    DROP CONSTRAINT alert_dispatches_trigger_type_check,
    ADD CONSTRAINT alert_dispatches_trigger_type_check CHECK (trigger_type IN (
        'new_issue', 'regression', 'spike', 'digest', 'test',
        'metric', 'monitor', 'platform', 'recovered'));
DELETE FROM incident_events WHERE event_type IN ('escalated', 'escalation_skipped', 'escalation_ended');
ALTER TABLE incident_events
    DROP CONSTRAINT incident_events_event_type_check,
    ADD CONSTRAINT incident_events_event_type_check CHECK (event_type IN (
        'opened', 'reopened', 'acknowledged', 'resolved', 'assigned', 'note', 'issue_linked',
        'notification_sent', 'notification_failed', 'notification_suppressed'));
DROP FUNCTION list_due_escalations(TIMESTAMPTZ, INT);
DROP TABLE incident_escalations;
DROP TABLE oncall_overrides;
DROP TABLE oncall_schedules;
DROP TABLE escalation_policies;
