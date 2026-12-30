-- +goose Up
-- Metric rules follow their own interval, and whatever is limited to one
-- environment is deleted with it instead of covering the whole project
-- (CTO #105, #106).

-- +goose StatementBegin

-- NULL means "evaluate in the next cycle": new, changed or enabled again.
ALTER TABLE metric_alert_rules ADD COLUMN next_evaluation_at TIMESTAMPTZ;
CREATE INDEX idx_metric_alert_rules_due
    ON metric_alert_rules (next_evaluation_at NULLS FIRST, id)
    WHERE enabled = true;

-- The labels of the group: they are needed after the series stops sending data.
ALTER TABLE metric_alert_states
    ADD COLUMN labels JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(labels) = 'object');

-- Oldest first: a cycle that runs out of time leaves the most recent ones.
CREATE FUNCTION list_due_metric_alert_rules(p_now TIMESTAMPTZ, p_limit INT)
RETURNS TABLE (organization_id UUID, rule_id UUID)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT r.organization_id, r.id
    FROM public.metric_alert_rules r
    JOIN public.organizations o ON o.id = r.organization_id
    JOIN public.projects p ON p.organization_id = r.organization_id AND p.id = r.project_id
    WHERE r.enabled = true
      AND o.status = 'active'
      AND p.status = 'active'
      AND (r.next_evaluation_at IS NULL OR r.next_evaluation_at <= p_now)
    ORDER BY r.next_evaluation_at NULLS FIRST, r.id
    LIMIT least(greatest(p_limit, 0), 1000);
$$;
ALTER FUNCTION list_due_metric_alert_rules(TIMESTAMPTZ, INT) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_due_metric_alert_rules(TIMESTAMPTZ, INT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_due_metric_alert_rules(TIMESTAMPTZ, INT) TO vigia_app;

DROP FUNCTION list_active_metric_alert_rules();

ALTER TABLE silences
    DROP CONSTRAINT silences_organization_id_environment_id_fkey,
    ADD CONSTRAINT silences_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE CASCADE;
ALTER TABLE maintenance_windows
    DROP CONSTRAINT maintenance_windows_organization_id_environment_id_fkey,
    ADD CONSTRAINT maintenance_windows_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE CASCADE;
ALTER TABLE metric_alert_rules
    DROP CONSTRAINT metric_alert_rules_organization_id_environment_id_fkey,
    ADD CONSTRAINT metric_alert_rules_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE CASCADE;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE metric_alert_rules
    DROP CONSTRAINT metric_alert_rules_organization_id_environment_id_fkey,
    ADD CONSTRAINT metric_alert_rules_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id);
ALTER TABLE maintenance_windows
    DROP CONSTRAINT maintenance_windows_organization_id_environment_id_fkey,
    ADD CONSTRAINT maintenance_windows_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id);
ALTER TABLE silences
    DROP CONSTRAINT silences_organization_id_environment_id_fkey,
    ADD CONSTRAINT silences_organization_id_environment_id_fkey
        FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id);

CREATE FUNCTION list_active_metric_alert_rules()
RETURNS TABLE (organization_id UUID, rule_id UUID, evaluation_interval_seconds INT)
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

DROP FUNCTION list_due_metric_alert_rules(TIMESTAMPTZ, INT);
ALTER TABLE metric_alert_states DROP COLUMN labels;
DROP INDEX idx_metric_alert_rules_due;
ALTER TABLE metric_alert_rules DROP COLUMN next_evaluation_at;

-- +goose StatementEnd
