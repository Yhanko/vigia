-- +goose Up
-- Notifications and dispatches of metric rules, monitors and incidents get
-- their own columns: alert_rule_id and issue_id reference the error alerts
-- only (CTO #101).

-- +goose StatementBegin

ALTER TABLE notifications
    ADD COLUMN metric_alert_rule_id UUID,
    ADD COLUMN incident_id          UUID,
    ADD CONSTRAINT notifications_org_metric_rule_fkey
        FOREIGN KEY (organization_id, metric_alert_rule_id)
        REFERENCES metric_alert_rules (organization_id, id) ON DELETE SET NULL (metric_alert_rule_id),
    ADD CONSTRAINT notifications_org_incident_fkey
        FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents (organization_id, id) ON DELETE SET NULL (incident_id);

CREATE INDEX idx_notifications_org_incident
    ON notifications (organization_id, incident_id)
    WHERE incident_id IS NOT NULL;

-- The hourly limit per destination counts alert_dispatches, so incident
-- alerts are recorded there too.
ALTER TABLE alert_dispatches
    ALTER COLUMN alert_rule_id DROP NOT NULL,
    ADD COLUMN metric_alert_rule_id UUID,
    ADD COLUMN incident_id          UUID,
    ADD CONSTRAINT alert_dispatches_org_metric_rule_fkey
        FOREIGN KEY (organization_id, metric_alert_rule_id)
        REFERENCES metric_alert_rules (organization_id, id) ON DELETE SET NULL (metric_alert_rule_id),
    ADD CONSTRAINT alert_dispatches_org_incident_fkey
        FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents (organization_id, id) ON DELETE SET NULL (incident_id),
    DROP CONSTRAINT alert_dispatches_trigger_type_check,
    ADD CONSTRAINT alert_dispatches_trigger_type_check
        CHECK (trigger_type IN ('new_issue', 'regression', 'spike', 'digest', 'test',
                                'metric', 'monitor', 'platform', 'recovered'));

CREATE INDEX idx_alert_dispatches_org_incident
    ON alert_dispatches (organization_id, incident_id)
    WHERE incident_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Rows of incident alerts cannot be represented in the previous schema.
DELETE FROM alert_dispatches
WHERE alert_rule_id IS NULL
   OR trigger_type IN ('metric', 'monitor', 'platform', 'recovered');

ALTER TABLE alert_dispatches
    DROP CONSTRAINT alert_dispatches_trigger_type_check,
    ADD CONSTRAINT alert_dispatches_trigger_type_check
        CHECK (trigger_type IN ('new_issue', 'regression', 'spike', 'digest', 'test')),
    DROP COLUMN incident_id,
    DROP COLUMN metric_alert_rule_id,
    ALTER COLUMN alert_rule_id SET NOT NULL;

ALTER TABLE notifications
    DROP COLUMN incident_id,
    DROP COLUMN metric_alert_rule_id;

-- +goose StatementEnd
