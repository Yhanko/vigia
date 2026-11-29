-- +goose Up
-- Alert rules can notify a team (CTO #72, TASKS 2.6): target_kind 'team' with
-- a team_id resolved to the team's active, verified members at send time.

-- +goose StatementBegin

ALTER TABLE alert_rules
    ADD COLUMN team_id UUID;

-- Deleting a team never deletes rules: team_id becomes NULL and the rule
-- falls back to the organization owners (the alert is never lost).
ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_team_fkey
    FOREIGN KEY (organization_id, team_id)
    REFERENCES teams (organization_id, id)
    ON DELETE SET NULL (team_id);

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_target_kind_check;
ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_target_kind_check
    CHECK (target_kind IN ('org_owners_email', 'policy', 'team'));

-- team_id only makes sense for team rules.
ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_team_only_for_team_kind
    CHECK (team_id IS NULL OR target_kind = 'team');

CREATE INDEX idx_alert_rules_org_team
    ON alert_rules (organization_id, team_id)
    WHERE team_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

UPDATE alert_rules SET target_kind = 'org_owners_email' WHERE target_kind = 'team';
DROP INDEX IF EXISTS idx_alert_rules_org_team;
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_team_only_for_team_kind;
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_target_kind_check;
ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_target_kind_check
    CHECK (target_kind IN ('org_owners_email', 'policy'));
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_team_fkey;
ALTER TABLE alert_rules DROP COLUMN IF EXISTS team_id;

-- +goose StatementEnd
