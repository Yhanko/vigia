-- Tenant-scoped error alert rules, per-scope cooldown/digest state,
-- dispatch/suppression log, and spike evaluation queries (TASKS 2.5, business-defaults.md §4.1).
-- Every tenant-scoped query MUST execute inside database.WithTenantTx.

-- name: CreateAlertRule :one
INSERT INTO alert_rules (
    id, organization_id, project_id, name, rule_type, spike_scope,
    environment, min_level, tags, threshold, window_minutes,
    cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
    enabled, created_by, created_at, updated_at, team_id
) VALUES (
    $1, $2, $3, btrim($4), $5, $6,
    $7, $8, $9, $10, $11,
    $12, $13, $14, $15,
    $16, $17, $18, $18, sqlc.narg(team_id)
)
RETURNING id, organization_id, project_id, name, rule_type, spike_scope,
          environment, min_level, tags, threshold, window_minutes,
          cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
          enabled, created_by, created_at, updated_at, team_id;

-- name: GetAlertRuleByID :one
SELECT id, organization_id, project_id, name, rule_type, spike_scope,
       environment, min_level, tags, threshold, window_minutes,
       cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
       enabled, created_by, created_at, updated_at, team_id
FROM alert_rules
WHERE organization_id = $1
  AND id = $2;

-- name: ListProjectAlertRules :many
SELECT id, organization_id, project_id, name, rule_type, spike_scope,
       environment, min_level, tags, threshold, window_minutes,
       cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
       enabled, created_by, created_at, updated_at, team_id
FROM alert_rules
WHERE organization_id = $1
  AND project_id = $2
ORDER BY created_at ASC, id ASC;

-- name: ListEnabledProjectEventRules :many
SELECT id, organization_id, project_id, name, rule_type, spike_scope,
       environment, min_level, tags, threshold, window_minutes,
       cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
       enabled, created_by, created_at, updated_at, team_id
FROM alert_rules
WHERE organization_id = $1
  AND project_id = $2
  AND enabled = true
  AND rule_type IN ('new_issue', 'regression')
ORDER BY created_at ASC, id ASC;

-- name: UpdateAlertRule :one
UPDATE alert_rules
SET name = btrim($3),
    environment = $4,
    min_level = $5,
    tags = $6,
    threshold = $7,
    window_minutes = $8,
    cooldown_minutes = $9,
    digest_minutes = $10,
    enabled = $11,
    updated_at = $12,
    target_kind = sqlc.arg(target_kind),
    team_id = sqlc.narg(team_id)
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, name, rule_type, spike_scope,
          environment, min_level, tags, threshold, window_minutes,
          cooldown_minutes, digest_minutes, target_kind, notification_policy_id,
          enabled, created_by, created_at, updated_at, team_id;

-- name: DeleteAlertRule :one
DELETE FROM alert_rules
WHERE organization_id = $1
  AND id = $2
RETURNING id;

-- name: GetAlertRuleStateForUpdate :one
SELECT organization_id, alert_rule_id, scope_key,
       last_notified_at, cooldown_until,
       digest_pending_count, digest_window_ends_at,
       last_evaluated_at, updated_at
FROM alert_rule_states
WHERE organization_id = $1
  AND alert_rule_id = $2
  AND scope_key = $3
FOR UPDATE;

-- name: UpsertAlertRuleState :one
INSERT INTO alert_rule_states (
    organization_id, alert_rule_id, scope_key,
    last_notified_at, cooldown_until,
    digest_pending_count, digest_window_ends_at,
    last_evaluated_at, updated_at
) VALUES (
    $1, $2, $3,
    $4, $5,
    $6, $7,
    $8, $8
)
ON CONFLICT (organization_id, alert_rule_id, scope_key) DO UPDATE SET
    last_notified_at = EXCLUDED.last_notified_at,
    cooldown_until = EXCLUDED.cooldown_until,
    digest_pending_count = EXCLUDED.digest_pending_count,
    digest_window_ends_at = EXCLUDED.digest_window_ends_at,
    last_evaluated_at = EXCLUDED.last_evaluated_at,
    updated_at = EXCLUDED.updated_at
RETURNING organization_id, alert_rule_id, scope_key,
          last_notified_at, cooldown_until,
          digest_pending_count, digest_window_ends_at,
          last_evaluated_at, updated_at;

-- name: ListDueDigestStatesForRule :many
SELECT organization_id, alert_rule_id, scope_key,
       last_notified_at, cooldown_until,
       digest_pending_count, digest_window_ends_at,
       last_evaluated_at, updated_at
FROM alert_rule_states
WHERE organization_id = $1
  AND alert_rule_id = $2
  AND digest_pending_count > 0
  AND digest_window_ends_at IS NOT NULL
  AND digest_window_ends_at <= sqlc.arg(now)::timestamptz
FOR UPDATE;

-- name: InsertAlertDispatch :one
INSERT INTO alert_dispatches (
    id, organization_id, project_id, alert_rule_id, issue_id,
    trigger_type, destination_key, status, suppression_reason,
    event_count, payload, created_at, metric_alert_rule_id, incident_id
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9,
    $10, $11, $12, $13, $14
)
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          trigger_type, destination_key, status, suppression_reason,
          event_count, payload, created_at, metric_alert_rule_id, incident_id;

-- name: CountQueuedDispatchesForDestinationSince :one
SELECT count(*)::bigint
FROM alert_dispatches
WHERE organization_id = $1
  AND destination_key = $2
  AND status = 'queued'
  AND created_at >= sqlc.arg(since)::timestamptz;

-- name: CountTestDispatchesForRuleSince :one
SELECT count(*)::bigint
FROM alert_dispatches
WHERE organization_id = $1
  AND alert_rule_id = $2
  AND trigger_type = 'test'
  AND status = 'queued'
  AND created_at >= sqlc.arg(since)::timestamptz;

-- name: GetVerifiedActiveUserByID :one
SELECT id, email, name
FROM users
WHERE id = $1
  AND status = 'active'
  AND email_verified_at IS NOT NULL;

-- name: GetActiveVerifiedMember :one
SELECT u.id, u.email, u.name
FROM memberships m
JOIN users u ON u.id = m.user_id
WHERE m.organization_id = $1
  AND m.user_id = $2
  AND m.status = 'active'
  AND u.status = 'active'
  AND u.email_verified_at IS NOT NULL;

-- name: ListActiveVerifiedOrgOwners :many
SELECT u.id, u.email, u.name
FROM memberships m
JOIN users u ON u.id = m.user_id
WHERE m.organization_id = $1
  AND m.role = 'owner'
  AND m.status = 'active'
  AND u.status = 'active'
  AND u.email_verified_at IS NOT NULL
ORDER BY m.created_at ASC, u.id ASC;

-- name: ListActiveVerifiedTeamMembers :many
SELECT u.id, u.email, u.name
FROM team_members tm
JOIN memberships m
  ON m.organization_id = tm.organization_id
 AND m.user_id = tm.user_id
JOIN users u ON u.id = tm.user_id
WHERE tm.organization_id = $1
  AND tm.team_id = $2
  AND m.status = 'active'
  AND u.status = 'active'
  AND u.email_verified_at IS NOT NULL
ORDER BY tm.created_at ASC, u.id ASC;

-- name: GetTeamInOrg :one
SELECT id
FROM teams
WHERE organization_id = $1
  AND id = $2;

-- name: ListActiveSpikeAlertRules :many
SELECT
    (r).organization_id::uuid AS organization_id,
    (r).rule_id::uuid         AS rule_id
FROM list_active_spike_alert_rules() AS r;

-- name: CountProjectSpikeEvents :one
SELECT count(*)::bigint AS event_count
FROM issue_events e
JOIN issues i
  ON i.organization_id = e.organization_id
 AND i.id = e.issue_id
WHERE e.organization_id = $1
  AND e.project_id = $2
  AND e.received_at >= sqlc.arg(window_start)::timestamptz
  AND e.received_at <= sqlc.arg(window_end)::timestamptz
  AND i.status <> 'ignored'
  AND (sqlc.narg(environment)::text IS NULL OR e.environment = sqlc.narg(environment)::text)
  AND e.level = ANY(sqlc.arg(allowed_levels)::text[])
  AND e.tags @> sqlc.arg(required_tags)::jsonb;

-- name: ListIssueSpikeCounts :many
SELECT
    e.issue_id,
    count(*)::bigint AS event_count
FROM issue_events e
JOIN issues i
  ON i.organization_id = e.organization_id
 AND i.id = e.issue_id
WHERE e.organization_id = $1
  AND e.project_id = $2
  AND e.received_at >= sqlc.arg(window_start)::timestamptz
  AND e.received_at <= sqlc.arg(window_end)::timestamptz
  AND i.status <> 'ignored'
  AND (sqlc.narg(environment)::text IS NULL OR e.environment = sqlc.narg(environment)::text)
  AND e.level = ANY(sqlc.arg(allowed_levels)::text[])
  AND e.tags @> sqlc.arg(required_tags)::jsonb
GROUP BY e.issue_id
HAVING count(*) >= sqlc.arg(threshold)::bigint
ORDER BY event_count DESC, e.issue_id ASC;

-- name: ListActiveSharedDestinations :many
-- Destinations of the organization (webhook, Slack, Teams, Discord): one message
-- per alert, no matter who created them or whether that person still belongs to
-- the organization (CTO #102). With a project, also those of that project,
-- except a place that already hears about the whole organization (ADR-045).
SELECT d.id, d.channel, d.owner_user_id
FROM notification_destinations d
WHERE d.organization_id = sqlc.arg(organization_id)
  AND (d.channel IN ('webhook', 'slack', 'teams') OR d.audience = 'organization')
  AND d.status = 'active'
  AND (d.project_id IS NULL OR (d.project_id = sqlc.narg(project_id)::uuid AND NOT EXISTS (
        SELECT 1 FROM notification_destinations w
        WHERE w.organization_id = d.organization_id AND w.channel = d.channel AND w.address_hmac = d.address_hmac
          AND w.project_id IS NULL AND w.audience = 'organization' AND w.status = 'active')))
ORDER BY d.created_at ASC, d.id ASC
LIMIT 50;

-- name: ListActiveVerifiedOrgManagers :many
-- Who is told about incidents: owners and admins.
SELECT u.id, u.email, u.name
FROM memberships m
JOIN users u ON u.id = m.user_id
WHERE m.organization_id = $1
  AND m.role IN ('owner', 'admin')
  AND m.status = 'active'
  AND u.status = 'active'
  AND u.email_verified_at IS NOT NULL
ORDER BY m.created_at ASC, u.id ASC;

-- name: ListActiveDestinationsForUser :many
-- Destinations an alert recipient registered (Discord account, verified
-- WhatsApp number, extra email). Only 'active' rows: a WhatsApp number still
-- 'pending_verification' never receives alerts (ADR-018 §3.4).
SELECT id, channel
FROM notification_destinations
WHERE organization_id = $1
  AND owner_user_id = $2
  AND audience = 'user'
  AND status = 'active'
ORDER BY created_at ASC, id ASC
LIMIT 20;
