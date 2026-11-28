-- Tenant-scoped notification policies, encrypted destinations, user subscriptions,
-- delivery history, and Telegram link token queries (TASKS 2.6 & 2.7, ADR-004 §3.3, ADR-020).
-- Every tenant-scoped query MUST execute inside database.WithTenantTx.

-- name: CreateNotificationPolicy :one
INSERT INTO notification_policies (id, organization_id, name, config, enabled, created_at, updated_at)
VALUES ($1, $2, btrim($3), $4, $5, $6, $6)
RETURNING id, organization_id, name, config, enabled, created_at, updated_at;

-- name: ListNotificationPolicies :many
SELECT id, organization_id, name, config, enabled, created_at, updated_at
FROM notification_policies
WHERE organization_id = $1
ORDER BY created_at ASC, id ASC;

-- name: GetNotificationPolicyByID :one
SELECT id, organization_id, name, config, enabled, created_at, updated_at
FROM notification_policies
WHERE organization_id = $1
  AND id = $2;

-- name: DeleteNotificationPolicy :one
DELETE FROM notification_policies
WHERE organization_id = $1
  AND id = $2
RETURNING id;

-- name: CreateNotificationDestination :one
INSERT INTO notification_destinations (
    id, organization_id, owner_user_id, channel, name,
    config_encrypted, verified_sender, status, created_at, updated_at
) VALUES ($1, $2, $3, $4, btrim($5), $6, $7, $8, $9, $9)
RETURNING id, organization_id, owner_user_id, channel, name,
          config_encrypted, verified_sender, status, disabled_reason, created_at, updated_at;

-- name: ListNotificationDestinations :many
SELECT id, organization_id, owner_user_id, channel, name,
       config_encrypted, verified_sender, status, disabled_reason, created_at, updated_at
FROM notification_destinations
WHERE organization_id = $1
ORDER BY created_at ASC, id ASC;

-- name: GetNotificationDestinationByID :one
SELECT id, organization_id, owner_user_id, channel, name,
       config_encrypted, verified_sender, status, disabled_reason, created_at, updated_at
FROM notification_destinations
WHERE organization_id = $1
  AND id = $2;

-- name: DisableNotificationDestination :one
UPDATE notification_destinations
SET status = 'disabled',
    disabled_reason = $3,
    updated_at = $4
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, owner_user_id, channel, name,
          config_encrypted, verified_sender, status, disabled_reason, created_at, updated_at;

-- name: DeleteNotificationDestination :one
DELETE FROM notification_destinations
WHERE organization_id = $1
  AND id = $2
RETURNING id;

-- name: UpsertNotificationSubscription :one
INSERT INTO notification_subscriptions (
    id, organization_id, user_id, destination_id,
    severity_filter, project_filter, quiet_hours_start, quiet_hours_end,
    quiet_hours_tz, enabled, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
ON CONFLICT (organization_id, user_id, destination_id) DO UPDATE SET
    severity_filter = EXCLUDED.severity_filter,
    project_filter = EXCLUDED.project_filter,
    quiet_hours_start = EXCLUDED.quiet_hours_start,
    quiet_hours_end = EXCLUDED.quiet_hours_end,
    quiet_hours_tz = EXCLUDED.quiet_hours_tz,
    enabled = EXCLUDED.enabled,
    updated_at = EXCLUDED.updated_at
RETURNING id, organization_id, user_id, destination_id,
          severity_filter, project_filter, quiet_hours_start, quiet_hours_end,
          quiet_hours_tz, enabled, created_at, updated_at;

-- name: ListUserNotificationSubscriptions :many
SELECT id, organization_id, user_id, destination_id,
       severity_filter, project_filter, quiet_hours_start, quiet_hours_end,
       quiet_hours_tz, enabled, created_at, updated_at
FROM notification_subscriptions
WHERE organization_id = $1
  AND user_id = $2
ORDER BY created_at ASC, id ASC;

-- name: InsertNotificationPending :one
INSERT INTO notifications (
    id, organization_id, project_id, alert_rule_id, issue_id,
    idempotency_key, channel, provider, destination_id, destination_label,
    trigger_type, status, suppression_reason, attempt_count,
    created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9, $10,
    $11, $12, $13, 0,
    $14, $14
)
ON CONFLICT (organization_id, idempotency_key) DO NOTHING
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          idempotency_key, channel, provider, destination_id, destination_label,
          trigger_type, status, suppression_reason, provider_message_id,
          attempt_count, last_error_code, sent_at, created_at, updated_at;

-- name: GetNotificationByIdempotencyKey :one
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at
FROM notifications
WHERE organization_id = $1
  AND idempotency_key = $2;

-- name: GetNotificationByProviderMessageID :one
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at
FROM notifications
WHERE organization_id = $1
  AND provider = $2
  AND provider_message_id = $3;

-- name: MarkNotificationSent :one
UPDATE notifications
SET status = 'sent',
    provider = $3,
    provider_message_id = $4,
    attempt_count = attempt_count + 1,
    last_error_code = NULL,
    sent_at = $5,
    updated_at = $5
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          idempotency_key, channel, provider, destination_id, destination_label,
          trigger_type, status, suppression_reason, provider_message_id,
          attempt_count, last_error_code, sent_at, created_at, updated_at;

-- name: MarkNotificationAttemptFailed :one
UPDATE notifications
SET status = $3,
    provider = $4,
    attempt_count = attempt_count + 1,
    last_error_code = $5,
    updated_at = $6
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          idempotency_key, channel, provider, destination_id, destination_label,
          trigger_type, status, suppression_reason, provider_message_id,
          attempt_count, last_error_code, sent_at, created_at, updated_at;

-- name: ListOrganizationNotifications :many
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at
FROM notifications
WHERE organization_id = $1
  AND (
      sqlc.narg(cursor_created_at)::timestamptz IS NULL
      OR (created_at, id) < (sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: CreateTelegramLinkToken :one
INSERT INTO telegram_link_tokens (
    id, organization_id, user_id, project_id, purpose, token_hash, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, organization_id, user_id, project_id, purpose, expires_at, used_at, created_at;

-- name: LookupTelegramLinkToken :one
SELECT
    (r).token_id::uuid        AS token_id,
    (r).organization_id::uuid AS organization_id,
    (r).user_id::uuid         AS user_id,
    (r).project_id::uuid      AS project_id,
    (r).purpose::text         AS purpose
FROM lookup_telegram_link_token(sqlc.arg(token_hash)::bytea) AS r;

-- name: ConsumeTelegramLinkToken :one
UPDATE telegram_link_tokens
SET used_at = $3
WHERE organization_id = $1
  AND id = $2
  AND used_at IS NULL
  AND expires_at > $3
RETURNING id, organization_id, user_id, project_id, purpose, expires_at, used_at, created_at;
