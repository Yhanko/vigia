-- Tenant-scoped notification policies, encrypted destinations, user subscriptions,
-- delivery history, single-use link codes, and WhatsApp opt-in challenges
-- (TASKS 2.6 & 2.7, ADR-004 §3.3, ADR-018, ADR-019, ADR-020, CTO #65, #66).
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
    config_encrypted, address_hmac, verified_sender, status, created_at, updated_at
) VALUES ($1, $2, $3, $4, btrim($5), $6, $7, $8, $9, $10, $10)
RETURNING id, organization_id, owner_user_id, channel, name,
          config_encrypted, address_hmac, verified_sender, status, disabled_reason,
          soft_bounce_count, soft_bounce_window_start, created_at, updated_at;

-- name: ListNotificationDestinations :many
SELECT id, organization_id, owner_user_id, channel, name,
       config_encrypted, address_hmac, verified_sender, status, disabled_reason,
       soft_bounce_count, soft_bounce_window_start, created_at, updated_at
FROM notification_destinations
WHERE organization_id = $1
ORDER BY created_at ASC, id ASC;

-- name: ListUserNotificationDestinations :many
-- What a user may handle: their own destinations and, for a manager, the
-- integrations of the organization and the people somebody added.
SELECT id, organization_id, owner_user_id, channel, name,
       config_encrypted, address_hmac, verified_sender, status, disabled_reason,
       soft_bounce_count, soft_bounce_window_start, created_at, updated_at,
       audience, project_id, invited_at
FROM notification_destinations
WHERE organization_id = sqlc.arg(organization_id)
  AND (owner_user_id = sqlc.arg(owner_user_id)
       OR (sqlc.arg(manager)::boolean AND (owner_user_id IS NULL OR channel IN ('webhook', 'slack', 'teams')
                                       OR audience = 'organization' OR invited_at IS NOT NULL)))
ORDER BY created_at ASC, id ASC;

-- name: GetNotificationDestinationByID :one
SELECT id, organization_id, owner_user_id, channel, name,
       config_encrypted, address_hmac, verified_sender, status, disabled_reason,
       soft_bounce_count, soft_bounce_window_start, created_at, updated_at,
       audience, project_id, invited_at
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
          config_encrypted, address_hmac, verified_sender, status, disabled_reason,
          soft_bounce_count, soft_bounce_window_start, created_at, updated_at;

-- name: DisableActiveDestination :execrows
-- Tells whether this call is the one that disabled it.
UPDATE notification_destinations
SET status = 'disabled',
    disabled_reason = $3,
    updated_at = $4
WHERE organization_id = $1
  AND id = $2
  AND status <> 'disabled';

-- name: ActivateVerifiedDestination :one
UPDATE notification_destinations
SET status = 'active',
    verified_sender = $3,
    disabled_reason = NULL,
    updated_at = $4
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, owner_user_id, channel, name,
          config_encrypted, address_hmac, verified_sender, status, disabled_reason,
          soft_bounce_count, soft_bounce_window_start, created_at, updated_at;

-- name: RecordSoftBounce :one
UPDATE notification_destinations
SET soft_bounce_count = CASE
        WHEN soft_bounce_window_start IS NULL OR soft_bounce_window_start < sqlc.arg(updated_at)::timestamptz - INTERVAL '72 hours'
        THEN 1
        ELSE soft_bounce_count + 1
    END,
    soft_bounce_window_start = CASE
        WHEN soft_bounce_window_start IS NULL OR soft_bounce_window_start < sqlc.arg(updated_at)::timestamptz - INTERVAL '72 hours'
        THEN sqlc.arg(updated_at)::timestamptz
        ELSE soft_bounce_window_start
    END,
    status = CASE
        WHEN (CASE
            WHEN soft_bounce_window_start IS NULL OR soft_bounce_window_start < sqlc.arg(updated_at)::timestamptz - INTERVAL '72 hours'
            THEN 1
            ELSE soft_bounce_count + 1
        END) >= 5 THEN 'disabled'
        ELSE status
    END,
    disabled_reason = CASE
        WHEN (CASE
            WHEN soft_bounce_window_start IS NULL OR soft_bounce_window_start < sqlc.arg(updated_at)::timestamptz - INTERVAL '72 hours'
            THEN 1
            ELSE soft_bounce_count + 1
        END) >= 5 THEN 'soft_bounce_limit'
        ELSE disabled_reason
    END,
    updated_at = sqlc.arg(updated_at)::timestamptz
WHERE organization_id = $1
  AND id = $2
RETURNING id, status, soft_bounce_count, disabled_reason;

-- name: DeleteNotificationDestination :one
DELETE FROM notification_destinations
WHERE organization_id = $1
  AND id = $2
RETURNING id;

-- name: DeleteUserNotificationDestination :one
DELETE FROM notification_destinations
WHERE organization_id = sqlc.arg(organization_id)
  AND id = sqlc.arg(id)
  AND (owner_user_id = sqlc.arg(owner_user_id)
       OR (sqlc.arg(manager)::boolean AND (owner_user_id IS NULL OR channel IN ('webhook', 'slack', 'teams')
                                       OR audience = 'organization' OR invited_at IS NOT NULL)))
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

-- name: DisableSubscriptionsForDestination :exec
UPDATE notification_subscriptions
SET enabled = false,
    updated_at = $3
WHERE organization_id = $1
  AND destination_id = $2;

-- name: InsertNotificationPending :one
INSERT INTO notifications (
    id, organization_id, project_id, alert_rule_id, issue_id,
    idempotency_key, channel, provider, destination_id, destination_label,
    trigger_type, status, suppression_reason, attempt_count,
    created_at, updated_at, metric_alert_rule_id, incident_id
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9, $10,
    $11, $12, $13, 0,
    $14, $14, $15, $16
)
ON CONFLICT (organization_id, idempotency_key) DO NOTHING
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          idempotency_key, channel, provider, destination_id, destination_label,
          trigger_type, status, suppression_reason, provider_message_id,
          attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id;

-- name: GetNotificationByIdempotencyKey :one
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id
FROM notifications
WHERE organization_id = $1
  AND idempotency_key = $2;

-- name: GetNotificationByProviderMessageID :one
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id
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
          attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id;

-- name: MarkNotificationSuppressed :one
UPDATE notifications
SET status = 'suppressed',
    provider = $3,
    suppression_reason = $4,
    updated_at = $5
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, alert_rule_id, issue_id,
          idempotency_key, channel, provider, destination_id, destination_label,
          trigger_type, status, suppression_reason, provider_message_id,
          attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id;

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
          attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id;

-- name: ListOrganizationNotifications :many
SELECT id, organization_id, project_id, alert_rule_id, issue_id,
       idempotency_key, channel, provider, destination_id, destination_label,
       trigger_type, status, suppression_reason, provider_message_id,
       attempt_count, last_error_code, sent_at, created_at, updated_at,
       metric_alert_rule_id, incident_id
FROM notifications
WHERE organization_id = $1
  AND (
      sqlc.narg(cursor_created_at)::timestamptz IS NULL
      OR (created_at, id) < (sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: CreateLinkToken :exec
INSERT INTO notification_link_tokens (
    id, organization_id, user_id, project_id, channel, purpose, token_hash, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: LookupLinkToken :one
SELECT
    (r).token_id::uuid        AS token_id,
    (r).organization_id::uuid AS organization_id,
    (r).user_id::uuid         AS user_id,
    (r).project_id::uuid      AS project_id,
    (r).purpose::text         AS purpose
FROM lookup_notification_link_token(sqlc.arg(channel)::text, sqlc.arg(token_hash)::bytea) AS r;

-- name: ConsumeLinkToken :execrows
UPDATE notification_link_tokens
SET used_at = $3
WHERE organization_id = $1
  AND id = $2
  AND used_at IS NULL
  AND expires_at > $3;

-- name: LockLinkedDestination :many
-- The destination of an address in this organization, for one project or for
-- all of it. There may be two hashes while the pepper is being replaced.
SELECT id, status, owner_user_id, invited_at
FROM notification_destinations
WHERE organization_id = sqlc.arg(organization_id)
  AND channel = sqlc.arg(channel)
  AND address_hmac = ANY(sqlc.arg(address_hmacs)::bytea[])
  AND project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
FOR UPDATE;

-- name: SaveLinkedDestination :exec
INSERT INTO notification_destinations (
    id, organization_id, owner_user_id, channel, name, config_encrypted, address_hmac,
    audience, project_id, invited_at, status, created_at, updated_at
) VALUES (
    sqlc.arg(id), sqlc.arg(organization_id), sqlc.arg(owner_user_id), sqlc.arg(channel), sqlc.arg(name)::text,
    sqlc.arg(config_encrypted), sqlc.arg(address_hmac), sqlc.arg(audience), sqlc.arg(project_id),
    sqlc.arg(invited_at), sqlc.arg(status), sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz
)
ON CONFLICT (id) DO UPDATE SET
    owner_user_id = EXCLUDED.owner_user_id,
    name = EXCLUDED.name,
    config_encrypted = EXCLUDED.config_encrypted,
    address_hmac = EXCLUDED.address_hmac,
    audience = EXCLUDED.audience,
    invited_at = EXCLUDED.invited_at,
    status = EXCLUDED.status,
    disabled_reason = NULL,
    updated_at = EXCLUDED.updated_at;

-- name: GetInvitedDestinationForUpdate :one
SELECT id, owner_user_id, name, config_encrypted, address_hmac, audience, status, disabled_reason
FROM notification_destinations
WHERE organization_id = $1
  AND id = $2
  AND channel = $3
  AND invited_at IS NOT NULL
FOR UPDATE;

-- name: SetInvitationState :exec
UPDATE notification_destinations
SET status = sqlc.arg(status),
    disabled_reason = sqlc.narg(reason),
    invited_at = COALESCE(sqlc.narg(invited_at)::timestamptz, invited_at),
    updated_at = sqlc.arg(now)::timestamptz
WHERE organization_id = sqlc.arg(organization_id)
  AND id = sqlc.arg(id);

-- name: SaveInvitationFailure :exec
-- Only while it waits: the person may have answered already.
UPDATE notification_destinations
SET disabled_reason = $3,
    updated_at = $4
WHERE organization_id = $1
  AND id = $2
  AND status = 'pending_verification';

-- name: SaveRefusal :exec
INSERT INTO notification_refusals (organization_id, channel, address_hmac, created_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT DO NOTHING;

-- name: HasRefused :one
SELECT EXISTS (
    SELECT 1 FROM notification_refusals
    WHERE organization_id = sqlc.arg(organization_id)
      AND channel = sqlc.arg(channel)
      AND address_hmac = ANY(sqlc.arg(address_hmacs)::bytea[])
);

-- name: ForgetRefusal :exec
DELETE FROM notification_refusals
WHERE organization_id = sqlc.arg(organization_id)
  AND channel = sqlc.arg(channel)
  AND address_hmac = ANY(sqlc.arg(address_hmacs)::bytea[]);

-- name: DescribeLinkedDestination :one
-- What the person behind an address may read about it.
SELECT o.name AS organization_name, COALESCE(p.name, '')::text AS project_name, d.status
FROM notification_destinations d
JOIN organizations o ON o.id = d.organization_id
LEFT JOIN projects p ON p.organization_id = d.organization_id AND p.id = d.project_id
WHERE d.organization_id = $1
  AND d.id = $2;

-- name: DeletePersonalDestinations :exec
-- A person who leaves the organization stops receiving its alerts.
DELETE FROM notification_destinations
WHERE organization_id = $1
  AND owner_user_id = $2
  AND audience = 'user'
  AND channel NOT IN ('webhook', 'slack', 'teams');

-- name: LookupDestinationsByAddressHMAC :many
SELECT
    (r).organization_id::uuid AS organization_id,
    (r).destination_id::uuid  AS destination_id
FROM lookup_destinations_by_address_hmac(sqlc.arg(channel)::text, sqlc.arg(address_hmac)::bytea) AS r;

-- name: LookupWhatsAppOptInByPhoneHMAC :many
SELECT
    (r).organization_id::uuid AS organization_id,
    (r).challenge_id::uuid    AS challenge_id,
    (r).destination_id::uuid  AS destination_id
FROM lookup_whatsapp_optin_by_phone_hmac(sqlc.arg(phone_hmac)::bytea) AS r;

-- name: CreateWhatsAppOptInChallenge :one
INSERT INTO whatsapp_optin_challenges (
    id, organization_id, user_id, destination_id, phone_hmac, code_hash, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, organization_id, user_id, destination_id, attempts, expires_at, used_at, created_at;

-- name: CountUserWhatsAppOptInsSince :one
SELECT count(*)::int AS total
FROM whatsapp_optin_challenges
WHERE organization_id = $1
  AND user_id = $2
  AND created_at >= $3;

-- name: GetWhatsAppOptInChallengeByID :one
SELECT id, organization_id, user_id, destination_id, phone_hmac, code_hash, attempts, expires_at, used_at, created_at
FROM whatsapp_optin_challenges
WHERE organization_id = $1
  AND id = $2;

-- name: GetLatestUserWhatsAppOptIn :one
SELECT c.id, c.organization_id, c.user_id, c.destination_id, c.attempts, c.expires_at, c.used_at, c.created_at,
       d.status AS destination_status, d.name AS destination_name
FROM whatsapp_optin_challenges c
JOIN notification_destinations d ON d.organization_id = c.organization_id AND d.id = c.destination_id
WHERE c.organization_id = $1
  AND c.user_id = $2
ORDER BY c.created_at DESC
LIMIT 1;

-- name: IncrementWhatsAppOptInAttempts :one
UPDATE whatsapp_optin_challenges
SET attempts = attempts + 1
WHERE organization_id = $1
  AND id = $2
  AND used_at IS NULL
  AND attempts < 5
RETURNING attempts;

-- name: ConsumeWhatsAppOptInChallenge :one
UPDATE whatsapp_optin_challenges
SET used_at = $3
WHERE organization_id = $1
  AND id = $2
  AND used_at IS NULL
  AND expires_at > $3
  AND attempts < 5
RETURNING id, organization_id, user_id, destination_id, used_at;
