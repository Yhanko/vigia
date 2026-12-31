-- Tenant-scoped issues, durable deduplication, event store, and retention queries
-- (TASKS 2.3, ADR-003, ADR-009 §3.5, ADR-017 §3.9).
-- Every tenant-scoped query MUST execute inside database.WithTenantTx.

-- name: InsertIssueEventDedupID :one
INSERT INTO issue_event_ids (organization_id, project_id, event_id, received_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (organization_id, project_id, event_id) DO NOTHING
RETURNING event_id;

-- name: GetIssueStatusForUpdate :one
SELECT status
FROM issues
WHERE organization_id = $1
  AND project_id = $2
  AND fingerprint = $3
FOR UPDATE;

-- name: UpsertIssue :one
INSERT INTO issues (
    id, organization_id, project_id, fingerprint, grouping_version,
    title, culprit, level, status, first_seen, last_seen,
    event_count, affected_users_estimate, last_environment, last_release,
    created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, 'unresolved', $9, $10,
    1, $11, $12, $13,
    $10, $10
)
ON CONFLICT (organization_id, project_id, fingerprint) DO UPDATE SET
    last_seen = GREATEST(issues.last_seen, EXCLUDED.last_seen),
    event_count = issues.event_count + 1,
    affected_users_estimate = issues.affected_users_estimate + EXCLUDED.affected_users_estimate,
    last_environment = EXCLUDED.last_environment,
    last_release = CASE WHEN EXCLUDED.last_release <> '' THEN EXCLUDED.last_release ELSE issues.last_release END,
    level = EXCLUDED.level,
    status = CASE
        -- Resolved in a release: only an event from a release first seen after
        -- that release regresses the issue (CTO #73). Events without a release,
        -- from the same release or from older ones keep it resolved.
        WHEN issues.status = 'resolved' AND issues.resolved_in_release IS NOT NULL THEN
            CASE
                WHEN EXCLUDED.last_release <> ''
                 AND EXCLUDED.last_release <> issues.resolved_in_release
                 AND COALESCE(
                        (SELECT r.first_seen FROM releases r
                          WHERE r.organization_id = issues.organization_id
                            AND r.project_id = issues.project_id
                            AND r.version = EXCLUDED.last_release),
                        'infinity'::timestamptz)
                   > COALESCE(
                        (SELECT r.first_seen FROM releases r
                          WHERE r.organization_id = issues.organization_id
                            AND r.project_id = issues.project_id
                            AND r.version = issues.resolved_in_release),
                        '-infinity'::timestamptz)
                THEN 'regressed'
                ELSE 'resolved'
            END
        WHEN issues.status = 'resolved'
         AND (issues.resolved_at IS NULL OR EXCLUDED.last_seen > issues.resolved_at)
        THEN 'regressed'
        ELSE issues.status
    END,
    updated_at = EXCLUDED.updated_at
RETURNING id, organization_id, project_id, fingerprint, grouping_version,
          title, culprit, level, status, assigned_to, first_seen, last_seen,
          resolved_at, event_count, affected_users_estimate,
          last_environment, last_release, created_at, updated_at, resolved_in_release,
          (xmax = 0)::boolean AS is_new;

-- name: UpsertIssueBatch :one
INSERT INTO issues (
    id, organization_id, project_id, fingerprint, grouping_version,
    title, culprit, level, status, first_seen, last_seen,
    event_count, affected_users_estimate, last_environment, last_release,
    created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, 'unresolved', $9, $10,
    $14, $11, $12, $13,
    $10, $10
)
ON CONFLICT (organization_id, project_id, fingerprint) DO UPDATE SET
    first_seen = LEAST(issues.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(issues.last_seen, EXCLUDED.last_seen),
    event_count = issues.event_count + EXCLUDED.event_count,
    affected_users_estimate = issues.affected_users_estimate + EXCLUDED.affected_users_estimate,
    last_environment = EXCLUDED.last_environment,
    last_release = CASE WHEN EXCLUDED.last_release <> '' THEN EXCLUDED.last_release ELSE issues.last_release END,
    level = EXCLUDED.level,
    status = CASE
        -- Resolved in a release: only an event from a release first seen after
        -- that release regresses the issue (CTO #73). Events without a release,
        -- from the same release or from older ones keep it resolved.
        WHEN issues.status = 'resolved' AND issues.resolved_in_release IS NOT NULL THEN
            CASE
                WHEN EXCLUDED.last_release <> ''
                 AND EXCLUDED.last_release <> issues.resolved_in_release
                 AND COALESCE(
                        (SELECT r.first_seen FROM releases r
                          WHERE r.organization_id = issues.organization_id
                            AND r.project_id = issues.project_id
                            AND r.version = EXCLUDED.last_release),
                        'infinity'::timestamptz)
                   > COALESCE(
                        (SELECT r.first_seen FROM releases r
                          WHERE r.organization_id = issues.organization_id
                            AND r.project_id = issues.project_id
                            AND r.version = issues.resolved_in_release),
                        '-infinity'::timestamptz)
                THEN 'regressed'
                ELSE 'resolved'
            END
        WHEN issues.status = 'resolved'
         AND (issues.resolved_at IS NULL OR EXCLUDED.last_seen > issues.resolved_at)
        THEN 'regressed'
        ELSE issues.status
    END,
    updated_at = EXCLUDED.updated_at
RETURNING id, organization_id, project_id, fingerprint, grouping_version,
          title, culprit, level, status, assigned_to, first_seen, last_seen,
          resolved_at, event_count, affected_users_estimate,
          last_environment, last_release, created_at, updated_at, resolved_in_release,
          (xmax = 0)::boolean AS is_new;

-- name: InsertIssueEvent :exec
INSERT INTO issue_events (
    id, organization_id, project_id, issue_id, event_id,
    environment, release, level, platform, payload_size,
    received_at, occurred_at, tags, payload, trace_id
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9, $10,
    $11, $12, $13, $14, sqlc.narg(trace_id)
);

-- name: GetIssueByID :one
SELECT id, organization_id, project_id, fingerprint, grouping_version,
       title, culprit, level, status, assigned_to, first_seen, last_seen,
       resolved_at, event_count, affected_users_estimate,
       last_environment, last_release, created_at, updated_at, resolved_in_release
FROM issues
WHERE organization_id = $1
  AND id = $2;

-- name: ListProjectIssues :many
SELECT id, organization_id, project_id, fingerprint, grouping_version,
       title, culprit, level, status, assigned_to, first_seen, last_seen,
       resolved_at, event_count, affected_users_estimate,
       last_environment, last_release, created_at, updated_at, resolved_in_release
FROM issues
WHERE organization_id = $1
  AND project_id = $2
  AND (sqlc.narg(status)::text IS NULL OR status = sqlc.narg(status)::text)
  AND (sqlc.narg(environment)::text IS NULL OR last_environment = sqlc.narg(environment)::text)
  AND (sqlc.narg(release)::text IS NULL OR last_release = sqlc.narg(release)::text)
  AND (sqlc.narg(level)::text IS NULL OR level = sqlc.narg(level)::text)
  AND (sqlc.narg(search)::text IS NULL OR title ILIKE '%' || sqlc.narg(search)::text || '%' OR culprit ILIKE '%' || sqlc.narg(search)::text || '%')
  AND (
      sqlc.narg(cursor_last_seen)::timestamptz IS NULL
      OR (last_seen, id) < (sqlc.narg(cursor_last_seen)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY last_seen DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: ListIssueEventsByIssue :many
SELECT id, organization_id, project_id, issue_id, event_id,
       environment, release, level, platform, payload_size,
       received_at, occurred_at, tags, payload, trace_id
FROM issue_events
WHERE organization_id = $1
  AND issue_id = $2
  AND (
      sqlc.narg(cursor_received_at)::timestamptz IS NULL
      OR (received_at, id) < (sqlc.narg(cursor_received_at)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY received_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: UpdateIssueStatus :one
UPDATE issues
SET status = $3,
    resolved_at = $4,
    updated_at = $5,
    resolved_in_release = sqlc.narg(resolved_in_release)
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, fingerprint, grouping_version,
          title, culprit, level, status, assigned_to, first_seen, last_seen,
          resolved_at, event_count, affected_users_estimate,
          last_environment, last_release, created_at, updated_at, resolved_in_release;

-- name: AssignIssue :one
UPDATE issues
SET assigned_to = $3,
    updated_at = $4
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, fingerprint, grouping_version,
          title, culprit, level, status, assigned_to, first_seen, last_seen,
          resolved_at, event_count, affected_users_estimate,
          last_environment, last_release, created_at, updated_at, resolved_in_release;

-- name: DeleteIssueEventsByIssue :execrows
DELETE FROM issue_events
WHERE organization_id = $1
  AND issue_id = $2;

-- name: DeleteIssue :one
DELETE FROM issues
WHERE organization_id = $1
  AND id = $2
RETURNING id;

-- name: DropOldIssueEventChunks :one
SELECT drop_old_issue_event_chunks(sqlc.arg(older_than)::timestamptz)::int AS dropped_chunks;

-- name: PurgeAuditLogs :one
SELECT purge_audit_logs(sqlc.arg(batch_limit)::int)::bigint AS deleted_rows;

-- name: PurgeRetentionBatch :one
SELECT
    (r).deleted_event_ids::bigint        AS deleted_event_ids,
    (r).deleted_issues::bigint           AS deleted_issues,
    (r).deleted_usage::bigint            AS deleted_usage,
    (r).deleted_sessions::bigint         AS deleted_sessions,
    (r).deleted_user_tokens::bigint      AS deleted_user_tokens,
    (r).deleted_alert_dispatches::bigint AS deleted_alert_dispatches,
    (r).deleted_notifications::bigint    AS deleted_notifications,
    (r).deleted_link_tokens::bigint      AS deleted_link_tokens,
    (r).deleted_invitations::bigint      AS deleted_invitations,
    (r).deleted_sourcemaps::bigint       AS deleted_sourcemaps,
    (r).deleted_artifact_chunks::bigint  AS deleted_artifact_chunks
FROM purge_retention_batch(sqlc.arg(ref_now)::timestamptz, sqlc.arg(batch_limit)::int) AS r;

-- name: GetProjectRelease :one
SELECT version
FROM releases
WHERE organization_id = $1
  AND project_id = $2
  AND version = $3;

-- name: GetIssueProject :one
SELECT project_id
FROM issues
WHERE organization_id = $1
  AND id = $2;

-- name: ListProjectReleasesPage :many
SELECT version, first_seen, last_seen, event_count
FROM releases
WHERE organization_id = $1
  AND project_id = $2
  AND (
      sqlc.narg(cursor_last_seen)::timestamptz IS NULL
      OR (last_seen, version) < (sqlc.narg(cursor_last_seen)::timestamptz, sqlc.narg(cursor_version)::text)
  )
ORDER BY last_seen DESC, version DESC
LIMIT sqlc.arg(page_limit);

-- name: CountIssueEventsByBucket :many
-- Occurrences of one issue per time bucket, for the issue chart (CTO #74).
-- time_bucket is Apache-licensed TimescaleDB; uses the (organization_id,
-- issue_id, received_at) index.
SELECT time_bucket(sqlc.arg(bucket_width)::interval, received_at)::timestamptz AS bucket,
       count(*)::bigint AS events
FROM issue_events
WHERE organization_id = $1
  AND issue_id = $2
  AND received_at >= sqlc.arg(since)::timestamptz
GROUP BY 1
ORDER BY 1;

