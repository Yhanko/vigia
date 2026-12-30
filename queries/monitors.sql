-- Uptime monitors (README §7.3). Except for ClaimDueMonitors and
-- DropOldMonitorChunks, everything runs inside database.WithTenantTx.

-- name: CreateMonitor :one
INSERT INTO monitors (
    id, organization_id, project_id, environment_id, name, url, method, interval_seconds, timeout_ms, retries,
    expected_statuses, expected_content, follow_redirects, failure_threshold, recovery_threshold, severity,
    enabled, next_check_at, created_by, created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
    sqlc.arg(now)::timestamptz, sqlc.narg(created_by), sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz
)
RETURNING *;

-- name: GetMonitor :one
SELECT * FROM monitors WHERE organization_id = $1 AND id = $2;

-- name: GetMonitorForUpdate :one
SELECT * FROM monitors WHERE organization_id = $1 AND id = $2 FOR UPDATE;

-- name: ListProjectMonitors :many
SELECT * FROM monitors WHERE organization_id = $1 AND project_id = $2 ORDER BY created_at, id;

-- name: UpdateMonitor :one
UPDATE monitors
SET environment_id = $3, name = $4, url = $5, method = $6, interval_seconds = $7, timeout_ms = $8, retries = $9,
    expected_statuses = $10, expected_content = $11, follow_redirects = $12, failure_threshold = $13,
    recovery_threshold = $14, severity = $15, enabled = $16, state = $17, consecutive_failures = $18,
    consecutive_successes = $19, state_changed_at = $20, next_check_at = $21, updated_at = $22
WHERE organization_id = $1 AND id = $2
RETURNING *;

-- name: SetMonitorState :exec
UPDATE monitors
SET state = $3, consecutive_failures = $4, consecutive_successes = $5, state_changed_at = $6, last_checked_at = $7
WHERE organization_id = $1 AND id = $2;

-- name: DeleteMonitor :execrows
DELETE FROM monitors WHERE organization_id = $1 AND id = $2;

-- name: CountMonitorsByOrg :one
SELECT count(*)::int AS monitors FROM monitors WHERE organization_id = $1;

-- name: EnvironmentInProject :one
SELECT EXISTS (
    SELECT 1 FROM environments WHERE organization_id = $1 AND project_id = $2 AND id = $3
) AS found;

-- name: InsertMonitorCheckResult :execrows
INSERT INTO monitor_check_results (
    checked_at, organization_id, project_id, monitor_id, status, http_status, latency_ms, error_code, attempts, maintenance, manual
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT DO NOTHING;

-- name: ListMonitorCheckResults :many
SELECT * FROM monitor_check_results
WHERE organization_id = $1 AND monitor_id = $2
  AND checked_at >= sqlc.arg(from_time)::timestamptz AND checked_at < sqlc.arg(to_time)::timestamptz
ORDER BY checked_at DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: MonitorUptimeByDay :many
SELECT date_trunc('day', checked_at, sqlc.arg(timezone)::text)::timestamptz AS day,
       count(*)::int AS checks,
       (count(*) FILTER (WHERE status = 'up'))::int AS up_checks,
       COALESCE(avg(latency_ms) FILTER (WHERE status = 'up'), 0)::float8 AS avg_latency_ms
FROM monitor_check_results
WHERE organization_id = $1 AND monitor_id = $2
  AND checked_at >= sqlc.arg(from_time)::timestamptz AND checked_at < sqlc.arg(to_time)::timestamptz
  AND NOT maintenance AND NOT manual
GROUP BY 1
ORDER BY 1;

-- name: ClaimDueMonitors :many
SELECT organization_id::uuid AS organization_id, monitor_id::uuid AS monitor_id FROM claim_due_monitors(sqlc.arg(max_monitors)::int);

-- name: DropOldMonitorChunks :one
SELECT drop_old_monitor_chunks()::int AS dropped;
