-- Saved dashboards (README §7.4). Everything runs inside database.WithTenantTx.

-- name: CreateDashboard :one
INSERT INTO dashboards (id, organization_id, project_id, name, config, created_by, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
RETURNING *;

-- name: GetDashboard :one
SELECT * FROM dashboards WHERE organization_id = $1 AND id = $2;

-- name: ListDashboards :many
SELECT * FROM dashboards WHERE organization_id = $1 ORDER BY created_at, id;

-- name: UpdateDashboard :one
UPDATE dashboards
SET name = $4, config = $5, revision = revision + 1, updated_at = $6
WHERE organization_id = $1 AND id = $2 AND revision = $3
RETURNING *;

-- name: DeleteDashboard :execrows
DELETE FROM dashboards WHERE organization_id = $1 AND id = $2;

-- name: CountDashboardsByOrg :one
SELECT count(*)::int AS dashboards FROM dashboards WHERE organization_id = $1;
