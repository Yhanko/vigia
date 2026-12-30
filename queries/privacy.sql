-- name: InsertDataRequest :one
INSERT INTO data_requests (
    id, organization_id, project_id, kind, subject_field, subject_encrypted, requested_by, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: GetDataRequest :one
SELECT * FROM data_requests
WHERE organization_id = $1 AND id = $2;

-- name: ListDataRequests :many
SELECT * FROM data_requests
WHERE organization_id = $1
ORDER BY created_at DESC, id DESC
LIMIT $2;

-- name: StartDataRequest :one
UPDATE data_requests SET status = 'running'
WHERE organization_id = $1 AND id = $2 AND status IN ('pending', 'running')
RETURNING *;

-- name: FinishDataRequest :execrows
UPDATE data_requests
SET status = @status, subject_encrypted = NULL, affected_events = @affected_events,
    part_count = @part_count, size_bytes = @size_bytes,
    completed_at = @completed_at, expires_at = sqlc.narg('expires_at')
WHERE organization_id = @organization_id AND id = @id AND status IN ('pending', 'running');

-- name: ListDuePurges :many
SELECT d.organization_id::uuid AS organization_id, d.project_id::uuid AS project_id
FROM list_due_purges($1::int) AS d(organization_id, project_id);

-- name: PurgeTenantBatch :one
SELECT b.deleted_rows::bigint AS deleted_rows, b.done::boolean AS done
FROM purge_tenant_batch(@organization_id::uuid, sqlc.narg('project_id')::uuid, @batch_limit::int) AS b(deleted_rows, done);

-- name: ExpireDataRequests :one
SELECT expire_data_requests()::bigint AS changed;

-- name: ListLiveObjectKeys :many
SELECT object_key FROM sourcemap_artifacts sa WHERE sa.organization_id = $1
UNION
SELECT object_key FROM artifact_chunks ac WHERE ac.organization_id = $1;

-- name: ListLiveExportIDs :many
SELECT id FROM data_requests
WHERE organization_id = $1 AND kind = 'export' AND status IN ('pending', 'running', 'completed');

-- name: EraseSubjectEvents :many
-- One day at a time, so each statement stays short. The caller deletes the
-- issues that lost every event.
DELETE FROM issue_events
WHERE organization_id = @organization_id AND project_id = @project_id
  AND received_at >= @from_time AND received_at < @to_time
  AND lower(payload #>> ARRAY['user', @subject_key::text]) = lower(@subject_value::text)
RETURNING issue_id;

-- name: DeleteIssuesWithoutEvents :execrows
DELETE FROM issues i
WHERE i.organization_id = @organization_id AND i.project_id = @project_id
  AND i.id = ANY(@issue_ids::uuid[])
  AND NOT EXISTS (
    SELECT 1 FROM issue_events e
    WHERE e.organization_id = i.organization_id AND e.issue_id = i.id
  );

-- name: EraseSubjectTelemetryEvents :execrows
DELETE FROM telemetry_events
WHERE organization_id = @organization_id AND project_id = @project_id
  AND received_at >= @from_time AND received_at < @to_time
  AND lower(@subject_value::text) IN (
    lower(attributes ->> @subject_field::text),
    lower(attributes #>> string_to_array(@subject_field::text, '.'))
  );
