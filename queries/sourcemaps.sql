-- Tenant-scoped source map artifacts, chunk-upload staging, bundle assembly,
-- and releases queries (TASKS 2.4, ADR-017 §7).
-- Every tenant-scoped query MUST execute inside database.WithTenantTx.

-- name: UpsertRelease :one
INSERT INTO releases (organization_id, project_id, version, first_seen, last_seen, event_count, created_at)
VALUES ($1, $2, btrim($3), $4, $4, $5, $4)
ON CONFLICT (organization_id, project_id, version) DO UPDATE SET
    first_seen = LEAST(releases.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(releases.last_seen, EXCLUDED.last_seen),
    event_count = releases.event_count + EXCLUDED.event_count
RETURNING organization_id, project_id, version, first_seen, last_seen, event_count, created_at;

-- name: ListProjectReleases :many
SELECT organization_id, project_id, version, first_seen, last_seen, event_count, created_at
FROM releases
WHERE organization_id = $1
  AND project_id = $2
ORDER BY last_seen DESC, version ASC
LIMIT $3;

-- name: UpsertArtifactChunk :one
INSERT INTO artifact_chunks (organization_id, sha1, object_key, size_bytes, created_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (organization_id, sha1) DO UPDATE SET
    created_at = EXCLUDED.created_at
RETURNING organization_id, sha1, object_key, size_bytes, created_at;

-- name: GetArtifactChunk :one
SELECT organization_id, sha1, object_key, size_bytes, created_at
FROM artifact_chunks
WHERE organization_id = $1
  AND sha1 = $2;

-- name: UpsertArtifactBundle :one
INSERT INTO artifact_bundles (id, organization_id, project_id, checksum_sha1, status, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $6)
ON CONFLICT (organization_id, project_id, checksum_sha1) DO UPDATE SET
    updated_at = EXCLUDED.updated_at
RETURNING id, organization_id, project_id, checksum_sha1, status, error_detail, file_count, total_bytes, created_at, updated_at;

-- name: GetArtifactBundleByChecksum :one
SELECT id, organization_id, project_id, checksum_sha1, status, error_detail, file_count, total_bytes, created_at, updated_at
FROM artifact_bundles
WHERE organization_id = $1
  AND project_id = $2
  AND checksum_sha1 = $3;

-- name: UpdateArtifactBundleStatus :one
UPDATE artifact_bundles
SET status = $3,
    error_detail = $4,
    file_count = $5,
    total_bytes = $6,
    updated_at = $7
WHERE organization_id = $1
  AND id = $2
RETURNING id, organization_id, project_id, checksum_sha1, status, error_detail, file_count, total_bytes, created_at, updated_at;

-- name: SumOrganizationArtifactBytes :one
SELECT COALESCE(SUM(size_bytes), 0)::bigint AS total_bytes
FROM sourcemap_artifacts
WHERE organization_id = $1;

-- name: SumOrganizationPendingChunkBytes :one
SELECT COALESCE(SUM(size_bytes), 0)::bigint AS total_bytes
FROM artifact_chunks
WHERE organization_id = $1;

-- name: GetOrganizationMaxArtifactBytes :one
SELECT p.max_artifact_bytes
FROM organizations o
JOIN plans p ON p.id = o.plan
WHERE o.id = $1;

-- name: UpsertSourceMapArtifact :one
INSERT INTO sourcemap_artifacts (
    id, organization_id, project_id, debug_id, release_version,
    abs_path, sha256, object_key, size_bytes, last_used_at, created_at
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9, $10, $10
)
ON CONFLICT (organization_id, project_id, debug_id) DO UPDATE SET
    release_version = CASE WHEN EXCLUDED.release_version <> '' THEN EXCLUDED.release_version ELSE sourcemap_artifacts.release_version END,
    abs_path = CASE WHEN EXCLUDED.abs_path <> '' THEN EXCLUDED.abs_path ELSE sourcemap_artifacts.abs_path END,
    sha256 = EXCLUDED.sha256,
    object_key = EXCLUDED.object_key,
    size_bytes = EXCLUDED.size_bytes,
    last_used_at = EXCLUDED.last_used_at
RETURNING id, organization_id, project_id, debug_id, release_version,
          abs_path, sha256, object_key, size_bytes, last_used_at, created_at;

-- name: GetSourceMapArtifactByDebugID :one
SELECT id, organization_id, project_id, debug_id, release_version,
       abs_path, sha256, object_key, size_bytes, last_used_at, created_at
FROM sourcemap_artifacts
WHERE organization_id = $1
  AND project_id = $2
  AND debug_id = $3;

-- name: GetSourceMapArtifactByReleasePath :one
SELECT id, organization_id, project_id, debug_id, release_version,
       abs_path, sha256, object_key, size_bytes, last_used_at, created_at
FROM sourcemap_artifacts
WHERE organization_id = $1
  AND project_id = $2
  AND release_version = $3
  AND abs_path = $4
ORDER BY created_at DESC
LIMIT 1;

-- name: TouchSourceMapArtifactLastUsed :exec
UPDATE sourcemap_artifacts
SET last_used_at = $3
WHERE organization_id = $1
  AND id = $2;
