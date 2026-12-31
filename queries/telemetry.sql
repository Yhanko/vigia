-- Logs and spans (ADR-022). Reads run with a short statement_timeout and
-- plan_cache_mode = force_custom_plan, so optional filters cost nothing.

-- name: InsertLogs :execrows
-- Running the same job twice changes nothing: ids are created by the api.
INSERT INTO logs (
    time, id, organization_id, project_id, environment_id, received_at,
    severity, service, body, trace_id, span_id, attributes, resource, dropped_attributes
)
SELECT t.time, t.id, sqlc.arg('organization_id')::uuid, sqlc.arg('project_id')::uuid, sqlc.narg('environment_id')::uuid, sqlc.arg('received_at')::timestamptz,
       t.severity, t.service, t.body, t.trace_id, t.span_id, t.attributes, (sqlc.arg('resources')::jsonb) -> t.resource, t.dropped
FROM (
    SELECT unnest(sqlc.arg('times')::timestamptz[]) AS time, unnest(sqlc.arg('ids')::uuid[]) AS id,
           unnest(sqlc.arg('severities')::smallint[]) AS severity, unnest(sqlc.arg('services')::text[]) AS service,
           unnest(sqlc.arg('bodies')::text[]) AS body, unnest(sqlc.arg('trace_ids')::bytea[]) AS trace_id,
           unnest(sqlc.arg('span_ids')::bytea[]) AS span_id, unnest(sqlc.arg('attributes')::jsonb[]) AS attributes,
           unnest(sqlc.arg('resource_indexes')::int[]) AS resource, unnest(sqlc.arg('dropped')::int[]) AS dropped
) t
ON CONFLICT DO NOTHING;

-- name: InsertSpans :execrows
INSERT INTO spans (
    time, organization_id, project_id, environment_id, received_at, trace_id, span_id, parent_span_id,
    service, name, kind, status, duration_us, attributes, resource, events, dropped_attributes
)
SELECT t.time, sqlc.arg('organization_id')::uuid, sqlc.arg('project_id')::uuid, sqlc.narg('environment_id')::uuid, sqlc.arg('received_at')::timestamptz,
       t.trace_id, t.span_id, t.parent_span_id, t.service, t.name, t.kind, t.status, t.duration_us,
       t.attributes, (sqlc.arg('resources')::jsonb) -> t.resource, t.events, t.dropped
FROM (
    SELECT unnest(sqlc.arg('times')::timestamptz[]) AS time, unnest(sqlc.arg('trace_ids')::bytea[]) AS trace_id,
           unnest(sqlc.arg('span_ids')::bytea[]) AS span_id, unnest(sqlc.arg('parent_span_ids')::bytea[]) AS parent_span_id,
           unnest(sqlc.arg('services')::text[]) AS service, unnest(sqlc.arg('names')::text[]) AS name,
           unnest(sqlc.arg('kinds')::smallint[]) AS kind, unnest(sqlc.arg('statuses')::smallint[]) AS status,
           unnest(sqlc.arg('durations')::bigint[]) AS duration_us, unnest(sqlc.arg('attributes')::jsonb[]) AS attributes,
           unnest(sqlc.arg('events')::jsonb[]) AS events, unnest(sqlc.arg('resource_indexes')::int[]) AS resource,
           unnest(sqlc.arg('dropped')::int[]) AS dropped
) t
ON CONFLICT DO NOTHING;

-- name: SearchLogs :many
SELECT time, id, project_id, environment_id, received_at, severity, service, body,
       trace_id, span_id, attributes, resource, dropped_attributes
FROM logs
WHERE organization_id = sqlc.arg('organization_id') AND project_id = sqlc.arg('project_id')
  AND time >= sqlc.arg('from_time') AND time < sqlc.arg('to_time')
  AND (sqlc.narg('cursor_time')::timestamptz IS NULL
       OR (time, id) < (sqlc.narg('cursor_time')::timestamptz, sqlc.narg('cursor_id')::uuid))
  AND (sqlc.narg('trace_id')::bytea IS NULL OR trace_id = sqlc.narg('trace_id')::bytea)
  AND (sqlc.narg('service')::text IS NULL OR service = sqlc.narg('service')::text)
  AND (sqlc.narg('environment_id')::uuid IS NULL OR environment_id = sqlc.narg('environment_id')::uuid)
  AND (sqlc.narg('min_severity')::smallint IS NULL OR severity >= sqlc.narg('min_severity')::smallint)
  AND (sqlc.narg('body_like')::text IS NULL OR body ILIKE sqlc.narg('body_like')::text)
  AND (sqlc.narg('attribute_key')::text IS NULL
       OR attributes ->> sqlc.narg('attribute_key')::text = sqlc.narg('attribute_value')::text
       OR resource ->> sqlc.narg('attribute_key')::text = sqlc.narg('attribute_value')::text)
ORDER BY time DESC, id DESC
LIMIT sqlc.arg('page_limit');

-- name: ListRootSpans :many
SELECT time, project_id, environment_id, trace_id, span_id, service, name, kind, status, duration_us
FROM spans
WHERE organization_id = sqlc.arg('organization_id') AND project_id = sqlc.arg('project_id') AND parent_span_id IS NULL
  AND time >= sqlc.arg('from_time') AND time < sqlc.arg('to_time')
  AND (sqlc.narg('cursor_time')::timestamptz IS NULL
       OR (time, span_id) < (sqlc.narg('cursor_time')::timestamptz, sqlc.narg('cursor_span_id')::bytea))
  AND (sqlc.narg('service')::text IS NULL OR service = sqlc.narg('service')::text)
  AND (sqlc.narg('environment_id')::uuid IS NULL OR environment_id = sqlc.narg('environment_id')::uuid)
  AND (sqlc.narg('failed')::boolean IS NULL OR (status = 2) = sqlc.narg('failed')::boolean)
  AND (sqlc.narg('min_duration_us')::bigint IS NULL OR duration_us >= sqlc.narg('min_duration_us')::bigint)
ORDER BY time DESC, span_id DESC
LIMIT sqlc.arg('page_limit');

-- name: GetTraceSpans :many
-- Only projects the organization still shows.
SELECT s.time, s.project_id, s.environment_id, s.trace_id, s.span_id, s.parent_span_id, s.service, s.name,
       s.kind, s.status, s.duration_us, s.attributes, s.resource, s.events, s.dropped_attributes
FROM spans s
JOIN projects p ON p.organization_id = s.organization_id AND p.id = s.project_id AND p.status = 'active'
WHERE s.organization_id = sqlc.arg('organization_id') AND s.trace_id = sqlc.arg('trace_id')
ORDER BY s.time, s.span_id
LIMIT sqlc.arg('span_limit');

-- name: ListTraceErrors :many
SELECT e.received_at, e.project_id, e.issue_id, e.event_id, e.level, i.title
FROM issue_events e
JOIN issues i ON i.organization_id = e.organization_id AND i.id = e.issue_id
JOIN projects p ON p.organization_id = e.organization_id AND p.id = e.project_id AND p.status = 'active'
WHERE e.organization_id = sqlc.arg('organization_id') AND e.trace_id = sqlc.arg('trace_id')
ORDER BY e.received_at
LIMIT sqlc.arg('error_limit');

-- name: ServiceMapEdges :many
-- Calls between two services: a span whose parent, in the same trace, belongs
-- to another one. The parent may be in another project and may have started
-- before the period.
WITH recent AS MATERIALIZED (
    SELECT s.trace_id, s.parent_span_id, s.service, s.status, s.duration_us, s.time
    FROM spans s
    WHERE s.organization_id = sqlc.arg('organization_id') AND s.project_id = sqlc.arg('project_id')
      AND s.time >= sqlc.arg('from_time') AND s.time < sqlc.arg('to_time')
    ORDER BY s.time DESC
    LIMIT sqlc.arg('span_limit')
)
SELECT p.service AS source, r.service AS target, count(*)::bigint AS calls,
       count(*) FILTER (WHERE r.status = 2)::bigint AS errors,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY r.duration_us)::float8 AS p95_us
FROM recent r
JOIN spans p ON p.organization_id = sqlc.arg('organization_id') AND p.trace_id = r.trace_id AND p.span_id = r.parent_span_id
            AND p.time >= sqlc.arg('from_time')::timestamptz - INTERVAL '1 hour' AND p.time < sqlc.arg('to_time')
WHERE p.service <> r.service
GROUP BY 1, 2
ORDER BY calls DESC, 1, 2
LIMIT 500;

-- name: ServiceMapNodes :many
WITH recent AS MATERIALIZED (
    SELECT s.service, s.status, s.duration_us
    FROM spans s
    WHERE s.organization_id = sqlc.arg('organization_id') AND s.project_id = sqlc.arg('project_id')
      AND s.time >= sqlc.arg('from_time') AND s.time < sqlc.arg('to_time')
    ORDER BY s.time DESC
    LIMIT sqlc.arg('span_limit')
)
SELECT service, count(*)::bigint AS spans, count(*) FILTER (WHERE status = 2)::bigint AS errors,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_us)::float8 AS p95_us
FROM recent
GROUP BY service
ORDER BY spans DESC, service
LIMIT 200;

-- name: GetTraceSamplePercent :one
SELECT trace_sample_percent FROM projects
WHERE organization_id = $1 AND id = $2 AND status = 'active';

-- name: DropOldLogAndSpanChunks :one
SELECT drop_old_log_and_span_chunks()::int AS dropped;

-- name: EraseSubjectLogsAndSpans :one
SELECT erase_subject_logs_and_spans(
    sqlc.arg('organization_id')::uuid, sqlc.arg('project_id')::uuid, sqlc.arg('subject_field')::text, sqlc.arg('subject_value')::text,
    sqlc.arg('from_time')::timestamptz, sqlc.arg('to_time')::timestamptz)::bigint AS deleted;
