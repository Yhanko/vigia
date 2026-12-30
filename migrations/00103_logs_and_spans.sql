-- +goose Up
-- Logs and spans received over OTLP or as plain JSON (ADR-006, ADR-022):
-- hypertables with RLS in private chunk schemas, plan limits, the server-side
-- trace sample of each project and the trace of each error event.

-- +goose StatementBegin

ALTER TABLE plans
    ADD COLUMN max_logs_per_day INT NOT NULL DEFAULT 50000 CHECK (max_logs_per_day > 0),
    ADD COLUMN max_spans_per_day INT NOT NULL DEFAULT 50000 CHECK (max_spans_per_day > 0),
    ADD COLUMN max_records_per_min INT NOT NULL DEFAULT 5000 CHECK (max_records_per_min > 0);

-- telemetry_events belongs to the metrics module (Phase 3).
ALTER TABLE usage_aggregates DROP CONSTRAINT IF EXISTS usage_aggregates_resource_check;
ALTER TABLE usage_aggregates ADD CONSTRAINT usage_aggregates_resource_check
    CHECK (resource IN ('events', 'whatsapp', 'telemetry_events', 'logs', 'spans', 'spans_unsampled'));

ALTER TABLE projects
    ADD COLUMN trace_sample_percent SMALLINT NOT NULL DEFAULT 100 CHECK (trace_sample_percent BETWEEN 0 AND 100);

CREATE SCHEMA vigia_log_chunks;
CREATE SCHEMA vigia_span_chunks;
REVOKE ALL ON SCHEMA vigia_log_chunks, vigia_span_chunks FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA vigia_log_chunks, vigia_span_chunks TO vigia_definer;

CREATE TABLE logs (
    time               TIMESTAMPTZ NOT NULL,
    id                 UUID        NOT NULL,
    organization_id    UUID        NOT NULL,
    project_id         UUID        NOT NULL,
    environment_id     UUID,
    received_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    severity           SMALLINT    NOT NULL CHECK (severity BETWEEN 1 AND 24),
    service            TEXT        NOT NULL,
    body               TEXT        NOT NULL,
    trace_id           BYTEA       CHECK (octet_length(trace_id) = 16),
    span_id            BYTEA       CHECK (octet_length(span_id) = 8),
    attributes         JSONB       NOT NULL DEFAULT '{}',
    resource           JSONB       NOT NULL DEFAULT '{}',
    dropped_attributes INT         NOT NULL DEFAULT 0 CHECK (dropped_attributes >= 0),
    -- severity and service only let a search discard rows inside the index: each
    -- row read from the table is a random read, as organizations are interleaved.
    PRIMARY KEY (organization_id, project_id, time, id, severity, service)
);
ALTER TABLE logs ALTER COLUMN body SET COMPRESSION lz4;
ALTER TABLE logs ALTER COLUMN attributes SET COMPRESSION lz4;
ALTER TABLE logs ALTER COLUMN resource SET COMPRESSION lz4;

CREATE TABLE spans (
    time               TIMESTAMPTZ NOT NULL,
    organization_id    UUID        NOT NULL,
    project_id         UUID        NOT NULL,
    environment_id     UUID,
    received_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    trace_id           BYTEA       NOT NULL CHECK (octet_length(trace_id) = 16),
    span_id            BYTEA       NOT NULL CHECK (octet_length(span_id) = 8),
    parent_span_id     BYTEA       CHECK (octet_length(parent_span_id) = 8),
    service            TEXT        NOT NULL,
    name               TEXT        NOT NULL,
    kind               SMALLINT    NOT NULL CHECK (kind BETWEEN 0 AND 5),
    status             SMALLINT    NOT NULL CHECK (status BETWEEN 0 AND 2),
    duration_us        BIGINT      NOT NULL CHECK (duration_us >= 0),
    attributes         JSONB       NOT NULL DEFAULT '{}',
    resource           JSONB       NOT NULL DEFAULT '{}',
    events             JSONB       NOT NULL DEFAULT '[]',
    dropped_attributes INT         NOT NULL DEFAULT 0 CHECK (dropped_attributes >= 0),
    PRIMARY KEY (organization_id, trace_id, span_id, time)
);
ALTER TABLE spans ALTER COLUMN attributes SET COMPRESSION lz4;
ALTER TABLE spans ALTER COLUMN resource SET COMPRESSION lz4;
ALTER TABLE spans ALTER COLUMN events SET COMPRESSION lz4;

-- No default index on time alone: every query starts with the organization.
SELECT create_hypertable('logs', 'time', chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_log_chunks', create_default_indexes => false);
SELECT create_hypertable('spans', 'time', chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_span_chunks', create_default_indexes => false);

CREATE INDEX idx_logs_org_trace ON logs (organization_id, trace_id, time) WHERE trace_id IS NOT NULL;
-- The list of traces, with its filters: few spans are roots.
CREATE INDEX idx_spans_org_project_root ON spans (organization_id, project_id, time, span_id, status, service, duration_us)
    WHERE parent_span_id IS NULL;
CREATE INDEX idx_spans_org_project_time ON spans (organization_id, project_id, time DESC);

ALTER TABLE logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE logs FORCE ROW LEVEL SECURITY;
CREATE POLICY logs_tenant_isolation ON logs
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);
ALTER TABLE spans ENABLE ROW LEVEL SECURITY;
ALTER TABLE spans FORCE ROW LEVEL SECURITY;
CREATE POLICY spans_tenant_isolation ON spans
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE logs, spans FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE logs, spans TO vigia_app;
ALTER TABLE logs OWNER TO vigia_definer;
ALTER TABLE spans OWNER TO vigia_definer;

CREATE FUNCTION drop_old_log_and_span_chunks()
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_logs  int;
    v_spans int;
BEGIN
    SELECT count(*) INTO v_logs
      FROM drop_chunks('public.logs'::regclass, older_than => now() - INTERVAL '7 days');
    SELECT count(*) INTO v_spans
      FROM drop_chunks('public.spans'::regclass, older_than => now() - INTERVAL '7 days');
    RETURN v_logs + v_spans;
END;
$$;

-- Deletes one person's logs and spans in a period. vigia_app cannot delete from
-- these tables, so this only works for the current organization and while an
-- erasure request of that project is running.
CREATE FUNCTION erase_subject_logs_and_spans(
    p_org uuid, p_project uuid, p_field text, p_value text, p_from timestamptz, p_to timestamptz)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_keys  text[];
    v_logs  bigint;
    v_spans bigint;
BEGIN
    v_keys := CASE p_field
        WHEN 'user.id' THEN ARRAY['user.id', 'enduser.id']
        WHEN 'user.email' THEN ARRAY['user.email']
    END;
    IF v_keys IS NULL OR COALESCE(p_value, '') = ''
       OR p_org IS DISTINCT FROM NULLIF(current_setting('app.organization_id', true), '')::uuid
       OR NOT EXISTS (
           SELECT 1 FROM public.data_requests d
            WHERE d.organization_id = p_org AND d.project_id = p_project
              AND d.kind = 'erasure' AND d.status = 'running')
    THEN
        RAISE EXCEPTION 'erase_subject_logs_and_spans: no running erasure request' USING ERRCODE = 'check_violation';
    END IF;

    DELETE FROM public.logs l
     WHERE l.organization_id = p_org AND l.project_id = p_project AND l.time >= p_from AND l.time < p_to
       AND EXISTS (SELECT 1 FROM unnest(v_keys) k
                    WHERE lower(l.attributes ->> k) = lower(p_value)
                       OR lower(l.attributes #>> string_to_array(k, '.')) = lower(p_value));
    GET DIAGNOSTICS v_logs = ROW_COUNT;

    DELETE FROM public.spans s
     WHERE s.organization_id = p_org AND s.project_id = p_project AND s.time >= p_from AND s.time < p_to
       AND EXISTS (SELECT 1 FROM unnest(v_keys) k
                    WHERE lower(s.attributes ->> k) = lower(p_value)
                       OR lower(s.attributes #>> string_to_array(k, '.')) = lower(p_value)
                       OR EXISTS (SELECT 1 FROM jsonb_array_elements(s.events) e
                                   WHERE lower(e -> 'attributes' ->> k) = lower(p_value)));
    GET DIAGNOSTICS v_spans = ROW_COUNT;
    RETURN v_logs + v_spans;
END;
$$;

ALTER FUNCTION drop_old_log_and_span_chunks() OWNER TO vigia_definer;
ALTER FUNCTION erase_subject_logs_and_spans(uuid, uuid, text, text, timestamptz, timestamptz) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION drop_old_log_and_span_chunks(),
    erase_subject_logs_and_spans(uuid, uuid, text, text, timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION drop_old_log_and_span_chunks(),
    erase_subject_logs_and_spans(uuid, uuid, text, text, timestamptz, timestamptz) TO vigia_app;

-- Links an error to its trace (ADR-022 §3.6). Older events keep NULL.
ALTER TABLE issue_events ADD COLUMN trace_id BYTEA CHECK (octet_length(trace_id) = 16);
CREATE INDEX idx_issue_events_org_trace ON issue_events (organization_id, trace_id, received_at)
    WHERE trace_id IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_issue_events_org_trace;
ALTER TABLE issue_events DROP COLUMN IF EXISTS trace_id;
DROP FUNCTION IF EXISTS erase_subject_logs_and_spans(uuid, uuid, text, text, timestamptz, timestamptz);
DROP FUNCTION IF EXISTS drop_old_log_and_span_chunks();
DROP TABLE IF EXISTS spans;
DROP TABLE IF EXISTS logs;
DROP SCHEMA IF EXISTS vigia_span_chunks;
DROP SCHEMA IF EXISTS vigia_log_chunks;
ALTER TABLE projects DROP COLUMN IF EXISTS trace_sample_percent;
DELETE FROM usage_aggregates WHERE resource IN ('logs', 'spans', 'spans_unsampled');
ALTER TABLE usage_aggregates DROP CONSTRAINT IF EXISTS usage_aggregates_resource_check;
ALTER TABLE usage_aggregates ADD CONSTRAINT usage_aggregates_resource_check
    CHECK (resource IN ('events', 'whatsapp', 'telemetry_events'));
ALTER TABLE plans
    DROP COLUMN IF EXISTS max_records_per_min,
    DROP COLUMN IF EXISTS max_spans_per_day,
    DROP COLUMN IF EXISTS max_logs_per_day;

-- +goose StatementEnd
