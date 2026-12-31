-- +goose Up
-- Phase 3: Metrics hypertables (metrics + metrics_1m with UNIQUE NULLS NOT DISTINCT
-- and RLS, no continuous aggregates, no columnstore — ADR-007, CTO #86), generic
-- telemetry_events hypertable (ADR-016), private chunk schemas, durable 7-day
-- deduplication tables, plan limits, and SECURITY DEFINER retention helpers.

-- +goose StatementBegin

CREATE SCHEMA vigia_metric_chunks;
REVOKE ALL ON SCHEMA vigia_metric_chunks FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA vigia_metric_chunks TO vigia_definer;

CREATE SCHEMA vigia_telemetry_event_chunks;
REVOKE ALL ON SCHEMA vigia_telemetry_event_chunks FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA vigia_telemetry_event_chunks TO vigia_definer;

-- Raw metrics hypertable (partitioned by `time`, 1-day chunks in private schema).
CREATE TABLE metrics (
    time            TIMESTAMPTZ NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    organization_id UUID NOT NULL,
    project_id      UUID NOT NULL,
    environment_id  UUID,
    name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    value           DOUBLE PRECISION NOT NULL,
    type            TEXT NOT NULL CHECK (type IN ('gauge', 'counter')),
    unit            TEXT NOT NULL DEFAULT '',
    labels          JSONB NOT NULL DEFAULT '{}'::jsonb,
    series_hash     BYTEA NOT NULL CHECK (octet_length(series_hash) = 32)
);

ALTER TABLE metrics ALTER COLUMN labels SET COMPRESSION lz4;

SELECT create_hypertable(
    'metrics',
    'time',
    chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_metric_chunks'
);

CREATE INDEX idx_metrics_org_proj_env_name_time
    ON metrics (organization_id, project_id, environment_id, name, time DESC);
CREATE INDEX idx_metrics_org_proj_series_time
    ON metrics (organization_id, project_id, series_hash, time DESC);

ALTER TABLE metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE metrics FORCE ROW LEVEL SECURITY;
CREATE POLICY metrics_tenant_isolation ON metrics
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- 1-minute metric roll-up hypertable (normal hypertable with RLS, updated
-- transactionally by the worker on the same deduplication boundary — ADR-007 §3.1).
CREATE TABLE metrics_1m (
    bucket          TIMESTAMPTZ NOT NULL,
    organization_id UUID NOT NULL,
    project_id      UUID NOT NULL,
    environment_id  UUID,
    name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    type            TEXT NOT NULL CHECK (type IN ('gauge', 'counter')),
    labels          JSONB NOT NULL DEFAULT '{}'::jsonb,
    series_hash     BYTEA NOT NULL CHECK (octet_length(series_hash) = 32),
    sum             DOUBLE PRECISION NOT NULL,
    count           BIGINT NOT NULL CHECK (count > 0),
    min             DOUBLE PRECISION NOT NULL,
    max             DOUBLE PRECISION NOT NULL,
    UNIQUE NULLS NOT DISTINCT (organization_id, project_id, environment_id, series_hash, bucket)
);

ALTER TABLE metrics_1m ALTER COLUMN labels SET COMPRESSION lz4;

SELECT create_hypertable(
    'metrics_1m',
    'bucket',
    chunk_time_interval => INTERVAL '7 days',
    associated_schema_name => 'vigia_metric_chunks'
);

CREATE INDEX idx_metrics_1m_org_proj_env_name_bucket
    ON metrics_1m (organization_id, project_id, environment_id, name, bucket DESC);

ALTER TABLE metrics_1m ENABLE ROW LEVEL SECURITY;
ALTER TABLE metrics_1m FORCE ROW LEVEL SECURITY;
CREATE POLICY metrics_1m_tenant_isolation ON metrics_1m
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Durable 7-day deduplication ledger for metric points (prevents double-counting on worker retries).
CREATE TABLE metric_event_ids (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID NOT NULL,
    event_id        TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 128),
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, event_id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_metric_event_ids_received_at ON metric_event_ids (received_at);

ALTER TABLE metric_event_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE metric_event_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY metric_event_ids_tenant_isolation ON metric_event_ids
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Generic telemetry events hypertable (ADR-016 §3.1: separated from platform audit_logs and issue_events).
CREATE TABLE telemetry_events (
    id              UUID NOT NULL,
    organization_id UUID NOT NULL,
    project_id      UUID NOT NULL,
    environment_id  UUID,
    event_id        TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 128),
    schema_version  SMALLINT NOT NULL DEFAULT 1,
    source          TEXT NOT NULL CHECK (source IN ('push', 'pull', 'check', 'otel')),
    event_type      TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 64),
    severity        TEXT NOT NULL DEFAULT 'info'
        CHECK (severity IN ('debug', 'info', 'warning', 'error', 'critical')),
    title           TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
    service_name    TEXT NOT NULL DEFAULT '',
    host_name       TEXT NOT NULL DEFAULT '',
    trace_id        TEXT NOT NULL DEFAULT '',
    span_id         TEXT NOT NULL DEFAULT '',
    occurred_at     TIMESTAMPTZ NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL,
    attributes      JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, received_at)
);

ALTER TABLE telemetry_events ALTER COLUMN attributes SET COMPRESSION lz4;

SELECT create_hypertable(
    'telemetry_events',
    'received_at',
    chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_telemetry_event_chunks'
);

CREATE INDEX idx_telemetry_events_org_proj_env_received
    ON telemetry_events (organization_id, project_id, environment_id, received_at DESC);
CREATE INDEX idx_telemetry_events_org_proj_type_received
    ON telemetry_events (organization_id, project_id, event_type, received_at DESC);

ALTER TABLE telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE telemetry_events FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_events_tenant_isolation ON telemetry_events
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Durable 7-day deduplication ledger for generic telemetry events (ADR-016 §3.2).
CREATE TABLE telemetry_event_ids (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID NOT NULL,
    event_id        TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 128),
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, project_id, event_id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_telemetry_event_ids_received_at ON telemetry_event_ids (received_at);

ALTER TABLE telemetry_event_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE telemetry_event_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_event_ids_tenant_isolation ON telemetry_event_ids
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

-- Plan limits for metrics and generic telemetry events (ADR-007 §3.3, ADR-016 §3.3).
ALTER TABLE plans
    ADD COLUMN max_active_series INT NOT NULL DEFAULT 5000 CHECK (max_active_series > 0),
    ADD COLUMN rate_limit_metrics_org_per_min INT NOT NULL DEFAULT 10000 CHECK (rate_limit_metrics_org_per_min > 0),
    ADD COLUMN rate_limit_metrics_key_per_min INT NOT NULL DEFAULT 5000 CHECK (rate_limit_metrics_key_per_min > 0),
    ADD COLUMN max_telemetry_events_per_month BIGINT NOT NULL DEFAULT 100000 CHECK (max_telemetry_events_per_month > 0),
    ADD COLUMN max_telemetry_events_per_day BIGINT NOT NULL DEFAULT 20000 CHECK (max_telemetry_events_per_day > 0),
    ADD COLUMN metric_raw_retention_days INT NOT NULL DEFAULT 30 CHECK (metric_raw_retention_days > 0),
    ADD COLUMN metric_agg_retention_days INT NOT NULL DEFAULT 90 CHECK (metric_agg_retention_days > 0);

ALTER TABLE usage_aggregates
    DROP CONSTRAINT IF EXISTS usage_aggregates_resource_check;
ALTER TABLE usage_aggregates
    ADD CONSTRAINT usage_aggregates_resource_check
    CHECK (resource IN ('events', 'whatsapp', 'telemetry_events'));

ALTER TABLE quota_notifications
    DROP CONSTRAINT IF EXISTS quota_notifications_resource_check;
ALTER TABLE quota_notifications
    ADD CONSTRAINT quota_notifications_resource_check
    CHECK (resource IN ('events', 'whatsapp', 'telemetry_events'));

-- Explicit privileges (ADR-008, ADR-007 §3.1, ADR-016 §3.1).
REVOKE ALL ON TABLE metrics, metrics_1m, metric_event_ids, telemetry_events, telemetry_event_ids FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE metrics, metrics_1m, metric_event_ids, telemetry_events, telemetry_event_ids TO vigia_app;

ALTER TABLE metrics OWNER TO vigia_definer;
ALTER TABLE metrics_1m OWNER TO vigia_definer;
ALTER TABLE telemetry_events OWNER TO vigia_definer;
GRANT SELECT, DELETE ON TABLE metric_event_ids, telemetry_event_ids TO vigia_definer;

-- SECURITY DEFINER retention helper: drops chunks older than hardcoded minimum windows
-- (metrics >= 30d, metrics_1m >= 90d, telemetry_events >= 30d — ADR-007 §3.4, ADR-016 §3.3).
CREATE OR REPLACE FUNCTION drop_old_telemetry_chunks(p_now timestamptz DEFAULT now())
RETURNS TABLE (
    dropped_metrics          int,
    dropped_metrics_1m       int,
    dropped_telemetry_events int
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ref    timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_m      int := 0;
    v_m1m    int := 0;
    v_tevt   int := 0;
    v_chunk  text;
BEGIN
    FOR v_chunk IN
        SELECT drop_chunks('public.metrics'::regclass, older_than => v_ref - INTERVAL '30 days')
    LOOP
        v_m := v_m + 1;
    END LOOP;

    FOR v_chunk IN
        SELECT drop_chunks('public.metrics_1m'::regclass, older_than => v_ref - INTERVAL '90 days')
    LOOP
        v_m1m := v_m1m + 1;
    END LOOP;

    FOR v_chunk IN
        SELECT drop_chunks('public.telemetry_events'::regclass, older_than => v_ref - INTERVAL '30 days')
    LOOP
        v_tevt := v_tevt + 1;
    END LOOP;

    RETURN QUERY SELECT v_m, v_m1m, v_tevt;
END;
$$;

ALTER FUNCTION drop_old_telemetry_chunks(timestamptz) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION drop_old_telemetry_chunks(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION drop_old_telemetry_chunks(timestamptz) TO vigia_app;

-- SECURITY DEFINER batch cleanup for 7-day telemetry dedup ledgers.
CREATE OR REPLACE FUNCTION purge_telemetry_dedup_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_metric_ids          bigint,
    deleted_telemetry_event_ids bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref   timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_mids  bigint;
    v_tids  bigint;
BEGIN
    DELETE FROM public.metric_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.metric_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_mids = ROW_COUNT;

    DELETE FROM public.telemetry_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.telemetry_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tids = ROW_COUNT;

    RETURN QUERY SELECT v_mids, v_tids;
END;
$$;

ALTER FUNCTION purge_telemetry_dedup_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_telemetry_dedup_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_telemetry_dedup_batch(timestamptz, int) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS purge_telemetry_dedup_batch(timestamptz, int);
DROP FUNCTION IF EXISTS drop_old_telemetry_chunks(timestamptz);
REVOKE SELECT, DELETE ON TABLE metric_event_ids, telemetry_event_ids FROM vigia_definer;

DELETE FROM quota_notifications WHERE resource = 'telemetry_events';
ALTER TABLE quota_notifications DROP CONSTRAINT IF EXISTS quota_notifications_resource_check;
ALTER TABLE quota_notifications
    ADD CONSTRAINT quota_notifications_resource_check
    CHECK (resource IN ('events', 'whatsapp'));

DELETE FROM usage_aggregates WHERE resource = 'telemetry_events';
ALTER TABLE usage_aggregates DROP CONSTRAINT IF EXISTS usage_aggregates_resource_check;
ALTER TABLE usage_aggregates
    ADD CONSTRAINT usage_aggregates_resource_check
    CHECK (resource IN ('events', 'whatsapp'));

ALTER TABLE plans
    DROP COLUMN IF EXISTS metric_agg_retention_days,
    DROP COLUMN IF EXISTS metric_raw_retention_days,
    DROP COLUMN IF EXISTS max_telemetry_events_per_day,
    DROP COLUMN IF EXISTS max_telemetry_events_per_month,
    DROP COLUMN IF EXISTS rate_limit_metrics_key_per_min,
    DROP COLUMN IF EXISTS rate_limit_metrics_org_per_min,
    DROP COLUMN IF EXISTS max_active_series;

DROP TABLE IF EXISTS telemetry_event_ids;
DROP TABLE IF EXISTS telemetry_events;
DROP TABLE IF EXISTS metric_event_ids;
DROP TABLE IF EXISTS metrics_1m;
DROP TABLE IF EXISTS metrics;
DROP SCHEMA IF EXISTS vigia_telemetry_event_chunks;
DROP SCHEMA IF EXISTS vigia_metric_chunks;

-- +goose StatementEnd
