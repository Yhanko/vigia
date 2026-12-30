-- +goose Up
-- Uptime monitors, their results and saved dashboards (README §7.3, §7.4, §8.2).

-- +goose StatementBegin

ALTER TABLE plans ADD COLUMN max_monitors INT NOT NULL DEFAULT 20 CHECK (max_monitors > 0);

CREATE TABLE monitors (
    id                    UUID        PRIMARY KEY,
    organization_id       UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id            UUID        NOT NULL,
    environment_id        UUID,
    name                  TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    url                   TEXT        NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    method                TEXT        NOT NULL CHECK (method IN ('GET', 'HEAD')),
    interval_seconds      INT         NOT NULL CHECK (interval_seconds BETWEEN 60 AND 3600),
    timeout_ms            INT         NOT NULL CHECK (timeout_ms BETWEEN 1000 AND 30000),
    retries               INT         NOT NULL CHECK (retries BETWEEN 0 AND 3),
    -- Empty means any 2xx.
    expected_statuses     INT[]       NOT NULL DEFAULT '{}' CHECK (cardinality(expected_statuses) <= 20),
    expected_content      TEXT        CHECK (length(expected_content) BETWEEN 1 AND 200),
    follow_redirects      BOOLEAN     NOT NULL DEFAULT false,
    failure_threshold     INT         NOT NULL CHECK (failure_threshold BETWEEN 1 AND 10),
    recovery_threshold    INT         NOT NULL CHECK (recovery_threshold BETWEEN 1 AND 10),
    severity              TEXT        NOT NULL CHECK (severity IN ('warning', 'critical')),
    enabled               BOOLEAN     NOT NULL DEFAULT true,
    state                 TEXT        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'up', 'down')),
    consecutive_failures  INT         NOT NULL DEFAULT 0,
    consecutive_successes INT         NOT NULL DEFAULT 0,
    state_changed_at      TIMESTAMPTZ,
    last_checked_at       TIMESTAMPTZ,
    next_check_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by            UUID        REFERENCES users(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id)
);
CREATE INDEX idx_monitors_project ON monitors (organization_id, project_id, created_at);
CREATE INDEX idx_monitors_due ON monitors (next_check_at) WHERE enabled;

ALTER TABLE monitors ENABLE ROW LEVEL SECURITY;
ALTER TABLE monitors FORCE ROW LEVEL SECURITY;
CREATE POLICY monitors_tenant_isolation ON monitors
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE monitors FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE monitors TO vigia_app;
GRANT SELECT, UPDATE, DELETE, REFERENCES ON TABLE monitors TO vigia_definer;

-- Same shape as issue_events: RLS, and chunks in a schema nobody else can use,
-- because a chunk read directly has no RLS (ADR-003 §7.4).
CREATE SCHEMA vigia_monitor_chunks;
REVOKE ALL ON SCHEMA vigia_monitor_chunks FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA vigia_monitor_chunks TO vigia_definer;

CREATE TABLE monitor_check_results (
    -- When the check was scheduled: the same job run twice writes one row.
    checked_at      TIMESTAMPTZ NOT NULL,
    organization_id UUID        NOT NULL,
    project_id      UUID        NOT NULL,
    monitor_id      UUID        NOT NULL,
    status          TEXT        NOT NULL CHECK (status IN ('up', 'down')),
    http_status     INT,
    latency_ms      INT         NOT NULL CHECK (latency_ms >= 0),
    error_code      TEXT,
    attempts        INT         NOT NULL CHECK (attempts >= 1),
    -- Neither kind counts towards uptime or changes the monitor's state.
    maintenance     BOOLEAN     NOT NULL DEFAULT false,
    manual          BOOLEAN     NOT NULL DEFAULT false,
    PRIMARY KEY (organization_id, monitor_id, checked_at),
    FOREIGN KEY (organization_id, monitor_id) REFERENCES monitors (organization_id, id) ON DELETE CASCADE
);

SELECT create_hypertable(
    'monitor_check_results',
    'checked_at',
    chunk_time_interval => INTERVAL '1 day',
    associated_schema_name => 'vigia_monitor_chunks'
);

ALTER TABLE monitor_check_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE monitor_check_results FORCE ROW LEVEL SECURITY;
CREATE POLICY monitor_check_results_tenant_isolation ON monitor_check_results
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE monitor_check_results FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE monitor_check_results TO vigia_app;
ALTER TABLE monitor_check_results OWNER TO vigia_definer;

-- Takes the monitors whose check is due and books their next one. Runs in the
-- transaction that enqueues the checks, so none is lost or enqueued twice.
CREATE FUNCTION claim_due_monitors(p_limit int DEFAULT 500)
RETURNS TABLE (organization_id uuid, monitor_id uuid)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH due AS (
        SELECT m.id FROM public.monitors m
          JOIN public.projects p ON p.id = m.project_id AND p.status = 'active'
          JOIN public.organizations o ON o.id = m.organization_id AND o.status = 'active'
         WHERE m.enabled AND m.next_check_at <= now()
         ORDER BY m.next_check_at
         LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 1000)
           FOR UPDATE OF m SKIP LOCKED
    )
    UPDATE public.monitors m
       -- Keeps the monitor's own rhythm, except after an outage: missed checks
       -- are not made up for.
       SET next_check_at = GREATEST(m.next_check_at, now() - make_interval(secs => m.interval_seconds) + INTERVAL '1 second')
                           + make_interval(secs => m.interval_seconds)
      FROM due WHERE m.id = due.id
    RETURNING m.organization_id, m.id
$$;

CREATE FUNCTION drop_old_monitor_chunks()
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_dropped int;
BEGIN
    SELECT count(*) INTO v_dropped
      FROM drop_chunks('public.monitor_check_results'::regclass, older_than => now() - INTERVAL '31 days');
    RETURN v_dropped;
END;
$$;

CREATE TABLE dashboards (
    id              UUID        PRIMARY KEY,
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID,
    name            TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    -- Widgets; config.schemaVersion says which format this is.
    config          JSONB       NOT NULL CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 65536),
    -- Goes up on every change; an update must name the revision it read.
    revision        INT         NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by      UUID        REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_dashboards_org ON dashboards (organization_id, created_at);

ALTER TABLE dashboards ENABLE ROW LEVEL SECURITY;
ALTER TABLE dashboards FORCE ROW LEVEL SECURITY;
CREATE POLICY dashboards_tenant_isolation ON dashboards
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE dashboards FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE dashboards TO vigia_app;
GRANT SELECT, DELETE ON TABLE dashboards TO vigia_definer;

ALTER FUNCTION claim_due_monitors(int) OWNER TO vigia_definer;
ALTER FUNCTION drop_old_monitor_chunks() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION claim_due_monitors(int), drop_old_monitor_chunks() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_due_monitors(int), drop_old_monitor_chunks() TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS drop_old_monitor_chunks();
DROP FUNCTION IF EXISTS claim_due_monitors(int);
DROP TABLE IF EXISTS dashboards;
DROP TABLE IF EXISTS monitor_check_results;
DROP TABLE IF EXISTS monitors;
DROP SCHEMA IF EXISTS vigia_monitor_chunks;
ALTER TABLE plans DROP COLUMN IF EXISTS max_monitors;

-- +goose StatementEnd
