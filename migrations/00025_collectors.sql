-- +goose Up
-- Phase 6: Pull Collectors (http_get_json & db_readonly, ADR-012).
-- Encrypted credentials bound to org+collector (ADR-015), cursor watermark +
-- tiebreaker, failure backoff & 20-failure auto-disable, RLS ENABLE+FORCE,
-- and parameterless SECURITY DEFINER scheduler discovery helper.

-- +goose StatementBegin

CREATE TABLE collectors (
    id                    UUID PRIMARY KEY,
    organization_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id            UUID NOT NULL,
    environment_id        UUID,
    name                  TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    kind                  TEXT NOT NULL CHECK (kind IN ('http_get_json', 'db_readonly')),
    output_kind           TEXT NOT NULL DEFAULT 'events' CHECK (output_kind IN ('metrics', 'events')),
    enabled               BOOLEAN NOT NULL DEFAULT true,
    interval_seconds      INT NOT NULL DEFAULT 300 CHECK (interval_seconds BETWEEN 60 AND 86400),
    timeout_seconds       INT NOT NULL DEFAULT 10 CHECK (timeout_seconds BETWEEN 1 AND 30),
    config                JSONB NOT NULL CHECK (jsonb_typeof(config) = 'object'),
    credentials_encrypted BYTEA,
    cursor_value          TEXT NOT NULL DEFAULT '',
    cursor_tiebreaker     TEXT NOT NULL DEFAULT '',
    cursor_updated_at     TIMESTAMPTZ,
    consecutive_failures  INT NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_error_code       TEXT NOT NULL DEFAULT '',
    last_run_at           TIMESTAMPTZ,
    next_run_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_reason       TEXT,
    created_by            UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id)
        REFERENCES environments (organization_id, id) ON DELETE SET NULL (environment_id)
);

CREATE INDEX idx_collectors_org_proj ON collectors (organization_id, project_id, created_at DESC);
CREATE INDEX idx_collectors_due ON collectors (next_run_at) WHERE enabled = true;

ALTER TABLE collectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE collectors FORCE ROW LEVEL SECURITY;
CREATE POLICY collectors_tenant_isolation ON collectors
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE collectors FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE collectors TO vigia_app;
GRANT SELECT ON TABLE collectors TO vigia_definer;

-- Parameterless SECURITY DEFINER helper returning ONLY (organization_id, collector_id)
-- for due collectors so vigia fetcher can enqueue River jobs on queue `collectors`.
CREATE OR REPLACE FUNCTION list_due_collectors()
RETURNS TABLE (
    organization_id UUID,
    collector_id    UUID
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT c.organization_id, c.id AS collector_id
    FROM public.collectors c
    JOIN public.organizations o ON o.id = c.organization_id
    JOIN public.projects p ON p.organization_id = c.organization_id AND p.id = c.project_id
    WHERE c.enabled = true
      AND o.status = 'active'
      AND p.status = 'active'
      AND c.next_run_at <= now()
    ORDER BY c.next_run_at ASC
    LIMIT 100;
$$;

ALTER FUNCTION list_due_collectors() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_due_collectors() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_due_collectors() TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS list_due_collectors();
DROP TABLE IF EXISTS collectors;

-- +goose StatementEnd
