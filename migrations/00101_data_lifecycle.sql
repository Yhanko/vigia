-- +goose Up
-- Data-subject requests (export and erasure) and the definitive purge of
-- deleted projects and organizations 14 days after the request
-- (README §17.2, ADR-009 §3.5, docs/product/critical-flows.md §4).

-- +goose StatementBegin

CREATE TABLE data_requests (
    id                UUID        PRIMARY KEY,
    organization_id   UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id        UUID,
    kind              TEXT        NOT NULL CHECK (kind IN ('export', 'erasure')),
    status            TEXT        NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'completed', 'failed', 'expired')),
    -- Which field identifies the person; the value itself is personal data, so
    -- it is encrypted and cleared as soon as the request ends.
    subject_field     TEXT        CHECK (subject_field IN ('user.id', 'user.email')),
    subject_encrypted BYTEA,
    affected_events   BIGINT      NOT NULL DEFAULT 0 CHECK (affected_events >= 0),
    part_count        INT         NOT NULL DEFAULT 0 CHECK (part_count >= 0),
    size_bytes        BIGINT      NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    requested_by      UUID        REFERENCES users(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at      TIMESTAMPTZ,
    expires_at        TIMESTAMPTZ,
    FOREIGN KEY (organization_id, project_id)
        REFERENCES projects (organization_id, id) ON DELETE CASCADE,
    CHECK ((kind = 'erasure') = (project_id IS NOT NULL)),
    CHECK ((kind = 'erasure') = (subject_field IS NOT NULL)),
    CHECK (status IN ('pending', 'running') OR subject_encrypted IS NULL)
);

CREATE INDEX idx_data_requests_org_created
    ON data_requests (organization_id, created_at DESC, id DESC);

-- One export at a time per organization: each one reads every event it has.
CREATE UNIQUE INDEX data_requests_one_active_export
    ON data_requests (organization_id)
    WHERE kind = 'export' AND status IN ('pending', 'running');

ALTER TABLE data_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE data_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY data_requests_tenant_isolation ON data_requests
    USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

REVOKE ALL ON TABLE data_requests FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE data_requests TO vigia_app;

-- The purge function deletes from every tenant table that exists. Later
-- migrations that add one must grant the same (guarded by a test).
DO $$
DECLARE
    v_table text;
BEGIN
    FOR v_table IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped
        WHERE c.relkind IN ('r', 'p')
    LOOP
        EXECUTE format('GRANT SELECT, DELETE ON TABLE public.%I TO vigia_definer', v_table);
    END LOOP;
END;
$$;
GRANT SELECT, UPDATE ON TABLE organizations TO vigia_definer;
GRANT UPDATE ON TABLE data_requests TO vigia_definer;

-- What is due: whole organizations first, then projects deleted on their own.
CREATE FUNCTION list_due_purges(p_limit int DEFAULT 50)
RETURNS TABLE (organization_id uuid, project_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    (SELECT o.id, NULL::uuid
       FROM public.organizations o
      WHERE o.status = 'pending_deletion' AND o.purge_after <= now()
      ORDER BY o.purge_after
      LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200))
    UNION ALL
    (SELECT p.organization_id, p.id
       FROM public.projects p
       JOIN public.organizations o ON o.id = p.organization_id
      WHERE p.status = 'deleting' AND p.deleted_at <= now() - INTERVAL '14 days'
        AND NOT (o.status = 'pending_deletion' AND o.purge_after <= now())
      ORDER BY p.deleted_at
      LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200))
$$;

-- Deletes one batch of a due project (p_project) or organization (p_project
-- NULL). The conditions are checked here, not by the caller: a bug in the
-- worker cannot delete a live tenant. When nothing is left it removes the
-- project, or turns the organization into an anonymous tombstone, because
-- audit_logs keep pointing to it until their own retention ends.
CREATE FUNCTION purge_tenant_batch(p_org uuid, p_project uuid, p_limit int DEFAULT 1000)
RETURNS TABLE (deleted_rows bigint, done boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit   int := LEAST(GREATEST(COALESCE(p_limit, 1000), 1), 5000);
    v_total   bigint := 0;
    v_count   bigint;
    v_blocked text;
    v_table   text;
    v_filter  text;
BEGIN
    IF p_project IS NULL THEN
        PERFORM 1 FROM public.organizations o
         WHERE o.id = p_org AND o.status = 'pending_deletion' AND o.purge_after <= now()
           FOR UPDATE;
        v_filter := 'organization_id = $1';
    ELSE
        PERFORM 1 FROM public.projects p
         WHERE p.id = p_project AND p.organization_id = p_org
           AND p.status = 'deleting' AND p.deleted_at <= now() - INTERVAL '14 days';
        v_filter := 'organization_id = $1 AND project_id = $2';
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'purge_tenant_batch: not due for deletion' USING ERRCODE = 'check_violation';
    END IF;

    FOR v_table IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped
        WHERE c.relkind IN ('r', 'p')
          AND c.relname NOT IN ('organizations', 'projects', 'audit_logs')
          AND (p_project IS NULL OR EXISTS (
                SELECT 1 FROM pg_attribute b
                WHERE b.attrelid = c.oid AND b.attname = 'project_id' AND NOT b.attisdropped))
        ORDER BY c.relname
    LOOP
        BEGIN
            -- ctid is only unique inside a chunk; the filter is repeated so a
            -- repeated ctid in another chunk can never match another tenant.
            EXECUTE format(
                'DELETE FROM public.%1$I WHERE %2$s AND ctid = ANY (ARRAY(SELECT ctid FROM public.%1$I WHERE %2$s LIMIT $3))',
                v_table, v_filter) USING p_org, p_project, v_limit;
            GET DIAGNOSTICS v_count = ROW_COUNT;
            v_total := v_total + v_count;
        EXCEPTION WHEN foreign_key_violation THEN
            -- A child table comes later in the list: the next batch retries.
            v_blocked := v_table;
        END;
    END LOOP;

    IF v_total > 0 THEN
        RETURN QUERY SELECT v_total, false;
        RETURN;
    END IF;
    IF v_blocked IS NOT NULL THEN
        RAISE EXCEPTION 'purge_tenant_batch: table % is still referenced', v_blocked;
    END IF;

    IF p_project IS NULL THEN
        DELETE FROM public.projects WHERE organization_id = p_org;
        UPDATE public.organizations
           SET status = 'deleted', name = 'deleted', slug = 'deleted-' || id::text,
               purge_after = NULL, updated_at = now()
         WHERE id = p_org;
    ELSE
        DELETE FROM public.projects WHERE organization_id = p_org AND id = p_project;
    END IF;
    RETURN QUERY SELECT 0::bigint, true;
END;
$$;

-- Ends the life of requests: exports expire, stuck ones fail (and lose the
-- person's identifier), and all of them go after 90 days.
CREATE FUNCTION expire_data_requests()
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_total bigint := 0;
    v_count bigint;
BEGIN
    UPDATE public.data_requests SET status = 'expired'
     WHERE status = 'completed' AND expires_at <= now();
    GET DIAGNOSTICS v_count = ROW_COUNT;
    v_total := v_total + v_count;

    UPDATE public.data_requests
       SET status = 'failed', subject_encrypted = NULL, completed_at = now()
     WHERE status IN ('pending', 'running') AND created_at < now() - INTERVAL '2 days';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    v_total := v_total + v_count;

    DELETE FROM public.data_requests WHERE created_at < now() - INTERVAL '90 days';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_total + v_count;
END;
$$;

ALTER FUNCTION list_due_purges(int) OWNER TO vigia_definer;
ALTER FUNCTION purge_tenant_batch(uuid, uuid, int) OWNER TO vigia_definer;
ALTER FUNCTION expire_data_requests() OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION list_due_purges(int), purge_tenant_batch(uuid, uuid, int), expire_data_requests() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_due_purges(int), purge_tenant_batch(uuid, uuid, int), expire_data_requests() TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS expire_data_requests();
DROP FUNCTION IF EXISTS purge_tenant_batch(uuid, uuid, int);
DROP FUNCTION IF EXISTS list_due_purges(int);
DROP TABLE IF EXISTS data_requests;

-- Back to the grants vigia_definer had before. Revoking a table privilege also
-- drops the column ones, so those are granted again.
REVOKE ALL ON TABLE
    organizations, projects, environments, api_credentials, memberships, invitations, teams,
    team_members, quota_notifications, alert_rules, alert_rule_states, notification_policies,
    notification_destinations, notification_subscriptions, whatsapp_optin_challenges,
    releases, artifact_bundles
FROM vigia_definer;
GRANT SELECT (id, name, slug, status) ON TABLE organizations TO vigia_definer;
GRANT SELECT (organization_id, user_id, role, status) ON TABLE memberships TO vigia_definer;
GRANT SELECT (id, organization_id, token_hash) ON TABLE invitations TO vigia_definer;
GRANT SELECT (id, organization_id, public_id, status, allow_request_body, allow_user_ip, inbound_filters) ON projects TO vigia_definer;
GRANT SELECT (id, organization_id, project_id, environment_id, kind, prefix, public_key, secret_hash, scopes, allowed_origins, expires_at, revoked_at)
    ON api_credentials TO vigia_definer;
GRANT SELECT ON TABLE alert_rules, alert_rule_states TO vigia_definer;
GRANT SELECT (id, organization_id, channel, address_hmac) ON TABLE notification_destinations TO vigia_definer;
GRANT SELECT (id, organization_id, destination_id, phone_hmac, used_at, expires_at, created_at) ON TABLE whatsapp_optin_challenges TO vigia_definer;

-- +goose StatementEnd
