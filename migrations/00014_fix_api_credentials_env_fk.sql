-- +goose Up
-- Fix composite FK on api_credentials (from published migration 00006) so
-- deleting an environment sets ONLY environment_id = NULL instead of attempting
-- to set NOT NULL organization_id = NULL (PostgreSQL >= 15, CTO #57).

-- +goose StatementBegin

DO $$
DECLARE
    v_conname text;
BEGIN
    SELECT c.conname INTO v_conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'public'
      AND t.relname = 'api_credentials'
      AND c.contype = 'f'
      AND c.confdeltype = 'n'
      AND array_length(c.conkey, 1) > 1
    LIMIT 1;

    IF v_conname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.api_credentials DROP CONSTRAINT %I', v_conname);
    END IF;
END
$$;

ALTER TABLE api_credentials
    ADD CONSTRAINT api_credentials_organization_id_environment_id_fkey
    FOREIGN KEY (organization_id, environment_id)
    REFERENCES environments (organization_id, id)
    ON DELETE SET NULL (environment_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE api_credentials
    DROP CONSTRAINT IF EXISTS api_credentials_organization_id_environment_id_fkey;

ALTER TABLE api_credentials
    ADD CONSTRAINT api_credentials_organization_id_environment_id_fkey
    FOREIGN KEY (organization_id, environment_id)
    REFERENCES environments (organization_id, id)
    ON DELETE SET NULL;

-- +goose StatementEnd
