-- +goose Up
-- Last success of platform jobs that run outside the Go processes (the backup
-- container). Platform data only: no organization_id because no row belongs to
-- a customer. The writer is the owner role; vigia_app can only read it to
-- export vigia_heartbeat_age_seconds (README §14.1 "frescura do backup").
CREATE TABLE platform_heartbeats (
    name            text        PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    last_success_at timestamptz NOT NULL
);

REVOKE ALL ON platform_heartbeats FROM PUBLIC;
REVOKE ALL ON platform_heartbeats FROM vigia_app;
GRANT SELECT ON platform_heartbeats TO vigia_app;

-- +goose Down
DROP TABLE platform_heartbeats;
