-- +goose Up
-- "Resolve in release" (CTO #73, business-defaults.md §6.1): an issue resolved
-- in release X only regresses when an event arrives from a release first seen
-- after X; events from X itself or older releases keep it resolved.

-- +goose StatementBegin

ALTER TABLE issues
    ADD COLUMN resolved_in_release TEXT
        CHECK (resolved_in_release IS NULL OR (btrim(resolved_in_release) <> '' AND length(resolved_in_release) <= 200));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE issues DROP COLUMN IF EXISTS resolved_in_release;

-- +goose StatementEnd
