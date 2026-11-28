-- +goose Up
-- +goose StatementBegin

-- ADR-020 §3.6: Persist provider name on notifications for delivery-receipt
-- correlation and auditing, plus verified_sender on notification_destinations
-- for WhatsApp opt-in sender binding across provider swaps.

ALTER TABLE notifications
    ADD COLUMN provider TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_notifications_provider_msg
    ON notifications (provider, provider_message_id)
    WHERE provider_message_id IS NOT NULL;

ALTER TABLE notification_destinations
    ADD COLUMN verified_sender TEXT;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE notification_destinations
    DROP COLUMN IF EXISTS verified_sender;

DROP INDEX IF EXISTS idx_notifications_provider_msg;

ALTER TABLE notifications
    DROP COLUMN IF EXISTS provider;

-- +goose StatementEnd
