-- +goose Up
-- Phase 10: native Slack and Microsoft Teams notification channels (ADR-020).

-- +goose StatementBegin

-- Extend notification channels to include native Slack and Teams adapters.
ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush', 'slack', 'teams'));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DELETE FROM notifications WHERE channel IN ('slack', 'teams');
DELETE FROM notification_destinations WHERE channel IN ('slack', 'teams');

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

-- +goose StatementEnd
