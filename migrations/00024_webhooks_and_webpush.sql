-- +goose Up
-- Phase 5: Extend notification channels to support outbound webhooks and
-- Web Push (VAPID) destinations (README §7.7, TASKS Fase 5, ADR-020).

-- +goose StatementBegin

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp', 'webhook', 'webpush'));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DELETE FROM notifications WHERE channel IN ('webhook', 'webpush');
DELETE FROM notification_destinations WHERE channel IN ('webhook', 'webpush');

ALTER TABLE notifications
    DROP CONSTRAINT IF EXISTS notifications_channel_check;
ALTER TABLE notifications
    ADD CONSTRAINT notifications_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp'));

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'telegram', 'whatsapp'));

-- +goose StatementEnd
