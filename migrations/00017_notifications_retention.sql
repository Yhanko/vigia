-- +goose Up
-- +goose StatementBegin

-- CTO #63: Extend purge_retention_batch with retention for notifications (90 days)
-- and telegram_link_tokens (used or expired > 7 days), keeping v_ref clamped to now()
-- (CTO #46) and bounded batching for the hourly loop (CTO #47).

CREATE INDEX IF NOT EXISTS idx_notifications_created_at
    ON notifications (created_at);

CREATE INDEX IF NOT EXISTS idx_telegram_link_tokens_expires_at
    ON telegram_link_tokens (expires_at);

GRANT SELECT, DELETE ON TABLE notifications, telegram_link_tokens TO vigia_definer;

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);

CREATE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids        bigint,
    deleted_issues           bigint,
    deleted_usage            bigint,
    deleted_sessions         bigint,
    deleted_user_tokens      bigint,
    deleted_alert_dispatches bigint,
    deleted_notifications    bigint,
    deleted_telegram_tokens  bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref   timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_eids  bigint;
    v_iss   bigint;
    v_usg   bigint;
    v_sess  bigint;
    v_tok   bigint;
    v_disp  bigint;
    v_notif bigint;
    v_tgtok bigint;
BEGIN
    DELETE FROM public.issue_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.issue_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_eids = ROW_COUNT;

    DELETE FROM public.issues
    WHERE id IN (
        SELECT id FROM public.issues
        WHERE last_seen < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_iss = ROW_COUNT;

    DELETE FROM public.usage_aggregates
    WHERE ctid IN (
        SELECT ctid FROM public.usage_aggregates
        WHERE period_start < (v_ref - INTERVAL '13 months')::date
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_usg = ROW_COUNT;

    DELETE FROM public.sessions
    WHERE id IN (
        SELECT id FROM public.sessions
        WHERE expires_at < v_ref - INTERVAL '30 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_sess = ROW_COUNT;

    DELETE FROM public.user_tokens
    WHERE id IN (
        SELECT id FROM public.user_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tok = ROW_COUNT;

    DELETE FROM public.alert_dispatches
    WHERE id IN (
        SELECT id FROM public.alert_dispatches
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_disp = ROW_COUNT;

    DELETE FROM public.notifications
    WHERE id IN (
        SELECT id FROM public.notifications
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_notif = ROW_COUNT;

    DELETE FROM public.telegram_link_tokens
    WHERE id IN (
        SELECT id FROM public.telegram_link_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tgtok = ROW_COUNT;

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp, v_notif, v_tgtok;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP FUNCTION IF EXISTS purge_retention_batch(timestamptz, int);

CREATE FUNCTION purge_retention_batch(p_now timestamptz DEFAULT now(), p_batch_limit int DEFAULT 5000)
RETURNS TABLE (
    deleted_event_ids        bigint,
    deleted_issues           bigint,
    deleted_usage            bigint,
    deleted_sessions         bigint,
    deleted_user_tokens      bigint,
    deleted_alert_dispatches bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_limit int := LEAST(GREATEST(COALESCE(p_batch_limit, 5000), 1), 5000);
    v_ref   timestamptz := LEAST(COALESCE(p_now, now()), now());
    v_eids  bigint;
    v_iss   bigint;
    v_usg   bigint;
    v_sess  bigint;
    v_tok   bigint;
    v_disp  bigint;
BEGIN
    DELETE FROM public.issue_event_ids
    WHERE ctid IN (
        SELECT ctid FROM public.issue_event_ids
        WHERE received_at < v_ref - INTERVAL '7 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_eids = ROW_COUNT;

    DELETE FROM public.issues
    WHERE id IN (
        SELECT id FROM public.issues
        WHERE last_seen < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_iss = ROW_COUNT;

    DELETE FROM public.usage_aggregates
    WHERE ctid IN (
        SELECT ctid FROM public.usage_aggregates
        WHERE period_start < (v_ref - INTERVAL '13 months')::date
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_usg = ROW_COUNT;

    DELETE FROM public.sessions
    WHERE id IN (
        SELECT id FROM public.sessions
        WHERE expires_at < v_ref - INTERVAL '30 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_sess = ROW_COUNT;

    DELETE FROM public.user_tokens
    WHERE id IN (
        SELECT id FROM public.user_tokens
        WHERE (expires_at < v_ref - INTERVAL '7 days')
           OR (used_at IS NOT NULL AND used_at < v_ref - INTERVAL '7 days')
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_tok = ROW_COUNT;

    DELETE FROM public.alert_dispatches
    WHERE id IN (
        SELECT id FROM public.alert_dispatches
        WHERE created_at < v_ref - INTERVAL '90 days'
        LIMIT v_limit
    );
    GET DIAGNOSTICS v_disp = ROW_COUNT;

    RETURN QUERY SELECT v_eids, v_iss, v_usg, v_sess, v_tok, v_disp;
END;
$$;

ALTER FUNCTION purge_retention_batch(timestamptz, int) OWNER TO vigia_definer;
REVOKE EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_retention_batch(timestamptz, int) TO vigia_app;

REVOKE SELECT, DELETE ON TABLE notifications, telegram_link_tokens FROM vigia_definer;
DROP INDEX IF EXISTS idx_telegram_link_tokens_expires_at;
DROP INDEX IF EXISTS idx_notifications_created_at;

-- +goose StatementEnd
