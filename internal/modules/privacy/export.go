package privacy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/platform/database"
)

// exportPartBytes is the uncompressed size of each stored part. It bounds the
// memory of both the export and the download.
const exportPartBytes = 8 << 20

// exportSection is one record type of the export. Columns are written out: a
// new column, which may be a secret, never leaves by accident.
type exportSection struct {
	record string
	table  string
	query  string
}

var exportSections = []exportSection{
	{"organization", "organizations", `SELECT id, name, slug, status, plan, created_at, updated_at FROM organizations WHERE id = $1`},
	{"member", "memberships", `SELECT m.id, m.user_id, u.email, u.name, m.role, m.status, m.created_at
		FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.organization_id = $1 ORDER BY m.created_at`},
	{"invitation", "invitations", `SELECT id, email, role, expires_at, accepted_at, revoked_at, created_at FROM invitations WHERE organization_id = $1 ORDER BY created_at`},
	{"team", "teams", `SELECT id, name, slug, created_at FROM teams WHERE organization_id = $1 ORDER BY created_at`},
	{"team_member", "team_members", `SELECT team_id, user_id, created_at FROM team_members WHERE organization_id = $1 ORDER BY team_id, user_id`},
	{"project", "projects", `SELECT id, public_id, name, slug, platform, status, deleted_at, trace_sample_percent, allow_request_body, allow_user_ip, inbound_filters,
		created_at, updated_at FROM projects WHERE organization_id = $1 ORDER BY created_at`},
	{"environment", "environments", `SELECT id, project_id, name, is_protected, created_at FROM environments WHERE organization_id = $1 ORDER BY created_at`},
	{"api_credential", "api_credentials", `SELECT id, project_id, environment_id, kind, name, prefix, scopes, allowed_origins, expires_at, last_used_at, revoked_at, created_by, created_at
		FROM api_credentials WHERE organization_id = $1 ORDER BY created_at`},
	{"alert_rule", "alert_rules", `SELECT id, project_id, name, rule_type, spike_scope, environment, min_level, tags, threshold, window_minutes, cooldown_minutes, digest_minutes,
		target_kind, team_id, notification_policy_id, enabled, created_by, created_at, updated_at FROM alert_rules WHERE organization_id = $1 ORDER BY created_at`},
	{"notification_policy", "notification_policies", `SELECT id, name, config, enabled, created_at, updated_at FROM notification_policies WHERE organization_id = $1 ORDER BY created_at`},
	{"notification_destination", "notification_destinations", `SELECT id, owner_user_id, channel, name, audience, project_id, invited_at, status, disabled_reason, created_at, updated_at
		FROM notification_destinations WHERE organization_id = $1 ORDER BY created_at`},
	{"notification_subscription", "notification_subscriptions", `SELECT id, user_id, destination_id, severity_filter, project_filter, quiet_hours_start, quiet_hours_end, quiet_hours_tz, enabled, created_at
		FROM notification_subscriptions WHERE organization_id = $1 ORDER BY created_at`},
	{"notification", "notifications", `SELECT id, project_id, alert_rule_id, issue_id, channel, destination_label, trigger_type, status, suppression_reason, attempt_count, sent_at, created_at
		FROM notifications WHERE organization_id = $1 ORDER BY created_at`},
	{"usage", "usage_aggregates", `SELECT resource, period_kind, period_start, used FROM usage_aggregates WHERE organization_id = $1 ORDER BY period_start, resource, period_kind`},
	{"release", "releases", `SELECT project_id, version, first_seen, last_seen, event_count FROM releases WHERE organization_id = $1 ORDER BY project_id, first_seen`},
	{"source_map", "sourcemap_artifacts", `SELECT id, project_id, debug_id, release_version, abs_path, sha256, size_bytes, created_at FROM sourcemap_artifacts WHERE organization_id = $1 ORDER BY created_at`},
	{"issue", "issues", `SELECT id, project_id, title, culprit, level, status, assigned_to, first_seen, last_seen, resolved_at, resolved_in_release, event_count, affected_users_estimate,
		last_environment, last_release, created_at FROM issues WHERE organization_id = $1 ORDER BY first_seen`},
	{"event", "issue_events", `SELECT id, project_id, issue_id, event_id, environment, release, level, platform, received_at, occurred_at, tags, payload, encode(trace_id, 'hex') AS trace_id
		FROM issue_events WHERE organization_id = $1 ORDER BY received_at`},
	{"monitor", "monitors", `SELECT id, project_id, environment_id, name, url, method, interval_seconds, timeout_ms, retries, expected_statuses, expected_content,
		follow_redirects, failure_threshold, recovery_threshold, severity, enabled, state, state_changed_at, last_checked_at, created_by, created_at, updated_at
		FROM monitors WHERE organization_id = $1 ORDER BY created_at`},
	{"monitor_check", "monitor_check_results", `SELECT monitor_id, checked_at, status, http_status, latency_ms, error_code, attempts, maintenance, manual
		FROM monitor_check_results WHERE organization_id = $1 ORDER BY checked_at`},
	{"dashboard", "dashboards", `SELECT id, project_id, name, config, revision, created_by, created_at, updated_at FROM dashboards WHERE organization_id = $1 ORDER BY created_at`},
	{"log", "logs", `SELECT id, project_id, environment_id, time, received_at, severity, service, body, encode(trace_id, 'hex') AS trace_id,
		encode(span_id, 'hex') AS span_id, attributes, resource, dropped_attributes FROM logs WHERE organization_id = $1 ORDER BY project_id, time`},
	{"span", "spans", `SELECT project_id, environment_id, time, received_at, encode(trace_id, 'hex') AS trace_id, encode(span_id, 'hex') AS span_id,
		encode(parent_span_id, 'hex') AS parent_span_id, service, name, kind, status, duration_us, attributes, resource, events, dropped_attributes
		FROM spans WHERE organization_id = $1 ORDER BY project_id, time`},
	{"metric", "metrics", `SELECT project_id, environment_id, time, received_at, name, type, value, unit, labels FROM metrics WHERE organization_id = $1 ORDER BY project_id, time`},
	{"metric_minute", "metrics_1m", `SELECT project_id, environment_id, bucket, name, type, labels, sum, count, min, max FROM metrics_1m WHERE organization_id = $1 ORDER BY project_id, bucket`},
	{"telemetry_event", "telemetry_events", `SELECT id, project_id, environment_id, event_id, source, event_type, severity, title, service_name, host_name, trace_id, span_id,
		occurred_at, received_at, attributes FROM telemetry_events WHERE organization_id = $1 ORDER BY project_id, received_at`},
	{"metric_alert_rule", "metric_alert_rules", `SELECT id, project_id, environment_id, version, name, query_definition, operator, threshold_value, for_seconds,
		evaluation_interval_seconds, severity, no_data_behavior, repeat_interval_minutes, enabled, created_by, created_at, updated_at
		FROM metric_alert_rules WHERE organization_id = $1 ORDER BY created_at`},
	{"incident", "incidents", `SELECT id, project_id, environment_id, source_type, source_id, title, severity, status, assigned_to, linked_issue_id, opened_at,
		acknowledged_at, resolved_at, last_occurred_at, occurrence_count FROM incidents WHERE organization_id = $1 ORDER BY opened_at`},
	{"incident_event", "incident_events", `SELECT id, incident_id, event_type, actor_user_id, body, metadata, created_at FROM incident_events WHERE organization_id = $1 ORDER BY created_at`},
	{"silence", "silences", `SELECT id, project_id, environment_id, alert_rule_id, match_labels, reason, starts_at, ends_at, created_by, cancelled_at, created_at
		FROM silences WHERE organization_id = $1 ORDER BY created_at`},
	{"maintenance_window", "maintenance_windows", `SELECT id, project_id, environment_id, title, description, starts_at, ends_at, created_by, cancelled_at, created_at
		FROM maintenance_windows WHERE organization_id = $1 ORDER BY created_at`},
	{"escalation_policy", "escalation_policies", `SELECT enabled, min_severity, repeat_count, levels, updated_at FROM escalation_policies WHERE organization_id = $1`},
	{"oncall_schedule", "oncall_schedules", `SELECT id, name, timezone, rotation, handover_time, start_date, participants, created_at, updated_at
		FROM oncall_schedules WHERE organization_id = $1 ORDER BY created_at`},
	{"oncall_override", "oncall_overrides", `SELECT id, schedule_id, user_id, starts_at, ends_at, created_at FROM oncall_overrides WHERE organization_id = $1 ORDER BY created_at`},
	{"in_app_notification", "in_app_notifications", `SELECT id, user_id, project_id, incident_id, event_type, severity, title, body, read_at, created_at
		FROM in_app_notifications WHERE organization_id = $1 ORDER BY created_at`},
	{"collector", "collectors", `SELECT id, project_id, environment_id, name, kind, output_kind, enabled, interval_seconds, timeout_seconds, config, last_run_at, disabled_reason,
		created_by, created_at, updated_at FROM collectors WHERE organization_id = $1 ORDER BY created_at`},
	{"audit_log", "audit_logs", `SELECT id, actor_type, actor_id, action, resource_type, resource_id, result, ip_prefix, user_agent, changes, created_at
		FROM audit_logs WHERE organization_id = $1 ORDER BY created_at`},
}

// notExported lists the tenant tables left out, and why. A test fails when a
// tenant table is in neither list.
var notExported = map[string]string{
	"alert_rule_states":         "internal cooldown state",
	"alert_dispatches":          "internal state; the deliveries are in notifications",
	"artifact_bundles":          "transient upload state",
	"artifact_chunks":           "transient upload state",
	"data_requests":             "the requests themselves, visible in the API",
	"incident_escalations":      "internal state; the steps are in the incident timeline",
	"issue_event_ids":           "deduplication keys of the exported events",
	"quota_notifications":       "internal ledger of quota warnings",
	"notification_link_tokens":  "hashes of single-use codes",
	"notification_refusals":     "keyed hashes of people who refused invitations",
	"metric_alert_states":       "internal evaluation state; the incidents are exported",
	"metric_event_ids":          "deduplication keys of the exported metrics",
	"telemetry_event_ids":       "deduplication keys of the exported telemetry events",
	"sso_connections":           "how members sign in, with keys of the identity provider",
	"sso_domains":               "DNS proofs of the email domains",
	"sso_identities":            "links from members to the identity provider",
	"whatsapp_optin_challenges": "hashes of single-use codes",
}

// export writes every section as JSON lines, one object per record, from a
// single snapshot. It returns how many parts and bytes were stored.
func (s *Service) export(ctx context.Context, tenant database.TenantID, org, id pgtype.UUID) (parts int, size int64, err error) {
	w := &partWriter{ctx: ctx, svc: s, tenant: tenant, id: id}
	err = database.WithTenantSnapshot(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		// The default statement timeout is meant for requests, not for a full export.
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '15min'"); err != nil {
			return fmt.Errorf("export timeout: %w", err)
		}
		for _, sec := range exportSections {
			if err := writeSection(ctx, tx, w, sec, org); err != nil {
				return fmt.Errorf("export %s: %w", sec.record, err)
			}
		}
		return w.flush()
	})
	return w.parts, w.size, err
}

func writeSection(ctx context.Context, tx pgx.Tx, w *partWriter, sec exportSection, org pgtype.UUID) error {
	rows, err := tx.Query(ctx, "SELECT to_jsonb(r) FROM ("+sec.query+") r", org)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var data json.RawMessage
		if err := rows.Scan(&data); err != nil {
			return err
		}
		if err := w.record(sec.record, data); err != nil {
			return err
		}
	}
	return rows.Err()
}

// partWriter cuts the stream into encrypted objects.
type partWriter struct {
	ctx    context.Context
	svc    *Service
	tenant database.TenantID
	id     pgtype.UUID

	buf   bytes.Buffer
	gz    *gzip.Writer
	raw   int
	parts int
	size  int64
}

func (w *partWriter) record(kind string, data json.RawMessage) error {
	line, err := json.Marshal(struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}{kind, data})
	if err != nil {
		return err
	}
	if w.gz == nil {
		w.buf.Reset()
		w.gz = gzip.NewWriter(&w.buf)
	}
	if _, err := w.gz.Write(append(line, '\n')); err != nil {
		return err
	}
	if w.raw += len(line) + 1; w.raw >= exportPartBytes {
		return w.flush()
	}
	return nil
}

func (w *partWriter) flush() error {
	if w.gz == nil {
		return nil
	}
	if err := w.gz.Close(); err != nil {
		return err
	}
	key, scope := ExportPart(w.tenant.String(), w.id.String(), w.parts)
	enc, err := w.svc.cipher.Encrypt(scope, w.buf.Bytes())
	if err != nil {
		return fmt.Errorf("encrypt part: %w", err)
	}
	if err := w.svc.store.Put(w.ctx, key, enc); err != nil {
		return fmt.Errorf("store part: %w", err)
	}
	w.parts++
	w.size += int64(w.buf.Len())
	w.gz, w.raw = nil, 0
	return nil
}
