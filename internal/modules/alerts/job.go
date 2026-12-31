package alerts

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// AlertNotificationArgs is the transactional outbox job enqueued on the River
// notifications queue inside the same WithTenantTx as the alert evaluation
// (ADR-004 §3.3, TASKS 2.5 & 2.6). Carries zero PII (only IDs and sanitized
// issue metadata); actual recipient contact details are resolved by the
// dispatcher inside WithTenantTx.
type AlertNotificationArgs struct {
	DispatchID           string    `json:"dispatch_id"`
	OrganizationID       string    `json:"organization_id"`
	ProjectID            string    `json:"project_id"`
	AlertRuleID          string    `json:"alert_rule_id"`
	AlertRuleName        string    `json:"alert_rule_name"`
	IssueID              string    `json:"issue_id,omitempty"`
	IssueTitle           string    `json:"issue_title,omitempty"`
	MetricAlertRuleID    string    `json:"metric_alert_rule_id,omitempty"`
	IncidentID           string    `json:"incident_id,omitempty"`
	TriggerType          string    `json:"trigger_type"` // new_issue | regression | spike | digest | test | metric | monitor | platform | recovered | escalation
	Environment          string    `json:"environment,omitempty"`
	Level                string    `json:"level,omitempty"`
	EventCount           int64     `json:"event_count"`
	TargetKind           string    `json:"target_kind"`
	NotificationPolicyID string    `json:"notification_policy_id,omitempty"`
	RecipientUserID      string    `json:"recipient_user_id,omitempty"`
	DestinationKey       string    `json:"destination_key"`
	TriggeredAt          time.Time `json:"triggered_at"`
}

// Kind implements river.JobArgs.
func (AlertNotificationArgs) Kind() string { return "notifications.deliver_alert" }

// InsertOpts pins alert notification delivery to the notifications queue with
// 8 attempts (ADR-004 §3.2).
func (AlertNotificationArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueNotifications,
		MaxAttempts: jobs.MaxAttemptsNotifications,
	}
}

// EvaluateSpikesArgs is the periodic River job that evaluates active spike
// alert rules and flushes due suppression digests every minute without
// overlapping itself (UniqueOpts by period, CTO decision 2026-11-28).
type EvaluateSpikesArgs struct{}

// Kind implements river.JobArgs.
func (EvaluateSpikesArgs) Kind() string { return "alerts.evaluate_spikes" }

// InsertOpts pins periodic spike evaluation to the alerts queue with 1-minute
// uniqueness so concurrent runs cannot overlap.
func (EvaluateSpikesArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueAlerts,
		MaxAttempts: jobs.MaxAttemptsAlerts,
		UniqueOpts: river.UniqueOpts{
			ByPeriod: time.Minute,
		},
	}
}

// TxEnqueuer inserts an AlertNotificationArgs job inside the caller's active
// PostgreSQL transaction (transactional outbox per ADR-004 §3.3).
type TxEnqueuer interface {
	InsertNotificationTx(ctx context.Context, tx pgx.Tx, args AlertNotificationArgs) error
}

// RiverTxEnqueuer adapts *river.Client[pgx.Tx] to TxEnqueuer.
type RiverTxEnqueuer struct {
	Client *river.Client[pgx.Tx]
}

// InsertNotificationTx enqueues args into River inside tx.
func (e RiverTxEnqueuer) InsertNotificationTx(ctx context.Context, tx pgx.Tx, args AlertNotificationArgs) error {
	_, err := e.Client.InsertTx(ctx, tx, args, nil)
	return err
}
