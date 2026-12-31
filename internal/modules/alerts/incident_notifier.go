package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Trigger types of incident notifications.
const (
	TriggerMetric    = RuleTypeMetric
	TriggerMonitor   = "monitor"
	TriggerPlatform  = "platform"
	TriggerRecovered = "recovered"
	// TriggerEscalation tells the next level of the escalation (ADR-044).
	TriggerEscalation = "escalation"
)

// IncidentNotice is what people are told about an incident that opened, still
// goes on, or recovered.
type IncidentNotice struct {
	Scope             incidents.Scope
	IncidentID        uuid.UUID
	MetricAlertRuleID *uuid.UUID        // only for metric rules
	Trigger           string            // one of the triggers above
	Labels            map[string]string // of the series, matched against silences
	Title             string
	Severity          string
	OccurredAt        time.Time
}

// IncidentTimeline records on the incident what was sent.
type IncidentTimeline interface {
	RecordNotificationEvent(ctx context.Context, tx pgx.Tx, organizationID, incidentID uuid.UUID, eventType, channel, detail string) error
}

// IncidentNotifier tells people about incidents: inside the application and
// through every external channel. Metric rules and uptime monitors share it.
type IncidentNotifier struct {
	timeline IncidentTimeline
	enqueuer TxEnqueuer // nil: only inside the application
	logger   *slog.Logger
}

// NewIncidentNotifier constructs an IncidentNotifier.
func NewIncidentNotifier(timeline IncidentTimeline, enqueuer TxEnqueuer, logger *slog.Logger) (*IncidentNotifier, error) {
	if timeline == nil {
		return nil, errors.New("alerts: incident timeline is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &IncidentNotifier{timeline: timeline, enqueuer: enqueuer, logger: logger}, nil
}

// SuppressionTx tells whether a maintenance window or a silence covers the scope
// at that time: SuppressionMaintenance, SuppressionSilenced or "". Every kind of
// alert decides through it, always with its environment.
func SuppressionTx(ctx context.Context, tx pgx.Tx, scope incidents.Scope, ruleID *uuid.UUID, labels map[string]string, at time.Time) (string, error) {
	if active, err := incidents.InMaintenanceTx(ctx, tx, scope, at); err != nil {
		return "", fmt.Errorf("check maintenance windows: %w", err)
	} else if active {
		return SuppressionMaintenance, nil
	}
	if active, err := incidents.IsSilencedTx(ctx, tx, scope, ruleID, labels, at); err != nil {
		return "", fmt.Errorf("check silences: %w", err)
	} else if active {
		return SuppressionSilenced, nil
	}
	return "", nil
}

// OpenedTx tells people about an incident that opened, unless a silence or a
// maintenance window covers it. Either way the timeline shows what happened.
func (n *IncidentNotifier) OpenedTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice) ([]MetricAlertStreamEvent, error) {
	reason, err := SuppressionTx(ctx, tx, notice.Scope, notice.MetricAlertRuleID, notice.Labels, notice.OccurredAt)
	if err != nil {
		return nil, err
	}
	return n.notifyOrRecordTx(ctx, tx, notice, reason)
}

// RecoveredTx tells people that an incident is over, if they knew about it.
func (n *IncidentNotifier) RecoveredTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice) ([]MetricAlertStreamEvent, error) {
	known, err := notifiedTx(ctx, tx, notice.Scope.OrganizationID, notice.IncidentID)
	if err != nil {
		return nil, err
	}
	if !known {
		return nil, nil
	}
	notice.Trigger = TriggerRecovered
	return n.OpenedTx(ctx, tx, notice)
}

// notifiedTx tells whether people were told that the incident opened, this time.
func notifiedTx(ctx context.Context, tx pgx.Tx, orgID, incidentID uuid.UUID) (known bool, err error) {
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM in_app_notifications a
			WHERE a.organization_id = $1 AND a.incident_id = $2 AND a.event_type = 'incident.created'
			  AND a.created_at >= (
				SELECT max(ev.created_at) FROM incident_events ev
				WHERE ev.organization_id = $1 AND ev.incident_id = $2 AND ev.event_type IN ('opened', 'reopened')))
	`, orgID, incidentID).Scan(&known); err != nil {
		return false, fmt.Errorf("check previous notifications: %w", err)
	}
	return known, nil
}

func (n *IncidentNotifier) notifyOrRecordTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice, suppressed string) ([]MetricAlertStreamEvent, error) {
	detail := ""
	switch suppressed {
	case "":
		return n.NotifyTx(ctx, tx, notice)
	case SuppressionMaintenance:
		detail = "Suppressed by active maintenance window."
	default:
		detail = "Suppressed by active silence."
	}
	return nil, n.timeline.RecordNotificationEvent(ctx, tx, notice.Scope.OrganizationID, notice.IncidentID, incidents.EventNotificationSuppressed, "all", detail)
}

// NotifyTx records the in-application notifications and enqueues the external
// ones in the caller's transaction. It returns the real-time events to publish
// after the commit. The caller decides about silences and maintenance.
func (n *IncidentNotifier) NotifyTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice) ([]MetricAlertStreamEvent, error) {
	events, err := n.notifyInAppTx(ctx, tx, notice, nil)
	if err != nil {
		return nil, err
	}
	if n.enqueuer == nil {
		return events, nil
	}

	// A savepoint keeps the incident when the external part fails.
	var queued, limited int
	sendErr := pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error {
		var err error
		queued, limited, err = n.enqueueExternalTx(ctx, sp, notice)
		return err
	})
	orgID, incID := notice.Scope.OrganizationID, notice.IncidentID
	switch {
	case sendErr != nil:
		n.logger.Error("enqueue incident notification failed", "incident_id", incID.String(), "error", sendErr)
		err = n.timeline.RecordNotificationEvent(ctx, tx, orgID, incID, incidents.EventNotificationFailed, "external", "Failed to enqueue external alert notification.")
	case queued > 0:
		err = n.timeline.RecordNotificationEvent(ctx, tx, orgID, incID, incidents.EventNotificationSent, "external",
			fmt.Sprintf("Alert notification queued for delivery to %d destination(s).", queued))
	default:
		detail := "No destination to deliver to."
		if limited > 0 {
			detail = "Suppressed by the hourly limit of every destination."
		}
		err = n.timeline.RecordNotificationEvent(ctx, tx, orgID, incID, incidents.EventNotificationSuppressed, "external", detail)
	}
	return events, err
}

// notifyInAppTx tells the given people, or every member when users is nil.
func (n *IncidentNotifier) notifyInAppTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice, users []uuid.UUID) ([]MetricAlertStreamEvent, error) {
	s := notice.Scope
	eventType, body := "incident.created", "Incident needs attention."
	switch notice.Trigger {
	case TriggerRecovered:
		eventType, body = "incident.resolved", "Incident recovered."
	case TriggerEscalation:
		eventType, body = "incident.escalated", "You are on call: nobody acknowledged this incident yet."
	}
	rows, err := tx.Query(ctx, `
		INSERT INTO in_app_notifications (
			id, organization_id, user_id, project_id, incident_id,
			event_type, severity, title, body, resource_url
		)
		SELECT uuidv7(), m.organization_id, m.user_id, $2, $3, $4, $5, $6, $7, $8
		FROM memberships m
		WHERE m.organization_id = $1 AND m.status = 'active' AND ($9::uuid[] IS NULL OR m.user_id = ANY($9))
		RETURNING id, user_id
	`, s.OrganizationID, s.ProjectID, notice.IncidentID, eventType, notice.Severity, notice.Title, body,
		incidentPath(s.OrganizationID, notice.IncidentID), users)
	if err != nil {
		return nil, fmt.Errorf("insert in-app notifications: %w", err)
	}
	var events []MetricAlertStreamEvent
	var id, user uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&id, &user}, func() error {
		events = append(events, MetricAlertStreamEvent{
			OrganizationID: s.OrganizationID.String(),
			UserID:         user.String(),
			Type:           "notification.created",
			ResourceID:     id.String(),
			ProjectID:      s.ProjectID.String(),
			EnvironmentID:  optionalID(s.EnvironmentID),
			Severity:       notice.Severity,
			Status:         "unread",
			OccurredAt:     notice.OccurredAt,
		})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("insert in-app notifications: %w", err)
	}
	return events, nil
}

func (n *IncidentNotifier) enqueueExternalTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice) (queued, limited int, err error) {
	q := sqlcgen.New(tx)
	orgID := pgUUID(&notice.Scope.OrganizationID)
	managers, err := q.ListActiveVerifiedOrgManagers(ctx, orgID)
	if err != nil {
		return 0, 0, fmt.Errorf("list organization managers: %w", err)
	}
	recipients := make([]recipient, 0, len(managers))
	for _, m := range managers {
		recipients = append(recipients, recipient{ID: m.ID, Email: m.Email})
	}
	targets, err := deliveryTargetsTx(ctx, q, orgID, pgUUID(&notice.Scope.ProjectID), recipients, true)
	if err != nil {
		return 0, 0, err
	}
	return n.enqueueTargetsTx(ctx, tx, q, notice, targets)
}

// SharedDestination is a destination of the organization (webhook, Slack, Teams,
// or a Discord channel or person).
type SharedDestination = sqlcgen.ListActiveSharedDestinationsRow

// EscalateTx tells one level of an escalation: some people, inside the
// application and wherever they get their alerts, and some integrations. The
// caller vouches for them. It returns how many deliveries were queued and how
// many the hourly limit stopped. Unlike NotifyTx, an error is returned: the
// engine rolls the step back and repeats it.
func (n *IncidentNotifier) EscalateTx(ctx context.Context, tx pgx.Tx, notice IncidentNotice, people []uuid.UUID, integrations []SharedDestination) (queued, limited int, events []MetricAlertStreamEvent, err error) {
	if n.enqueuer == nil {
		return 0, 0, nil, errors.New("alerts: escalation needs a notification queue")
	}
	notice.Trigger = TriggerEscalation
	if len(people) > 0 {
		if events, err = n.notifyInAppTx(ctx, tx, notice, people); err != nil {
			return 0, 0, nil, err
		}
	}
	q := sqlcgen.New(tx)
	recipients := make([]recipient, len(people))
	for i := range people {
		recipients[i] = recipient{ID: pgUUID(&people[i])}
	}
	targets, err := deliveryTargetsTx(ctx, q, pgUUID(&notice.Scope.OrganizationID), pgtype.UUID{}, recipients, false)
	if err != nil {
		return 0, 0, nil, err
	}
	for _, d := range integrations {
		targets = append(targets, destinationTarget(d.ID, d.Channel, d.OwnerUserID))
	}
	queued, limited, err = n.enqueueTargetsTx(ctx, tx, q, notice, targets)
	return queued, limited, events, err
}

func (n *IncidentNotifier) enqueueTargetsTx(ctx context.Context, tx pgx.Tx, q *sqlcgen.Queries, notice IncidentNotice, targets []deliveryTarget) (queued, limited int, err error) {
	orgID := pgUUID(&notice.Scope.OrganizationID)
	environment := ""
	if notice.Scope.EnvironmentID != nil {
		if err := tx.QueryRow(ctx, `SELECT name FROM environments WHERE organization_id = $1 AND id = $2`,
			notice.Scope.OrganizationID, notice.Scope.EnvironmentID).Scan(&environment); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, 0, fmt.Errorf("get environment name: %w", err)
		}
	}
	payload, err := json.Marshal(map[string]any{"title": notice.Title, "environment": environment, "level": notice.Severity})
	if err != nil {
		return 0, 0, err
	}

	for _, target := range targets {
		status, reason := "queued", (*string)(nil)
		full, err := hourlyLimitReachedTx(ctx, q, orgID, target.key, notice.OccurredAt)
		if err != nil {
			return 0, 0, err
		}
		if full {
			r := SuppressionRateLimited
			status, reason = "suppressed", &r
		}
		dispatch, err := q.InsertAlertDispatch(ctx, sqlcgen.InsertAlertDispatchParams{
			ID:                newPgUUID(),
			OrganizationID:    orgID,
			ProjectID:         pgUUID(&notice.Scope.ProjectID),
			TriggerType:       notice.Trigger,
			DestinationKey:    target.key,
			Status:            status,
			SuppressionReason: reason,
			EventCount:        1,
			Payload:           payload,
			CreatedAt:         pgtype.Timestamptz{Time: notice.OccurredAt, Valid: true},
			MetricAlertRuleID: pgUUID(notice.MetricAlertRuleID),
			IncidentID:        pgUUID(&notice.IncidentID),
		})
		if err != nil {
			return 0, 0, fmt.Errorf("insert alert dispatch: %w", err)
		}
		if full {
			limited++
			continue
		}
		if err := n.enqueuer.InsertNotificationTx(ctx, tx, AlertNotificationArgs{
			DispatchID:        dispatch.ID.String(),
			OrganizationID:    notice.Scope.OrganizationID.String(),
			ProjectID:         notice.Scope.ProjectID.String(),
			MetricAlertRuleID: optionalID(notice.MetricAlertRuleID),
			IncidentID:        notice.IncidentID.String(),
			IssueTitle:        notice.Title,
			TriggerType:       notice.Trigger,
			Environment:       environment,
			Level:             notice.Severity,
			EventCount:        1,
			TargetKind:        TargetKindOrgOwnersEmail,
			RecipientUserID:   target.recipientID(),
			DestinationKey:    target.key,
			TriggeredAt:       notice.OccurredAt,
		}); err != nil {
			return 0, 0, fmt.Errorf("enqueue incident notification: %w", err)
		}
		queued++
	}
	return queued, limited, nil
}

func incidentPath(orgID, incidentID uuid.UUID) string {
	return "/organizations/" + orgID.String() + "/incidents/" + incidentID.String()
}

func optionalID(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}
