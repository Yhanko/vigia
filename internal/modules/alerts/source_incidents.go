package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/incidents"
)

// SourceIncidents opens and recovers incidents for a source other than metric
// rules, such as uptime monitors, and tells people about it. Every method runs
// in the caller's transaction and returns the real-time events to give to
// Publish after the commit.
type SourceIncidents struct {
	incidents *incidents.Service
	notifier  *IncidentNotifier
	publisher MetricStreamPublisher
	trigger   string
}

// NewSourceIncidents constructs a SourceIncidents. A nil enqueuer keeps the
// notifications inside the application; publisher may be nil.
func NewSourceIncidents(trigger string, inc *incidents.Service, enqueuer TxEnqueuer, publisher MetricStreamPublisher, logger *slog.Logger) (*SourceIncidents, error) {
	if inc == nil {
		return nil, errors.New("alerts: incidents service is required")
	}
	notifier, err := NewIncidentNotifier(inc, enqueuer, logger)
	if err != nil {
		return nil, err
	}
	return &SourceIncidents{incidents: inc, notifier: notifier, publisher: publisher, trigger: trigger}, nil
}

// Publish sends the real-time events. Best effort (ADR-011 §3.3).
func (s *SourceIncidents) Publish(ctx context.Context, events []MetricAlertStreamEvent) {
	if s.publisher == nil {
		return
	}
	for _, ev := range events {
		s.publisher.PublishStreamEvent(ctx, ev)
	}
}

// OpenTx opens the incident, or finds the one already open with the same key.
func (s *SourceIncidents) OpenTx(ctx context.Context, tx pgx.Tx, in incidents.OpenInput) ([]MetricAlertStreamEvent, error) {
	id, created, err := s.incidents.Open(ctx, tx, in)
	if err != nil {
		return nil, err
	}
	notice := IncidentNotice{
		Scope:      incidents.Scope{OrganizationID: in.OrganizationID, ProjectID: in.ProjectID, EnvironmentID: in.EnvironmentID},
		IncidentID: id, Trigger: s.trigger, Title: in.Title, Severity: in.Severity, OccurredAt: in.OccurredAt,
	}
	kind := "incident.updated"
	if created {
		kind = "incident.created"
	}
	events, err := s.notifier.OpenedTx(ctx, tx, notice)
	return append(events, incidentEvent(notice, kind, incidents.StatusOpen)), err
}

// RemindTx tells people about an open incident that a silence or a maintenance
// window hid when it opened. It does nothing when they already know.
func (s *SourceIncidents) RemindTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, dedupKey string, at time.Time) ([]MetricAlertStreamEvent, error) {
	inc, err := incidents.OpenByKeyTx(ctx, tx, orgID, dedupKey)
	if errors.Is(err, incidents.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	notice := s.notice(inc, at)
	known, err := notifiedTx(ctx, tx, orgID, notice.IncidentID)
	if err != nil || known {
		return nil, err
	}
	reason, err := SuppressionTx(ctx, tx, notice.Scope, nil, nil, at)
	if err != nil || reason != "" {
		return nil, err
	}
	return s.notifier.NotifyTx(ctx, tx, notice)
}

// RecoverTx resolves the active incident with that key, if there is one.
func (s *SourceIncidents) RecoverTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, dedupKey string, at time.Time) ([]MetricAlertStreamEvent, error) {
	id, err := s.incidents.Recover(ctx, tx, orgID, dedupKey, at)
	if err != nil || id == uuid.Nil {
		return nil, err
	}
	inc, err := incidents.GetTx(ctx, tx, orgID, id)
	if err != nil {
		return nil, err
	}
	notice := s.notice(inc, at)
	events, err := s.notifier.RecoveredTx(ctx, tx, notice)
	return append(events, incidentEvent(notice, "incident.updated", incidents.StatusResolved)), err
}

func (s *SourceIncidents) notice(inc incidents.Incident, at time.Time) IncidentNotice {
	return NoticeOf(inc, s.trigger, at)
}

// NoticeOf describes an incident that is already stored.
func NoticeOf(inc incidents.Incident, trigger string, at time.Time) IncidentNotice {
	n := IncidentNotice{
		Scope:      incidents.Scope{OrganizationID: uuid.MustParse(inc.OrganizationID), ProjectID: uuid.MustParse(inc.ProjectID)},
		IncidentID: uuid.MustParse(inc.ID), Trigger: trigger, Title: inc.Title, Severity: inc.Severity, OccurredAt: at,
	}
	if inc.EnvironmentID != nil {
		env := uuid.MustParse(*inc.EnvironmentID)
		n.Scope.EnvironmentID = &env
	}
	return n
}

// IncidentSuppressionTx is SuppressionTx for an incident that is already
// stored. It finds the rule and the labels that silences are matched against.
func IncidentSuppressionTx(ctx context.Context, tx pgx.Tx, inc incidents.Incident, at time.Time) (string, error) {
	notice := NoticeOf(inc, "", at)
	source := uuid.MustParse(inc.SourceID)
	switch inc.SourceType {
	case incidents.SourcePlatform:
		notice.MetricAlertRuleID = &source
	case incidents.SourceAlertRule:
		notice.MetricAlertRuleID = &source
		rows, err := tx.Query(ctx, `SELECT scope_key, labels FROM metric_alert_states WHERE organization_id = $1 AND alert_rule_id = $2`,
			notice.Scope.OrganizationID, source)
		if err != nil {
			return "", fmt.Errorf("labels of the incident: %w", err)
		}
		var key string
		var labels map[string]string
		if _, err := pgx.ForEachRow(rows, []any{&key, &labels}, func() error {
			if ruleDedupKey(source, key) == inc.DedupKey {
				notice.Labels = labels
			}
			labels = nil
			return nil
		}); err != nil {
			return "", fmt.Errorf("labels of the incident: %w", err)
		}
	}
	return SuppressionTx(ctx, tx, notice.Scope, notice.MetricAlertRuleID, notice.Labels, at)
}
