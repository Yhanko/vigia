package incidents

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// startEscalationTx begins the escalation of an open incident from its first
// level, if the organization has a policy for that severity (ADR-044 §3.3).
// The engine in the oncall module does the rest. With restart, an escalation
// left by a previous opening is forgotten; without it, one that exists stays.
func startEscalationTx(ctx context.Context, tx pgx.Tx, orgID, incidentID uuid.UUID, severity string, restart bool, now time.Time) error {
	if restart {
		if _, err := tx.Exec(ctx, `DELETE FROM incident_escalations WHERE organization_id = $1 AND incident_id = $2`, orgID, incidentID); err != nil {
			return fmt.Errorf("forget previous escalation: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO incident_escalations (organization_id, incident_id, next_at)
		SELECT p.organization_id, $2, $4
		FROM escalation_policies p
		WHERE p.organization_id = $1 AND p.enabled
		  AND array_position(ARRAY['info', 'warning', 'critical'], $3::text)
		   >= array_position(ARRAY['info', 'warning', 'critical'], p.min_severity)
		ON CONFLICT (organization_id, incident_id) DO NOTHING
	`, orgID, incidentID, severity, now); err != nil {
		return fmt.Errorf("start escalation: %w", err)
	}
	return nil
}

// LockTx returns an incident and keeps everybody else from acknowledging,
// resolving or escalating it until the transaction ends.
func LockTx(ctx context.Context, tx pgx.Tx, organizationID, id uuid.UUID) (Incident, error) {
	return oneIncident(tx.QueryRow(ctx, selectIncident+` WHERE organization_id = $1 AND id = $2 FOR UPDATE`, organizationID, id))
}

// RecordEscalationTx writes a step of the escalation on the timeline.
func RecordEscalationTx(ctx context.Context, tx pgx.Tx, organizationID, incidentID uuid.UUID, eventType, body string, metadata map[string]any) error {
	switch eventType {
	case EventEscalated, EventEscalationSkipped, EventEscalationEnded, EventNotificationSuppressed:
		return appendEventTx(ctx, tx, organizationID, incidentID, eventType, nil, body, metadata)
	default:
		return fmt.Errorf("%w: invalid escalation event type %q", ErrInvalidInput, eventType)
	}
}
