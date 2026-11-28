package alerts

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/issues"
)

// IssuesAdapter adapts *alerts.Service to issues.AlertEvaluator without
// introducing a circular import between issues and alerts.
type IssuesAdapter struct {
	svc *Service
}

// NewIssuesAdapter constructs an IssuesAdapter.
func NewIssuesAdapter(svc *Service) *IssuesAdapter {
	return &IssuesAdapter{svc: svc}
}

// EvaluateIssueAlertTx implements issues.AlertEvaluator inside the caller's tx.
func (a *IssuesAdapter) EvaluateIssueAlertTx(ctx context.Context, tx pgx.Tx, ev issues.IssueAlertEvent) error {
	_, err := a.svc.EvaluateIssueEventTx(ctx, tx, IssueEventEvalInput{
		OrganizationID: ev.OrganizationID,
		ProjectID:      ev.ProjectID,
		IssueID:        ev.IssueID,
		IssueTitle:     ev.IssueTitle,
		IssueStatus:    ev.IssueStatus,
		Environment:    ev.Environment,
		Level:          ev.Level,
		Tags:           ev.Tags,
		IsNew:          ev.IsNew,
		Regressed:      ev.Regressed,
		EventCount:     ev.EventCount,
		OccurredAt:     ev.OccurredAt,
	})
	return err
}
