package alerts

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

const (
	metricRuleResource = "metric_alert_rule"
	maxListedRules     = 200
)

// UpdateMetricRuleInput changes only the fields that are present.
type UpdateMetricRuleInput struct {
	EnvironmentID             *string                `json:"environment_id,omitempty"` // "" = every environment
	Name                      *string                `json:"name,omitempty"`
	Query                     *MetricQueryDefinition `json:"query,omitempty"`
	Operator                  *string                `json:"operator,omitempty"`
	Threshold                 *float64               `json:"threshold,omitempty"`
	ForSeconds                *int                   `json:"for_seconds,omitempty"`
	EvaluationIntervalSeconds *int                   `json:"evaluation_interval_seconds,omitempty"`
	Severity                  *string                `json:"severity,omitempty"`
	NoDataBehavior            *string                `json:"no_data_behavior,omitempty"`
	RepeatIntervalMinutes     *int                   `json:"repeat_interval_minutes,omitempty"`
	Enabled                   *bool                  `json:"enabled,omitempty"`
}

// CreateMetricRule validates and persists a versioned metric alert rule. Error
// and metric rules share the plan limit of the project.
func (s *Service) CreateMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, in CreateMetricRuleInput) (MetricRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return MetricRule{}, err
	}
	if err := validateCreateMetricRule(&in); err != nil {
		return MetricRule{}, err
	}
	projectID, err := uuid.Parse(in.ProjectID)
	if err != nil {
		return MetricRule{}, fmt.Errorf("%w: invalid project_id", ErrInvalidInput)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return MetricRule{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled

	var out MetricRule
	err = s.metricRuleTx(ctx, tenantID, func(tx pgx.Tx, orgID uuid.UUID) error {
		if err := ensureProjectTx(ctx, tx, orgID, projectID); err != nil {
			return err
		}
		env, err := projectEnvironmentTx(ctx, tx, orgID, projectID, in.EnvironmentID)
		if err != nil {
			return err
		}
		if s.limiter != nil {
			reached, err := s.limiter.AlertRuleLimitReachedTx(ctx, tx, pgUUID(&orgID), pgUUID(&projectID))
			if err != nil {
				return err
			}
			if reached {
				return ErrQuotaExceeded
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO metric_alert_rules (
				id, organization_id, project_id, environment_id, name, version, query_definition,
				operator, threshold_value, for_seconds, evaluation_interval_seconds, severity,
				no_data_behavior, repeat_interval_minutes, enabled, created_by
			) VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		`, id, orgID, projectID, env, in.Name, in.Query, in.Operator, in.Threshold, in.ForSeconds, in.EvaluationIntervalSeconds,
			in.Severity, in.NoDataBehavior, in.RepeatIntervalMinutes, enabled, optionalActor(actor)); err != nil {
			return err
		}
		if out, err = getMetricRuleTx(ctx, tx, orgID, id, false); err != nil {
			return err
		}
		return s.auditMetricRuleTx(ctx, tx, orgID, actor, "metric_alert_rule.created", id, auditedRule(out))
	})
	return out, err
}

// ListMetricRules returns the metric rules of a project, newest first.
func (s *Service) ListMetricRules(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID string) ([]MetricRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	project, err := uuid.Parse(projectID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid project_id", ErrInvalidInput)
	}
	rules := []MetricRule{}
	err = s.metricRuleTx(ctx, tenantID, func(tx pgx.Tx, orgID uuid.UUID) error {
		if err := ensureProjectTx(ctx, tx, orgID, project); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, selectMetricRule+` WHERE r.organization_id = $1 AND r.project_id = $2 ORDER BY r.created_at DESC, r.id DESC LIMIT $3`,
			orgID, project, maxListedRules)
		if err != nil {
			return err
		}
		rules, err = pgx.AppendRows(rules, rows, scanMetricRule)
		return err
	})
	return rules, err
}

// GetMetricRule returns one metric rule.
func (s *Service) GetMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string) (MetricRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return MetricRule{}, err
	}
	id, err := uuid.Parse(ruleID)
	if err != nil {
		return MetricRule{}, fmt.Errorf("%w: invalid rule id", ErrInvalidInput)
	}
	var out MetricRule
	err = s.metricRuleTx(ctx, tenantID, func(tx pgx.Tx, orgID uuid.UUID) (err error) {
		out, err = getMetricRuleTx(ctx, tx, orgID, id, false)
		return err
	})
	return out, err
}

// UpdateMetricRule changes a rule. When what it measures changes, or it is
// disabled, its current state and incidents no longer mean anything: they are
// closed and the rule starts again.
func (s *Service) UpdateMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string, in UpdateMetricRuleInput) (MetricRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return MetricRule{}, err
	}
	id, err := uuid.Parse(ruleID)
	if err != nil {
		return MetricRule{}, fmt.Errorf("%w: invalid rule id", ErrInvalidInput)
	}
	now := s.clk.Now().UTC()
	var out MetricRule
	err = s.metricRuleTx(ctx, tenantID, func(tx pgx.Tx, orgID uuid.UUID) error {
		before, err := getMetricRuleTx(ctx, tx, orgID, id, true)
		if err != nil {
			return err
		}
		next := CreateMetricRuleInput{
			ProjectID: before.ProjectID, EnvironmentID: before.EnvironmentID, Name: before.Name, Query: before.Query,
			Operator: before.Operator, Threshold: before.Threshold, ForSeconds: before.ForSeconds,
			EvaluationIntervalSeconds: before.EvaluationIntervalSeconds, Severity: before.Severity,
			NoDataBehavior: before.NoDataBehavior, RepeatIntervalMinutes: before.RepeatIntervalMinutes,
		}
		enabled := before.Enabled
		set(&next.Name, in.Name)
		set(&next.Query, in.Query)
		set(&next.Operator, in.Operator)
		set(&next.Threshold, in.Threshold)
		set(&next.ForSeconds, in.ForSeconds)
		set(&next.EvaluationIntervalSeconds, in.EvaluationIntervalSeconds)
		set(&next.Severity, in.Severity)
		set(&next.NoDataBehavior, in.NoDataBehavior)
		set(&next.RepeatIntervalMinutes, in.RepeatIntervalMinutes)
		set(&enabled, in.Enabled)
		if in.EnvironmentID != nil {
			next.EnvironmentID = in.EnvironmentID
		}
		if err := validateCreateMetricRule(&next); err != nil {
			return err
		}
		env, err := projectEnvironmentTx(ctx, tx, orgID, uuid.MustParse(before.ProjectID), next.EnvironmentID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE metric_alert_rules SET
				environment_id = $3, name = $4, query_definition = $5, operator = $6, threshold_value = $7, for_seconds = $8,
				evaluation_interval_seconds = $9, severity = $10, no_data_behavior = $11, repeat_interval_minutes = $12,
				enabled = $13, version = version + 1, next_evaluation_at = NULL, updated_at = $14
			WHERE organization_id = $1 AND id = $2
		`, orgID, id, env, next.Name, next.Query, next.Operator, next.Threshold, next.ForSeconds, next.EvaluationIntervalSeconds,
			next.Severity, next.NoDataBehavior, next.RepeatIntervalMinutes, enabled, now); err != nil {
			return err
		}
		if out, err = getMetricRuleTx(ctx, tx, orgID, id, false); err != nil {
			return err
		}
		closed := 0
		if !out.Enabled || !sameCondition(before, out) {
			reason := "Resolved because the alert rule changed."
			if !out.Enabled {
				reason = "Resolved because the alert rule was disabled."
			}
			if closed, err = resetMetricRuleTx(ctx, tx, orgID, id, reason, s); err != nil {
				return err
			}
			out.Status = MetricRuleStatus{State: StateNormal}
		}
		return s.auditMetricRuleTx(ctx, tx, orgID, actor, "metric_alert_rule.updated", id, map[string]any{
			"before": auditedRule(before), "after": auditedRule(out), "incidents_closed": closed,
		})
	})
	return out, err
}

// DeleteMetricRule deletes a rule and closes its open incidents.
func (s *Service) DeleteMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string) error {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectDelete); err != nil {
		return err
	}
	id, err := uuid.Parse(ruleID)
	if err != nil {
		return fmt.Errorf("%w: invalid rule id", ErrInvalidInput)
	}
	return s.metricRuleTx(ctx, tenantID, func(tx pgx.Tx, orgID uuid.UUID) error {
		rule, err := getMetricRuleTx(ctx, tx, orgID, id, true)
		if err != nil {
			return err
		}
		closed, err := resetMetricRuleTx(ctx, tx, orgID, id, "Resolved because the alert rule was deleted.", s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM metric_alert_rules WHERE organization_id = $1 AND id = $2`, orgID, id); err != nil {
			return err
		}
		changes := auditedRule(rule)
		changes["incidents_closed"] = closed
		return s.auditMetricRuleTx(ctx, tx, orgID, actor, "metric_alert_rule.deleted", id, changes)
	})
}

func (s *Service) metricRuleTx(ctx context.Context, tenantID database.TenantID, do func(tx pgx.Tx, orgID uuid.UUID) error) error {
	orgID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error { return do(tx, orgID) })
}

func (s *Service) auditMetricRuleTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, actor organizations.Actor, action string, id uuid.UUID, changes map[string]any) error {
	return insertAuditLog(ctx, sqlcgen.New(tx), pgUUID(&orgID), actor, action, metricRuleResource, id.String(), changes)
}

// resetMetricRuleTx forgets the state of a rule and closes its incidents.
func resetMetricRuleTx(ctx context.Context, tx pgx.Tx, orgID, ruleID uuid.UUID, reason string, s *Service) (closed int, err error) {
	if _, err := tx.Exec(ctx, `DELETE FROM metric_alert_states WHERE organization_id = $1 AND alert_rule_id = $2`, orgID, ruleID); err != nil {
		return 0, err
	}
	ids, err := incidents.ResolveBySourceTx(ctx, tx, orgID, ruleID, reason, s.clk.Now().UTC())
	return len(ids), err
}

func sameCondition(a, b MetricRule) bool {
	return optionalText(a.EnvironmentID) == optionalText(b.EnvironmentID) && a.Operator == b.Operator && a.Threshold == b.Threshold &&
		a.ForSeconds == b.ForSeconds && a.NoDataBehavior == b.NoDataBehavior && a.Query.equal(b.Query)
}

func (q MetricQueryDefinition) equal(o MetricQueryDefinition) bool {
	return q.Metric == o.Metric && q.Aggregation == o.Aggregation && q.Window == o.Window &&
		maps.Equal(q.Filters, o.Filters) && slices.Equal(q.GroupBy, o.GroupBy)
}

func auditedRule(r MetricRule) map[string]any {
	return map[string]any{
		"name": r.Name, "project_id": r.ProjectID, "environment_id": optionalText(r.EnvironmentID), "metric": r.Query.Metric,
		"operator": r.Operator, "threshold": r.Threshold, "severity": r.Severity, "enabled": r.Enabled, "version": r.Version,
	}
}

const selectMetricRule = `
	SELECT r.id::text, r.organization_id::text, r.project_id::text, r.environment_id::text, r.version, r.name, r.query_definition,
	       r.operator, r.threshold_value, r.for_seconds, r.evaluation_interval_seconds, r.severity, r.no_data_behavior,
	       r.repeat_interval_minutes, r.enabled, r.created_at, r.updated_at,
	       st.firing, st.pending, st.last_evaluated_at, st.last_error
	FROM metric_alert_rules r
	CROSS JOIN LATERAL (
		SELECT count(*) FILTER (WHERE s.state = 'firing')::int AS firing,
		       count(*) FILTER (WHERE s.state = 'pending')::int AS pending,
		       max(s.last_evaluated_at) AS last_evaluated_at,
		       coalesce(max(s.last_evaluation_error) FILTER (WHERE s.consecutive_errors > 0), '') AS last_error
		FROM metric_alert_states s
		WHERE s.organization_id = r.organization_id AND s.alert_rule_id = r.id
	) st`

func scanMetricRule(row pgx.CollectableRow) (MetricRule, error) {
	var r MetricRule
	var pending int
	err := row.Scan(&r.ID, &r.OrganizationID, &r.ProjectID, &r.EnvironmentID, &r.Version, &r.Name, &r.Query,
		&r.Operator, &r.Threshold, &r.ForSeconds, &r.EvaluationIntervalSeconds, &r.Severity, &r.NoDataBehavior,
		&r.RepeatIntervalMinutes, &r.Enabled, &r.CreatedAt, &r.UpdatedAt,
		&r.Status.FiringGroups, &pending, &r.Status.LastEvaluatedAt, &r.Status.LastError)
	switch {
	case r.Status.FiringGroups > 0:
		r.Status.State = StateFiring
	case pending > 0:
		r.Status.State = StatePending
	default:
		r.Status.State = StateNormal
	}
	r.CreatedAt, r.UpdatedAt = r.CreatedAt.UTC(), r.UpdatedAt.UTC()
	return r, err
}

func getMetricRuleTx(ctx context.Context, tx pgx.Tx, orgID, id uuid.UUID, lock bool) (MetricRule, error) {
	if lock {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM metric_alert_rules WHERE organization_id = $1 AND id = $2 FOR UPDATE`, orgID, id); err != nil {
			return MetricRule{}, err
		}
	}
	rows, err := tx.Query(ctx, selectMetricRule+` WHERE r.organization_id = $1 AND r.id = $2`, orgID, id)
	if err != nil {
		return MetricRule{}, err
	}
	rule, err := pgx.CollectExactlyOneRow(rows, scanMetricRule)
	if errors.Is(err, pgx.ErrNoRows) {
		return MetricRule{}, ErrNotFound
	}
	return rule, err
}

func ensureProjectTx(ctx context.Context, tx pgx.Tx, orgID, projectID uuid.UUID) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE organization_id = $1 AND id = $2)`, orgID, projectID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

// projectEnvironmentTx resolves an optional environment, which must belong to
// the project. An empty value means every environment.
func projectEnvironmentTx(ctx context.Context, tx pgx.Tx, orgID, projectID uuid.UUID, value *string) (*uuid.UUID, error) {
	text := strings.TrimSpace(optionalText(value))
	if text == "" {
		return nil, nil
	}
	id, err := uuid.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid environment_id", ErrInvalidInput)
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM environments WHERE organization_id = $1 AND project_id = $2 AND id = $3)`,
		orgID, projectID, id).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: the environment does not belong to the project", ErrInvalidInput)
	}
	return &id, nil
}

func optionalActor(actor organizations.Actor) *uuid.UUID {
	id, err := uuid.Parse(actor.UserID)
	if err != nil {
		return nil
	}
	return &id
}

func optionalText(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func set[T any](dst, src *T) {
	if src != nil {
		*dst = *src
	}
}
