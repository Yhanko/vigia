package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/redaction"
)

const (
	RuleTypeMetric = "metric"

	StateNormal   = "normal"
	StatePending  = "pending"
	StateFiring   = "firing"
	StateResolved = "resolved"

	NoDataAlert = "alert"
	NoDataOK    = "ok"
	NoDataKeep  = "keep"

	TransitionNone     = "none"
	TransitionPending  = "pending"
	TransitionFiring   = "firing"
	TransitionRepeat   = "repeat"
	TransitionResolved = "resolved"
	TransitionNormal   = "normal"

	MaxMetricRuleWindow = 24 * time.Hour
	MinMetricRuleWindow = time.Minute
	MaxGroupByLabels    = 3
	MaxFilterLabels     = 10
)

var (
	metricRuleNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$`)
	metricLabelKeyRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	validMetricAggs  = map[string]struct{}{"avg": {}, "sum": {}, "min": {}, "max": {}, "count": {}}
	validOperators   = map[string]struct{}{">": {}, ">=": {}, "<": {}, "<=": {}, "==": {}, "!=": {}}
	validSeverities  = map[string]struct{}{"info": {}, "warning": {}, "critical": {}}
	validNoDataModes = map[string]struct{}{NoDataAlert: {}, NoDataOK: {}, NoDataKeep: {}}
)

// MetricQueryDefinition is a strictly validated, versioned, SQL-free query
// specification evaluated against metrics_1m (README §7.5, TASKS Fase 4).
type MetricQueryDefinition struct {
	Version     int               `json:"version"`
	Metric      string            `json:"metric"`
	Filters     map[string]string `json:"filters,omitempty"`
	Aggregation string            `json:"aggregation"` // avg | sum | min | max | count
	Window      string            `json:"window"`      // e.g. "5m", "1h" (1m..24h)
	GroupBy     []string          `json:"group_by,omitempty"`
}

// Validate enforces strict non-SQL bounds on MetricQueryDefinition.
func (q *MetricQueryDefinition) Validate() (time.Duration, error) {
	if q == nil {
		return 0, fmt.Errorf("%w: query_definition is required", ErrInvalidInput)
	}
	if q.Version == 0 {
		q.Version = 1
	}
	if q.Version != 1 {
		return 0, fmt.Errorf("%w: unsupported query_definition version %d", ErrInvalidInput, q.Version)
	}
	q.Metric = strings.TrimSpace(q.Metric)
	if !metricRuleNameRe.MatchString(q.Metric) {
		return 0, fmt.Errorf("%w: invalid metric name", ErrInvalidInput)
	}
	q.Aggregation = strings.ToLower(strings.TrimSpace(q.Aggregation))
	if _, ok := validMetricAggs[q.Aggregation]; !ok {
		return 0, fmt.Errorf("%w: invalid aggregation %q", ErrInvalidInput, q.Aggregation)
	}
	win, err := time.ParseDuration(strings.TrimSpace(q.Window))
	if err != nil || win < MinMetricRuleWindow || win > MaxMetricRuleWindow {
		return 0, fmt.Errorf("%w: window must be between 1m and 24h", ErrInvalidInput)
	}
	if len(q.Filters) > MaxFilterLabels {
		return 0, fmt.Errorf("%w: too many filter labels (max %d)", ErrInvalidInput, MaxFilterLabels)
	}
	for k, v := range q.Filters {
		if !metricLabelKeyRe.MatchString(k) || len(v) > 128 || strings.ContainsAny(v, "\x00\r\n") {
			return 0, fmt.Errorf("%w: invalid filter label %q", ErrInvalidInput, k)
		}
	}
	if len(q.GroupBy) > MaxGroupByLabels {
		return 0, fmt.Errorf("%w: too many group_by labels (max %d)", ErrInvalidInput, MaxGroupByLabels)
	}
	seenGroup := make(map[string]struct{}, len(q.GroupBy))
	for _, g := range q.GroupBy {
		if !metricLabelKeyRe.MatchString(g) {
			return 0, fmt.Errorf("%w: invalid group_by label %q", ErrInvalidInput, g)
		}
		if _, dup := seenGroup[g]; dup {
			return 0, fmt.Errorf("%w: duplicate group_by label %q", ErrInvalidInput, g)
		}
		seenGroup[g] = struct{}{}
	}
	return win, nil
}

// MetricRule represents a persisted Phase 4 metric alert rule.
type MetricRule struct {
	ID                        string                `json:"id"`
	OrganizationID            string                `json:"organization_id"`
	ProjectID                 string                `json:"project_id"`
	EnvironmentID             *string               `json:"environment_id,omitempty"`
	Version                   int                   `json:"version"`
	Name                      string                `json:"name"`
	Query                     MetricQueryDefinition `json:"query"`
	Operator                  string                `json:"operator"`
	Threshold                 float64               `json:"threshold"`
	ForSeconds                int                   `json:"for_seconds"`
	EvaluationIntervalSeconds int                   `json:"evaluation_interval_seconds"`
	Severity                  string                `json:"severity"`
	NoDataBehavior            string                `json:"no_data_behavior"`
	RepeatIntervalMinutes     int                   `json:"repeat_interval_minutes"`
	Enabled                   bool                  `json:"enabled"`
	CreatedAt                 time.Time             `json:"created_at"`
	UpdatedAt                 time.Time             `json:"updated_at"`
}

// CreateMetricRuleInput defines validated inputs for creating a metric alert rule.
type CreateMetricRuleInput struct {
	ProjectID                 string                `json:"project_id"`
	EnvironmentID             *string               `json:"environment_id,omitempty"`
	Name                      string                `json:"name"`
	Query                     MetricQueryDefinition `json:"query"`
	Operator                  string                `json:"operator"`
	Threshold                 float64               `json:"threshold"`
	ForSeconds                int                   `json:"for_seconds"`
	EvaluationIntervalSeconds int                   `json:"evaluation_interval_seconds"`
	Severity                  string                `json:"severity"`
	NoDataBehavior            string                `json:"no_data_behavior"`
	RepeatIntervalMinutes     int                   `json:"repeat_interval_minutes"`
	Enabled                   *bool                 `json:"enabled,omitempty"`
}

// EvalStateSnapshot captures the persisted state of one (rule_id, scope_key).
type EvalStateSnapshot struct {
	State          string
	PendingSince   *time.Time
	FiringSince    *time.Time
	ResolvedAt     *time.Time
	LastNotifiedAt *time.Time
}

// EvalRuleConfig holds the state-machine parameters of a metric rule.
type EvalRuleConfig struct {
	ForDuration    time.Duration
	RepeatInterval time.Duration
	NoDataBehavior string // alert | ok | keep
}

// EvalTransitionResult is the pure deterministic output of EvaluateTransition.
type EvalTransitionResult struct {
	Next            EvalStateSnapshot
	Transition      string // none | pending | firing | repeat | resolved | normal
	ShouldNotify    bool
	OpenIncident    bool
	RecoverIncident bool
}

// CompareThreshold evaluates `value <operator> threshold` with finite guards.
func CompareThreshold(value float64, operator string, threshold float64) bool {
	if math.IsNaN(value) || math.IsInf(value, 0) || math.IsNaN(threshold) || math.IsInf(threshold, 0) {
		return false
	}
	switch operator {
	case ">":
		return value > threshold
	case ">=":
		return value >= threshold
	case "<":
		return value < threshold
	case "<=":
		return value <= threshold
	case "==":
		return value == threshold
	case "!=":
		return value != threshold
	default:
		return false
	}
}

// EvaluateTransition implements the pure, deterministic metric alert state
// machine (Normal -> Pending -> Firing -> Resolved) with injectable clock `now`,
// `for_seconds`, `noDataBehavior`, and `repeat_interval` (README §7.5).
//
// Invariants (verified by property & fuzz tests):
//   - State is always one of {normal, pending, firing, resolved}.
//   - Pending -> Firing happens ONLY once `now - pending_since >= ForDuration`.
//   - Pending -> Normal happens immediately when condition becomes false before `ForDuration`.
//   - Firing -> Resolved happens when condition becomes false and sets RecoverIncident = true.
//   - Firing while condition stays true re-notifies when `RepeatInterval > 0`
//     and `now - last_notified_at >= RepeatInterval`, or when nobody was
//     notified yet because of a silence or a maintenance window.
func EvaluateTransition(prev EvalStateSnapshot, condTrue, noData bool, cfg EvalRuleConfig, now time.Time) EvalTransitionResult {
	now = now.UTC()
	cur := prev
	if cur.State == "" {
		cur.State = StateNormal
	}

	if noData {
		switch cfg.NoDataBehavior {
		case NoDataKeep:
			return EvalTransitionResult{Next: cur, Transition: TransitionNone}
		case NoDataAlert:
			condTrue = true
		default: // NoDataOK
			condTrue = false
		}
	}

	switch cur.State {
	case StateNormal, StateResolved:
		if !condTrue {
			next := EvalStateSnapshot{State: StateNormal, ResolvedAt: cur.ResolvedAt, LastNotifiedAt: cur.LastNotifiedAt}
			return EvalTransitionResult{Next: next, Transition: TransitionNone}
		}
		if cfg.ForDuration <= 0 {
			ts := now
			next := EvalStateSnapshot{
				State:          StateFiring,
				PendingSince:   &ts,
				FiringSince:    &ts,
				LastNotifiedAt: &ts,
			}
			return EvalTransitionResult{
				Next:         next,
				Transition:   TransitionFiring,
				ShouldNotify: true,
				OpenIncident: true,
			}
		}
		ts := now
		next := EvalStateSnapshot{
			State:          StatePending,
			PendingSince:   &ts,
			LastNotifiedAt: cur.LastNotifiedAt,
		}
		return EvalTransitionResult{Next: next, Transition: TransitionPending}

	case StatePending:
		if !condTrue {
			next := EvalStateSnapshot{State: StateNormal, LastNotifiedAt: cur.LastNotifiedAt}
			return EvalTransitionResult{Next: next, Transition: TransitionNormal}
		}
		since := now
		if cur.PendingSince != nil {
			since = cur.PendingSince.UTC()
		}
		if now.Sub(since) >= cfg.ForDuration {
			ts := now
			next := EvalStateSnapshot{
				State:          StateFiring,
				PendingSince:   &since,
				FiringSince:    &ts,
				LastNotifiedAt: &ts,
			}
			return EvalTransitionResult{
				Next:         next,
				Transition:   TransitionFiring,
				ShouldNotify: true,
				OpenIncident: true,
			}
		}
		next := EvalStateSnapshot{
			State:          StatePending,
			PendingSince:   &since,
			LastNotifiedAt: cur.LastNotifiedAt,
		}
		return EvalTransitionResult{Next: next, Transition: TransitionNone}

	case StateFiring:
		if !condTrue {
			ts := now
			next := EvalStateSnapshot{
				State:          StateResolved,
				ResolvedAt:     &ts,
				LastNotifiedAt: cur.LastNotifiedAt,
			}
			return EvalTransitionResult{
				Next:            next,
				Transition:      TransitionResolved,
				ShouldNotify:    true,
				RecoverIncident: true,
			}
		}
		next := cur
		if cur.LastNotifiedAt == nil || (cfg.RepeatInterval > 0 && now.Sub(cur.LastNotifiedAt.UTC()) >= cfg.RepeatInterval) {
			ts := now
			next.LastNotifiedAt = &ts
			return EvalTransitionResult{
				Next:         next,
				Transition:   TransitionRepeat,
				ShouldNotify: true,
				OpenIncident: true,
			}
		}
		return EvalTransitionResult{Next: next, Transition: TransitionNone}

	default:
		return EvalTransitionResult{
			Next:       EvalStateSnapshot{State: StateNormal},
			Transition: TransitionNone,
		}
	}
}

// DryRunScopeResult describes one evaluated group/scope during a dry-run.
type DryRunScopeResult struct {
	ScopeKey   string            `json:"scope_key"`
	Labels     map[string]string `json:"labels"`
	HasData    bool              `json:"has_data"`
	Value      *float64          `json:"value,omitempty"`
	WouldAlert bool              `json:"would_alert"`
}

// CreateMetricRule validates and persists a versioned metric alert rule.
func (s *Service) CreateMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, in CreateMetricRuleInput) (MetricRule, error) {
	if s.authz != nil {
		if _, err := s.authz.Authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
			return MetricRule{}, ErrForbidden
		}
	}
	if err := validateCreateMetricRule(&in); err != nil {
		return MetricRule{}, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return MetricRule{}, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(in.ProjectID)
	if err != nil {
		return MetricRule{}, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if in.EnvironmentID != nil && strings.TrimSpace(*in.EnvironmentID) != "" {
		u, pErr := uuid.Parse(strings.TrimSpace(*in.EnvironmentID))
		if pErr != nil {
			return MetricRule{}, ErrInvalidInput
		}
		envUUID = &u
	}
	qBytes, err := json.Marshal(in.Query)
	if err != nil {
		return MetricRule{}, ErrInvalidInput
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id, err := uuid.NewV7()
	if err != nil {
		return MetricRule{}, err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var out MetricRule
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var createdAt, updatedAt time.Time
		if qErr := tx.QueryRow(ctx, `
			INSERT INTO metric_alert_rules (
				id, organization_id, project_id, environment_id,
				name, version, query_definition,
				operator, threshold_value, for_seconds,
				evaluation_interval_seconds, severity, no_data_behavior,
				repeat_interval_minutes, enabled, created_by
			) VALUES (
				$1, $2, $3, $4,
				$5, 1, $6,
				$7, $8, $9,
				$10, $11, $12,
				$13, $14, $15
			)
			RETURNING created_at, updated_at
		`, id, orgUUID, projUUID, envUUID,
			in.Name, qBytes,
			in.Operator, in.Threshold, in.ForSeconds,
			in.EvaluationIntervalSeconds, in.Severity, in.NoDataBehavior,
			in.RepeatIntervalMinutes, enabled, actorPtr).Scan(&createdAt, &updatedAt); qErr != nil {
			return qErr
		}
		out = MetricRule{
			ID:                        id.String(),
			OrganizationID:            orgUUID.String(),
			ProjectID:                 projUUID.String(),
			EnvironmentID:             in.EnvironmentID,
			Version:                   1,
			Name:                      in.Name,
			Query:                     in.Query,
			Operator:                  in.Operator,
			Threshold:                 in.Threshold,
			ForSeconds:                in.ForSeconds,
			EvaluationIntervalSeconds: in.EvaluationIntervalSeconds,
			Severity:                  in.Severity,
			NoDataBehavior:            in.NoDataBehavior,
			RepeatIntervalMinutes:     in.RepeatIntervalMinutes,
			Enabled:                   enabled,
			CreatedAt:                 createdAt.UTC(),
			UpdatedAt:                 updatedAt.UTC(),
		}
		return nil
	})
	return out, err
}

// DryRunMetricRule evaluates a candidate metric rule query against metrics_1m
// without mutating state or sending notifications (README §7.5).
func (s *Service) DryRunMetricRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, in CreateMetricRuleInput) ([]DryRunScopeResult, error) {
	if s.authz != nil {
		if _, err := s.authz.Authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
			return nil, ErrForbidden
		}
	}
	if err := validateCreateMetricRule(&in); err != nil {
		return nil, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(in.ProjectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if in.EnvironmentID != nil && strings.TrimSpace(*in.EnvironmentID) != "" {
		u, pErr := uuid.Parse(strings.TrimSpace(*in.EnvironmentID))
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		envUUID = &u
	}
	win, err := in.Query.Validate()
	if err != nil {
		return nil, err
	}
	now := s.clk.Now().UTC()

	var results []DryRunScopeResult
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		scope := incidents.Scope{OrganizationID: orgUUID, ProjectID: projUUID, EnvironmentID: envUUID}
		samples, _, qErr := queryMetricRuleValuesTx(ctx, tx, scope, in.Query, now.Add(-win), now, nil)
		if qErr != nil {
			return qErr
		}
		if len(samples) == 0 {
			wouldAlert := in.NoDataBehavior == NoDataAlert
			results = []DryRunScopeResult{{
				ScopeKey:   "default",
				Labels:     map[string]string{},
				HasData:    false,
				WouldAlert: wouldAlert,
			}}
			return nil
		}
		results = make([]DryRunScopeResult, 0, len(samples))
		for _, smp := range samples {
			v := smp.Value
			results = append(results, DryRunScopeResult{
				ScopeKey:   smp.ScopeKey,
				Labels:     smp.Labels,
				HasData:    true,
				Value:      &v,
				WouldAlert: CompareThreshold(v, in.Operator, in.Threshold),
			})
		}
		return nil
	})
	return results, err
}

func validateCreateMetricRule(in *CreateMetricRuleInput) error {
	in.Name = strings.TrimSpace(redaction.ScrubString(in.Name))
	if in.Name == "" || len(in.Name) > 160 {
		return fmt.Errorf("%w: name must be 1..160 characters", ErrInvalidInput)
	}
	if _, err := in.Query.Validate(); err != nil {
		return err
	}
	if _, ok := validOperators[in.Operator]; !ok {
		return fmt.Errorf("%w: invalid operator %q", ErrInvalidInput, in.Operator)
	}
	if math.IsNaN(in.Threshold) || math.IsInf(in.Threshold, 0) {
		return fmt.Errorf("%w: threshold must be finite", ErrInvalidInput)
	}
	if in.ForSeconds < 0 || in.ForSeconds > 86400 {
		return fmt.Errorf("%w: for_seconds must be between 0 and 86400", ErrInvalidInput)
	}
	if in.EvaluationIntervalSeconds == 0 {
		in.EvaluationIntervalSeconds = 60
	}
	if in.EvaluationIntervalSeconds < 15 || in.EvaluationIntervalSeconds > 3600 {
		return fmt.Errorf("%w: evaluation_interval_seconds must be between 15 and 3600", ErrInvalidInput)
	}
	if in.Severity == "" {
		in.Severity = "warning"
	}
	if _, ok := validSeverities[in.Severity]; !ok {
		return fmt.Errorf("%w: invalid severity %q", ErrInvalidInput, in.Severity)
	}
	if in.NoDataBehavior == "" {
		in.NoDataBehavior = NoDataOK
	}
	if _, ok := validNoDataModes[in.NoDataBehavior]; !ok {
		return fmt.Errorf("%w: invalid no_data_behavior %q", ErrInvalidInput, in.NoDataBehavior)
	}
	if in.RepeatIntervalMinutes == 0 {
		in.RepeatIntervalMinutes = 60
	}
	if in.RepeatIntervalMinutes < 5 || in.RepeatIntervalMinutes > 10080 {
		return fmt.Errorf("%w: repeat_interval_minutes must be between 5 and 10080", ErrInvalidInput)
	}
	return nil
}

type evaluatedMetricSample struct {
	ScopeKey string
	Labels   map[string]string
	Value    float64
}

// maxRuleGroups is how many groups of a group_by one rule follows.
const maxRuleGroups = 50

// queryMetricRuleValuesTx safely evaluates a validated MetricQueryDefinition
// against metrics_1m with a strict 2-second statement_timeout and ZERO client
// SQL. The followed groups come first and the order is fixed, so with more than
// maxRuleGroups the same ones are evaluated every time; truncated tells it.
func queryMetricRuleValuesTx(
	ctx context.Context,
	tx pgx.Tx,
	scope incidents.Scope,
	q MetricQueryDefinition,
	from, to time.Time,
	followed []map[string]string,
) (samples []evaluatedMetricSample, truncated bool, err error) {
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '2000ms'"); err != nil {
		return nil, false, err
	}
	var filterJSON []byte
	if len(q.Filters) > 0 {
		b, err := json.Marshal(q.Filters)
		if err != nil {
			return nil, false, err
		}
		filterJSON = b
	}

	var valueExpr string
	switch q.Aggregation {
	case "sum":
		valueExpr = "SUM(m.sum)"
	case "min":
		valueExpr = "MIN(m.min)"
	case "max":
		valueExpr = "MAX(m.max)"
	case "count":
		valueExpr = "SUM(m.count)::double precision"
	default: // avg
		valueExpr = "SUM(m.sum) / NULLIF(SUM(m.count), 0)::double precision"
	}

	// No group_by: aggregate across all matching series into one scalar value.
	if len(q.GroupBy) == 0 {
		var val *float64
		err := tx.QueryRow(ctx, fmt.Sprintf(`
			SELECT %s
			FROM metrics_1m m
			WHERE m.organization_id = $1
			  AND m.project_id = $2
			  AND ($3::uuid IS NULL OR m.environment_id = $3)
			  AND m.name = $4
			  AND m.bucket >= $5
			  AND m.bucket <= $6
			  AND ($7::jsonb IS NULL OR m.labels @> $7::jsonb)
		`, valueExpr), scope.OrganizationID, scope.ProjectID, scope.EnvironmentID, q.Metric, from.UTC(), to.UTC(), filterJSON).Scan(&val)
		if err != nil {
			return nil, false, err
		}
		if val == nil {
			return nil, false, nil
		}
		return []evaluatedMetricSample{{
			ScopeKey: "default",
			Labels:   cloneLabels(q.Filters),
			Value:    *val,
		}}, false, nil
	}

	// Grouped query: group by validated label keys using jsonb_build_object with
	// parameterized key extraction (never interpolating raw user strings as SQL).
	groupKeys := append([]string(nil), q.GroupBy...)
	sort.Strings(groupKeys)
	known := make([]string, 0, len(followed))
	for _, labels := range followed {
		raw, err := json.Marshal(labels)
		if err != nil {
			return nil, false, err
		}
		known = append(known, string(raw))
	}
	rows, err := tx.Query(ctx, fmt.Sprintf(`
		SELECT grp_labels, val FROM (
		SELECT (
			SELECT jsonb_object_agg(k, COALESCE(m.labels ->> k, ''))
			FROM unnest($8::text[]) AS k
		) AS grp_labels,
		%s AS val
		FROM metrics_1m m
		WHERE m.organization_id = $1
		  AND m.project_id = $2
		  AND ($3::uuid IS NULL OR m.environment_id = $3)
		  AND m.name = $4
		  AND m.bucket >= $5
		  AND m.bucket <= $6
		  AND ($7::jsonb IS NULL OR m.labels @> $7::jsonb)
		GROUP BY 1) g
		ORDER BY grp_labels = ANY($9::text[]::jsonb[]) DESC, grp_labels
		LIMIT $10
	`, valueExpr), scope.OrganizationID, scope.ProjectID, scope.EnvironmentID, q.Metric, from.UTC(), to.UTC(), filterJSON, groupKeys, known, maxRuleGroups+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	out := make([]evaluatedMetricSample, 0)
	for rows.Next() {
		var (
			lblBytes []byte
			val      *float64
		)
		if sErr := rows.Scan(&lblBytes, &val); sErr != nil {
			return nil, false, sErr
		}
		if val == nil {
			continue
		}
		lbls := map[string]string{}
		_ = json.Unmarshal(lblBytes, &lbls)
		out = append(out, evaluatedMetricSample{
			ScopeKey: canonicalScopeKey(groupKeys, lbls),
			Labels:   lbls,
			Value:    *val,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > maxRuleGroups {
		return out[:maxRuleGroups], true, nil
	}
	return out, false, nil
}

// scopeEscaper keeps {a: "1,b=2"} different from {a: "1", b: "2"}.
var scopeEscaper = strings.NewReplacer(`\`, `\\`, `,`, `\,`)

func canonicalScopeKey(keys []string, labels map[string]string) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+scopeEscaper.Replace(labels[k]))
	}
	return strings.Join(parts, ",")
}

func cloneLabels(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
