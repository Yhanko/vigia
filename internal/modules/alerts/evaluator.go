package alerts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

const (
	metaAlertConsecutiveErrorThreshold = 3
	// evalWorkers rules are evaluated at the same time, so a slow query delays
	// a few rules and not all of them.
	evalWorkers = 4
	// maxRulesPerCycle bounds one cycle. The rules left are the first of the next.
	maxRulesPerCycle = 1000
	ruleTimeout      = 10 * time.Second
	defaultScope     = "default"
	maxTitle         = 200 // in_app_notifications.title
)

// MetricAlertStreamEvent carries a minimal (< 1 KiB) alert or incident change
// published to Redis Streams/PubSub after commit (ADR-011 §3.3).
type MetricAlertStreamEvent struct {
	OrganizationID string
	UserID         string // non-empty ONLY for notification.created
	Type           string // alert.state_changed | incident.created | incident.updated | notification.created
	ResourceID     string
	ProjectID      string
	EnvironmentID  string
	Severity       string
	Status         string
	OccurredAt     time.Time
}

// MetricStreamPublisher publishes post-commit real-time events to SSE subscribers.
type MetricStreamPublisher interface {
	PublishStreamEvent(ctx context.Context, ev MetricAlertStreamEvent)
}

// EvaluatorMetrics tracks operational counters of the metric alert engine.
type EvaluatorMetrics struct {
	RulesEvaluated      atomic.Int64
	EvaluationErrors    atomic.Int64
	MissedSchedules     atomic.Int64
	MetaAlertsTriggered atomic.Int64
}

// MetricEvaluator runs inside `vigia evaluator` (or directly in tests),
// evaluating the metric alert rules that are due. Each rule is locked by its own
// row, so several evaluators can run at once.
type MetricEvaluator struct {
	pool      *pgxpool.Pool
	incidents *incidents.Service
	notifier  *IncidentNotifier
	publisher MetricStreamPublisher
	clk       clock.Clock
	logger    *slog.Logger
	metrics   *EvaluatorMetrics
}

// MetricEvaluatorConfig configures MetricEvaluator.
type MetricEvaluatorConfig struct {
	Pool      *pgxpool.Pool
	Incidents *incidents.Service
	Enqueuer  TxEnqueuer
	Publisher MetricStreamPublisher
	Clock     clock.Clock
	Logger    *slog.Logger
	Metrics   *EvaluatorMetrics
}

// NewMetricEvaluator constructs a MetricEvaluator.
func NewMetricEvaluator(cfg MetricEvaluatorConfig) (*MetricEvaluator, error) {
	if cfg.Pool == nil {
		return nil, errors.New("alerts evaluator: pgx pool is required")
	}
	if cfg.Incidents == nil {
		return nil, errors.New("alerts evaluator: incidents service is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	m := cfg.Metrics
	if m == nil {
		m = &EvaluatorMetrics{}
	}
	notifier, err := NewIncidentNotifier(cfg.Incidents, cfg.Enqueuer, logger)
	if err != nil {
		return nil, err
	}
	return &MetricEvaluator{
		pool:      cfg.Pool,
		incidents: cfg.Incidents,
		notifier:  notifier,
		publisher: cfg.Publisher,
		clk:       clk,
		logger:    logger,
		metrics:   m,
	}, nil
}

// Metrics returns the evaluator's operational counters.
func (e *MetricEvaluator) Metrics() *EvaluatorMetrics { return e.metrics }

// RunCycle evaluates every rule whose time has come, the most delayed first.
// It returns how many were evaluated, with success or not.
func (e *MetricEvaluator) RunCycle(ctx context.Context) (int, error) {
	type ruleRef struct{ OrgID, RuleID uuid.UUID }
	rows, err := e.pool.Query(ctx, `SELECT organization_id, rule_id FROM list_due_metric_alert_rules($1, $2)`, e.clk.Now().UTC(), maxRulesPerCycle)
	if err != nil {
		return 0, fmt.Errorf("list due metric rules: %w", err)
	}
	refs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ruleRef])
	if err != nil {
		return 0, fmt.Errorf("list due metric rules: %w", err)
	}

	var evaluated atomic.Int64
	var wg sync.WaitGroup
	next := make(chan ruleRef)
	for range min(evalWorkers, len(refs)) {
		wg.Go(func() {
			for ref := range next {
				tid, err := database.ParseTenantID(ref.OrgID.String())
				if err != nil {
					continue
				}
				ran, err := e.evaluate(ctx, tid, ref.RuleID, true)
				if err != nil && ctx.Err() == nil {
					e.logger.Error("metric rule evaluation failed",
						"organization_id", ref.OrgID.String(), "rule_id", ref.RuleID.String(), "error", err)
				}
				if ran {
					evaluated.Add(1)
				}
			}
		})
	}
	for _, ref := range refs {
		if ctx.Err() != nil {
			break
		}
		next <- ref
	}
	close(next)
	wg.Wait()
	return int(evaluated.Load()), ctx.Err()
}

// EvaluateRule evaluates one rule now, whatever its schedule.
func (e *MetricEvaluator) EvaluateRule(ctx context.Context, tenantID database.TenantID, ruleID uuid.UUID) error {
	_, err := e.evaluate(ctx, tenantID, ruleID, false)
	return err
}

// evaluate runs one rule in one transaction. When it fails, everything is
// undone and a second transaction records the failure: PostgreSQL accepts
// nothing more in the first one. ran is false when there was nothing to do.
func (e *MetricEvaluator) evaluate(ctx context.Context, tenantID database.TenantID, ruleID uuid.UUID, onlyDue bool) (ran bool, err error) {
	now := e.clk.Now().UTC()
	orgID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return false, err
	}
	run := func(ctx context.Context, do func(pgx.Tx, *evalRule) ([]MetricAlertStreamEvent, error)) error {
		ran = false
		var events []MetricAlertStreamEvent
		if err := database.WithTenantTx(ctx, e.pool, tenantID, func(tx pgx.Tx) error {
			rule, err := lockRuleTx(ctx, tx, orgID, ruleID)
			if err != nil || rule == nil || (onlyDue && !rule.due(now)) {
				return err
			}
			ran = true
			if events, err = do(tx, rule); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE metric_alert_rules SET next_evaluation_at = $3 WHERE organization_id = $1 AND id = $2`,
				orgID, ruleID, rule.nextEvaluation(now))
			return err
		}); err != nil {
			return err
		}
		if e.publisher != nil { // best effort, after the commit (ADR-011 §3.3)
			for _, ev := range events {
				e.publisher.PublishStreamEvent(ctx, ev)
			}
		}
		return nil
	}

	ruleCtx, cancel := context.WithTimeout(ctx, ruleTimeout)
	defer cancel()
	evalErr := run(ruleCtx, func(tx pgx.Tx, rule *evalRule) ([]MetricAlertStreamEvent, error) {
		if rule.missedSchedule(now) {
			e.metrics.MissedSchedules.Add(1)
			e.logger.Warn("missed alert rule schedule detected", "organization_id", orgID.String(), "rule_id", ruleID.String(),
				"delay_seconds", int(now.Sub(*rule.nextAt).Seconds()), "expected_interval_seconds", int(rule.interval.Seconds()))
		}
		return e.evaluateRuleTx(ruleCtx, tx, rule, now)
	})
	if evalErr == nil {
		return ran, nil
	}
	e.metrics.EvaluationErrors.Add(1)
	if !ran || ctx.Err() != nil {
		return false, evalErr // not the fault of the rule: it stays due
	}
	e.logger.Warn("metric rule could not be evaluated", "organization_id", orgID.String(), "rule_id", ruleID.String(), "error", evalErr)
	if err := run(ctx, func(tx pgx.Tx, rule *evalRule) ([]MetricAlertStreamEvent, error) {
		return e.recordFailureTx(ctx, tx, rule, failureText(evalErr), now)
	}); err != nil {
		return false, errors.Join(evalErr, err)
	}
	return ran, nil
}

// evalRule is a rule being evaluated, locked until the transaction ends.
type evalRule struct {
	id        uuid.UUID
	scope     incidents.Scope
	name      string
	query     []byte
	operator  string
	threshold float64
	severity  string
	interval  time.Duration
	nextAt    *time.Time
	cfg       EvalRuleConfig
}

// lockRuleTx returns nil when the rule is gone, disabled, or being evaluated by
// another process.
func lockRuleTx(ctx context.Context, tx pgx.Tx, orgID, ruleID uuid.UUID) (*evalRule, error) {
	r := &evalRule{id: ruleID, scope: incidents.Scope{OrganizationID: orgID}}
	var forSeconds, interval, repeatMinutes int
	err := tx.QueryRow(ctx, `
		SELECT project_id, environment_id, name, query_definition, operator, threshold_value, severity,
		       for_seconds, evaluation_interval_seconds, no_data_behavior, repeat_interval_minutes, next_evaluation_at
		FROM metric_alert_rules
		WHERE organization_id = $1 AND id = $2 AND enabled
		FOR NO KEY UPDATE SKIP LOCKED
	`, orgID, ruleID).Scan(&r.scope.ProjectID, &r.scope.EnvironmentID, &r.name, &r.query, &r.operator, &r.threshold, &r.severity,
		&forSeconds, &interval, &r.cfg.NoDataBehavior, &repeatMinutes, &r.nextAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read metric rule: %w", err)
	}
	r.interval = time.Duration(interval) * time.Second
	r.cfg.ForDuration = time.Duration(forSeconds) * time.Second
	r.cfg.RepeatInterval = time.Duration(repeatMinutes) * time.Minute
	return r, nil
}

func (r *evalRule) due(now time.Time) bool { return r.nextAt == nil || !r.nextAt.After(now) }

func (r *evalRule) missedSchedule(now time.Time) bool {
	return r.nextAt != nil && !r.nextAt.Add(r.interval).After(now)
}

// nextEvaluation keeps the rhythm of the rule: a cycle that arrives a little
// late does not push the following ones.
func (r *evalRule) nextEvaluation(now time.Time) time.Time {
	if r.nextAt != nil {
		if next := r.nextAt.Add(r.interval); next.After(now) && r.due(now) {
			return next
		}
	}
	return now.Add(r.interval)
}

// evalScope is one series, or group of series, compared with the threshold.
type evalScope struct {
	key     string
	labels  map[string]string
	prev    EvalStateSnapshot
	noData  bool
	cleared bool // no longer applies: it can only recover
	value   float64
}

type savedState struct {
	snapshot EvalStateSnapshot
	labels   map[string]string
	errors   int
}

func (s savedState) active() bool {
	return s.snapshot.State == StatePending || s.snapshot.State == StateFiring
}

func (e *MetricEvaluator) evaluateRuleTx(ctx context.Context, tx pgx.Tx, rule *evalRule, now time.Time) ([]MetricAlertStreamEvent, error) {
	var query MetricQueryDefinition
	if err := json.Unmarshal(rule.query, &query); err != nil {
		return nil, fmt.Errorf("%w: query_definition is not valid JSON", ErrInvalidInput)
	}
	window, err := query.Validate()
	if err != nil {
		return nil, err
	}
	states, err := loadStatesTx(ctx, tx, rule)
	if err != nil {
		return nil, err
	}
	samples, truncated, err := queryMetricRuleValuesTx(ctx, tx, rule.scope, query, now.Add(-window), now, followedGroups(states))
	if err != nil {
		return nil, fmt.Errorf("query metric values: %w", err)
	}
	if truncated {
		e.logger.Warn("metric rule has more groups than it can follow", "rule_id", rule.id.String(), "limit", maxRuleGroups)
	}

	events, err := e.closeMetaAlertTx(ctx, tx, rule, states, now)
	if err != nil {
		return nil, err
	}
	scopes, forgotten := planScopes(rule, query, samples, states, truncated)
	if len(forgotten) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM metric_alert_states WHERE organization_id = $1 AND alert_rule_id = $2 AND scope_key = ANY($3)`,
			rule.scope.OrganizationID, rule.id, forgotten); err != nil {
			return nil, err
		}
	}
	for _, scope := range scopes {
		evs, err := e.evaluateScopeTx(ctx, tx, rule, scope, now)
		if err != nil {
			return nil, err
		}
		events = append(events, evs...)
	}
	return events, nil
}

func loadStatesTx(ctx context.Context, tx pgx.Tx, rule *evalRule) (map[string]savedState, error) {
	rows, err := tx.Query(ctx, `
		SELECT scope_key, state, pending_since, firing_since, resolved_at, last_notified_at, labels, consecutive_errors
		FROM metric_alert_states WHERE organization_id = $1 AND alert_rule_id = $2
	`, rule.scope.OrganizationID, rule.id)
	if err != nil {
		return nil, err
	}
	states := map[string]savedState{}
	defer rows.Close()
	for rows.Next() {
		var key string
		var s savedState
		if err := rows.Scan(&key, &s.snapshot.State, &s.snapshot.PendingSince, &s.snapshot.FiringSince, &s.snapshot.ResolvedAt,
			&s.snapshot.LastNotifiedAt, &s.labels, &s.errors); err != nil {
			return nil, err
		}
		states[key] = s
	}
	return states, rows.Err()
}

// followedGroups lists the groups that already have a state, those that are
// alerting first: with too many groups, they are the ones that must stay.
func followedGroups(states map[string]savedState) (followed []map[string]string) {
	for _, active := range []bool{true, false} {
		for key, s := range states {
			if key != defaultScope && s.active() == active && len(s.labels) > 0 && len(followed) < maxRuleGroups {
				followed = append(followed, s.labels)
			}
		}
	}
	return followed
}

// planScopes decides what to evaluate. A group that stopped sending data is
// evaluated as "no data", even while other groups go on. The second result are
// the states that are no longer needed.
func planScopes(rule *evalRule, query MetricQueryDefinition, samples []evaluatedMetricSample, states map[string]savedState, truncated bool) (scopes []evalScope, forgotten []string) {
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		seen[s.ScopeKey] = struct{}{}
		scopes = append(scopes, evalScope{key: s.ScopeKey, labels: s.Labels, prev: states[s.ScopeKey].snapshot, value: s.Value})
	}
	if len(query.GroupBy) == 0 {
		if len(samples) == 0 {
			scopes = append(scopes, evalScope{key: defaultScope, labels: cloneLabels(query.Filters), prev: states[defaultScope].snapshot, noData: true})
		}
		return scopes, nil
	}

	for key, s := range states {
		if _, ok := seen[key]; ok || key == defaultScope {
			continue
		}
		switch {
		case s.active(), rule.cfg.NoDataBehavior == NoDataAlert && !truncated:
			scopes = append(scopes, evalScope{key: key, labels: s.labels, prev: s.snapshot, noData: true})
		case !truncated:
			forgotten = append(forgotten, key)
		}
	}
	// "default" stands for the whole rule only while no group was ever seen.
	general := evalScope{key: defaultScope, labels: cloneLabels(query.Filters), prev: states[defaultScope].snapshot}
	if len(scopes) == 0 {
		general.noData = true
		scopes = append(scopes, general)
	} else if states[defaultScope].active() {
		general.cleared = true
		scopes = append(scopes, general)
	}
	slices.SortFunc(scopes, func(a, b evalScope) int { return strings.Compare(a.key, b.key) })
	return scopes, forgotten
}

func (e *MetricEvaluator) evaluateScopeTx(ctx context.Context, tx pgx.Tx, rule *evalRule, scope evalScope, now time.Time) ([]MetricAlertStreamEvent, error) {
	hasData := !scope.noData && !scope.cleared
	breached := hasData && CompareThreshold(scope.value, rule.operator, rule.threshold)
	res := EvaluateTransition(scope.prev, breached, scope.noData, rule.cfg, now)
	e.metrics.RulesEvaluated.Add(1)

	var events []MetricAlertStreamEvent
	emit := func(kind string, resource uuid.UUID, status string) {
		events = append(events, MetricAlertStreamEvent{
			OrganizationID: rule.scope.OrganizationID.String(),
			Type:           kind,
			ResourceID:     resource.String(),
			ProjectID:      rule.scope.ProjectID.String(),
			EnvironmentID:  optionalID(rule.scope.EnvironmentID),
			Severity:       rule.severity,
			Status:         status,
			OccurredAt:     now,
		})
	}
	notice := IncidentNotice{
		Scope: rule.scope, MetricAlertRuleID: &rule.id, Labels: scope.labels,
		Trigger: TriggerMetric, Title: scopeTitle(rule.name, scope), Severity: rule.severity, OccurredAt: now,
	}

	switch {
	case res.OpenIncident:
		reason, err := SuppressionTx(ctx, tx, rule.scope, &rule.id, scope.labels, now)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			// Not notified: the next evaluation tries again, so people are told
			// as soon as the silence or the maintenance ends.
			res.Next.LastNotifiedAt = nil
			if res.Transition == TransitionRepeat && scope.prev.LastNotifiedAt == nil {
				break // already on the timeline
			}
		}
		id, created, err := e.incidents.Open(ctx, tx, incidents.OpenInput{
			OrganizationID: rule.scope.OrganizationID, ProjectID: rule.scope.ProjectID, EnvironmentID: rule.scope.EnvironmentID,
			SourceType: incidents.SourceAlertRule, SourceID: rule.id, DedupKey: ruleDedupKey(rule.id, scope.key),
			Title: notice.Title, Severity: rule.severity, OccurredAt: now,
		})
		if err != nil {
			return nil, err
		}
		notice.IncidentID = id
		emit("alert.state_changed", rule.id, res.Next.State)
		if created {
			emit("incident.created", id, incidents.StatusOpen)
		} else {
			emit("incident.updated", id, incidents.StatusOpen)
		}
		evs, err := e.notifier.notifyOrRecordTx(ctx, tx, notice, reason)
		if err != nil {
			return nil, err
		}
		events = append(events, evs...)
	case res.RecoverIncident:
		id, err := e.incidents.Recover(ctx, tx, rule.scope.OrganizationID, ruleDedupKey(rule.id, scope.key), now)
		if err != nil {
			return nil, err
		}
		emit("alert.state_changed", rule.id, res.Next.State)
		if id == uuid.Nil {
			break // somebody resolved it before
		}
		emit("incident.updated", id, incidents.StatusResolved)
		notice.IncidentID = id
		evs, err := e.notifier.RecoveredTx(ctx, tx, notice)
		if err != nil {
			return nil, err
		}
		events = append(events, evs...)
	case res.Transition != TransitionNone:
		emit("alert.state_changed", rule.id, res.Next.State)
	}

	var value *float64
	if hasData {
		value = &scope.value
	}
	labels := scope.labels
	if labels == nil {
		labels = map[string]string{}
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO metric_alert_states (
			organization_id, alert_rule_id, scope_key, state, pending_since, firing_since, resolved_at,
			last_value, last_evaluated_at, last_notified_at, labels, last_evaluation_error, consecutive_errors, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, '', 0, now())
		ON CONFLICT (organization_id, alert_rule_id, scope_key) DO UPDATE SET
			state = EXCLUDED.state, pending_since = EXCLUDED.pending_since, firing_since = EXCLUDED.firing_since,
			resolved_at = EXCLUDED.resolved_at, last_value = EXCLUDED.last_value, last_evaluated_at = EXCLUDED.last_evaluated_at,
			last_notified_at = EXCLUDED.last_notified_at, labels = EXCLUDED.labels,
			last_evaluation_error = '', consecutive_errors = 0, updated_at = now()
	`, rule.scope.OrganizationID, rule.id, scope.key, res.Next.State, res.Next.PendingSince, res.Next.FiringSince, res.Next.ResolvedAt,
		value, now, res.Next.LastNotifiedAt, labels)
	return events, err
}

// recordFailureTx counts the failure and, after a few in a row, opens a
// meta-alert: a rule that cannot be evaluated protects nobody (README §7.5).
func (e *MetricEvaluator) recordFailureTx(ctx context.Context, tx pgx.Tx, rule *evalRule, message string, now time.Time) ([]MetricAlertStreamEvent, error) {
	var consecutive int
	if err := tx.QueryRow(ctx, `
		INSERT INTO metric_alert_states (
			organization_id, alert_rule_id, scope_key, state, last_evaluated_at, last_evaluation_error, consecutive_errors, updated_at
		) VALUES ($1, $2, $3, 'normal', $4, $5, 1, now())
		ON CONFLICT (organization_id, alert_rule_id, scope_key) DO UPDATE SET
			last_evaluated_at = EXCLUDED.last_evaluated_at, last_evaluation_error = EXCLUDED.last_evaluation_error,
			consecutive_errors = metric_alert_states.consecutive_errors + 1, updated_at = now()
		RETURNING consecutive_errors
	`, rule.scope.OrganizationID, rule.id, defaultScope, now, message).Scan(&consecutive); err != nil {
		return nil, err
	}
	if consecutive != metaAlertConsecutiveErrorThreshold {
		return nil, nil
	}
	e.metrics.MetaAlertsTriggered.Add(1)
	notice := metaAlertNotice(rule, now)
	id, _, err := e.incidents.Open(ctx, tx, incidents.OpenInput{
		OrganizationID: rule.scope.OrganizationID, ProjectID: rule.scope.ProjectID, EnvironmentID: rule.scope.EnvironmentID,
		SourceType: incidents.SourcePlatform, SourceID: rule.id, DedupKey: metaDedupKey(rule.id),
		Title: notice.Title, Severity: notice.Severity, OccurredAt: now,
	})
	if err != nil {
		return nil, err
	}
	notice.IncidentID = id
	events, err := e.notifier.OpenedTx(ctx, tx, notice)
	return append(events, incidentEvent(notice, "incident.created", incidents.StatusOpen)), err
}

// closeMetaAlertTx runs when the rule works again.
func (e *MetricEvaluator) closeMetaAlertTx(ctx context.Context, tx pgx.Tx, rule *evalRule, states map[string]savedState, now time.Time) ([]MetricAlertStreamEvent, error) {
	failures := states[defaultScope].errors
	if failures == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE metric_alert_states SET consecutive_errors = 0, last_evaluation_error = '', updated_at = now()
		WHERE organization_id = $1 AND alert_rule_id = $2 AND consecutive_errors > 0
	`, rule.scope.OrganizationID, rule.id); err != nil {
		return nil, err
	}
	id, err := e.incidents.Recover(ctx, tx, rule.scope.OrganizationID, metaDedupKey(rule.id), now)
	if err != nil || id == uuid.Nil {
		return nil, err
	}
	notice := metaAlertNotice(rule, now)
	notice.IncidentID = id
	events, err := e.notifier.RecoveredTx(ctx, tx, notice)
	return append(events, incidentEvent(notice, "incident.updated", incidents.StatusResolved)), err
}

func metaAlertNotice(rule *evalRule, now time.Time) IncidentNotice {
	return IncidentNotice{
		Scope: rule.scope, MetricAlertRuleID: &rule.id, Trigger: TriggerPlatform,
		Title: fmt.Sprintf("Alert rule %q cannot be evaluated", rule.name), Severity: incidents.SeverityCritical, OccurredAt: now,
	}
}

func incidentEvent(n IncidentNotice, kind, status string) MetricAlertStreamEvent {
	return MetricAlertStreamEvent{
		OrganizationID: n.Scope.OrganizationID.String(), Type: kind, ResourceID: n.IncidentID.String(),
		ProjectID: n.Scope.ProjectID.String(), EnvironmentID: optionalID(n.Scope.EnvironmentID),
		Severity: n.Severity, Status: status, OccurredAt: n.OccurredAt,
	}
}

// ruleDedupKey identifies the incident of one group. Long keys are hashed: an
// incident key has at most 256 characters and three labels can be longer.
func ruleDedupKey(ruleID uuid.UUID, scopeKey string) string {
	if len(scopeKey) > 128 {
		sum := sha256.Sum256([]byte(scopeKey))
		scopeKey = "sha256:" + hex.EncodeToString(sum[:])
	}
	return ruleDedupPrefix(ruleID) + scopeKey
}

func ruleDedupPrefix(ruleID uuid.UUID) string { return "alert_rule:" + ruleID.String() + ":" }

func metaDedupKey(ruleID uuid.UUID) string { return "meta:alert_engine:" + ruleID.String() }

// scopeTitle tells which group of the rule the incident is about.
func scopeTitle(name string, scope evalScope) string {
	if scope.key == defaultScope {
		return name
	}
	return textutil.Truncate(name+" ("+scope.key+")", maxTitle)
}

// failureText is what the owner of the rule sees. A database error only shows
// its code: the message may name internal tables.
func failureText(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, ErrInvalidInput):
		return textutil.Truncate(err.Error(), 512)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &pg) && pg.Code == "57014":
		return "The query took too long."
	case pg != nil:
		return "The query failed (SQLSTATE " + pg.Code + ")."
	default:
		return "The rule could not be evaluated."
	}
}
