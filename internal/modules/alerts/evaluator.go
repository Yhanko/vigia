package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
)

const (
	metaAlertConsecutiveErrorThreshold = 3
	defaultEvalLockTTL                 = 25 * time.Second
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
// evaluating active metric alert rules with distributed locking, missed
// schedule detection, silence/maintenance suppression, incident integration,
// in-app notifications, SSE publishing, and meta-alerting on engine failures.
type MetricEvaluator struct {
	pool      *pgxpool.Pool
	rdb       *redis.Client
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
	Redis     *redis.Client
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
		rdb:       cfg.Redis,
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

// RunCycle discovers all active metric alert rules via the parameterless
// SECURITY DEFINER helper and evaluates each due rule inside its own
// tenant-scoped WithTenantTx.
func (e *MetricEvaluator) RunCycle(ctx context.Context) (int, error) {
	type ruleRef struct {
		orgID      uuid.UUID
		ruleID     uuid.UUID
		intervalSc int
	}
	rows, err := e.pool.Query(ctx, `SELECT organization_id, rule_id, evaluation_interval_seconds FROM list_active_metric_alert_rules()`)
	if err != nil {
		return 0, fmt.Errorf("list active metric rules: %w", err)
	}
	var refs []ruleRef
	for rows.Next() {
		var r ruleRef
		if sErr := rows.Scan(&r.orgID, &r.ruleID, &r.intervalSc); sErr != nil {
			rows.Close()
			return 0, sErr
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	evaluated := 0
	for _, ref := range refs {
		if ctx.Err() != nil {
			return evaluated, ctx.Err()
		}
		tid, pErr := database.ParseTenantID(ref.orgID.String())
		if pErr != nil {
			continue
		}
		if evalErr := e.EvaluateRule(ctx, tid, ref.ruleID); evalErr != nil {
			e.metrics.EvaluationErrors.Add(1)
			e.logger.Error("metric rule evaluation failed",
				"organization_id", ref.orgID.String(),
				"rule_id", ref.ruleID.String(),
				"error", evalErr,
			)
			continue
		}
		evaluated++
	}
	return evaluated, nil
}

// EvaluateRule evaluates a single metric alert rule under distributed lock
// per (rule_id, scope_key), updating metric_alert_states, opening/recovering
// incidents, creating in-app notifications, enqueuing external notifications,
// and publishing SSE events post-commit.
func (e *MetricEvaluator) EvaluateRule(ctx context.Context, tenantID database.TenantID, ruleID uuid.UUID) error {
	now := e.clk.Now().UTC()
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return err
	}

	// Acquire a distributed rule-level lease in Redis if configured.
	lockRelease, acquired := e.acquireDistributedLock(ctx, ruleID.String(), "rule")
	if !acquired {
		return nil // another evaluator replica owns this cycle
	}
	defer lockRelease()

	var postCommitEvents []MetricAlertStreamEvent

	err = database.WithTenantTx(ctx, e.pool, tenantID, func(tx pgx.Tx) error {
		// Advisory lock fallback in PostgreSQL ensures single evaluator even without Redis.
		var locked bool
		if lErr := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, advisoryLockKey(ruleID.String(), "rule")).Scan(&locked); lErr != nil {
			return lErr
		}
		if !locked {
			return nil
		}

		var (
			projectID      uuid.UUID
			envID          *uuid.UUID
			name           string
			qBytes         []byte
			operator       string
			threshold      float64
			forSec         int
			intervalSec    int
			severity       string
			noDataBehavior string
			repeatMin      int
			enabled        bool
		)
		rErr := tx.QueryRow(ctx, `
			SELECT project_id, environment_id, name, query_definition,
			       operator, threshold_value, for_seconds, evaluation_interval_seconds,
			       severity, no_data_behavior, repeat_interval_minutes, enabled
			FROM metric_alert_rules
			WHERE organization_id = $1 AND id = $2
		`, orgUUID, ruleID).Scan(
			&projectID, &envID, &name, &qBytes,
			&operator, &threshold, &forSec, &intervalSec,
			&severity, &noDataBehavior, &repeatMin, &enabled,
		)
		if errors.Is(rErr, pgx.ErrNoRows) || !enabled {
			return nil
		}
		if rErr != nil {
			return rErr
		}

		var qDef MetricQueryDefinition
		if uErr := json.Unmarshal(qBytes, &qDef); uErr != nil {
			return e.recordEvalErrorTx(ctx, tx, orgUUID, projectID, envID, ruleID, name, "default", fmt.Sprintf("invalid query_definition: %v", uErr), now, &postCommitEvents)
		}
		win, vErr := qDef.Validate()
		if vErr != nil {
			return e.recordEvalErrorTx(ctx, tx, orgUUID, projectID, envID, ruleID, name, "default", vErr.Error(), now, &postCommitEvents)
		}

		samples, qErr := queryMetricRuleValuesTx(ctx, tx, orgUUID, projectID, envID, qDef, now.Add(-win), now)
		if qErr != nil {
			return e.recordEvalErrorTx(ctx, tx, orgUUID, projectID, envID, ruleID, name, "default", qErr.Error(), now, &postCommitEvents)
		}

		// When no samples match, evaluate the default scope with noData=true.
		type scopeEval struct {
			scopeKey string
			labels   map[string]string
			hasData  bool
			value    float64
		}
		scopes := make([]scopeEval, 0, max(1, len(samples)))
		if len(samples) == 0 {
			scopes = append(scopes, scopeEval{scopeKey: "default", labels: cloneLabels(qDef.Filters), hasData: false})
		} else {
			for _, smp := range samples {
				scopes = append(scopes, scopeEval{scopeKey: smp.ScopeKey, labels: smp.Labels, hasData: true, value: smp.Value})
			}
		}

		cfg := EvalRuleConfig{
			ForDuration:    time.Duration(forSec) * time.Second,
			RepeatInterval: time.Duration(repeatMin) * time.Minute,
			NoDataBehavior: noDataBehavior,
		}
		envStr := ""
		if envID != nil {
			envStr = envID.String()
		}

		for _, sc := range scopes {
			scopeRelease, scOK := e.acquireDistributedLock(ctx, ruleID.String(), sc.scopeKey)
			if !scOK {
				continue
			}
			defer scopeRelease()

			var (
				prev       EvalStateSnapshot
				lastEvalAt *time.Time
			)
			stErr := tx.QueryRow(ctx, `
				SELECT state, pending_since, firing_since, resolved_at, last_notified_at, last_evaluated_at
				FROM metric_alert_states
				WHERE organization_id = $1 AND alert_rule_id = $2 AND scope_key = $3
				FOR UPDATE
			`, orgUUID, ruleID, sc.scopeKey).Scan(
				&prev.State, &prev.PendingSince, &prev.FiringSince, &prev.ResolvedAt, &prev.LastNotifiedAt, &lastEvalAt,
			)
			if errors.Is(stErr, pgx.ErrNoRows) {
				prev.State = StateNormal
			} else if stErr != nil {
				return stErr
			}

			// Missed schedule detection (README §7.5).
			if lastEvalAt != nil && now.Sub(lastEvalAt.UTC()) > 2*time.Duration(intervalSec)*time.Second {
				e.metrics.MissedSchedules.Add(1)
				e.logger.Warn("missed alert rule schedule detected",
					"organization_id", orgUUID.String(),
					"rule_id", ruleID.String(),
					"scope_key", sc.scopeKey,
					"gap_seconds", int(now.Sub(lastEvalAt.UTC()).Seconds()),
					"expected_interval_seconds", intervalSec,
				)
			}

			condTrue := sc.hasData && CompareThreshold(sc.value, operator, threshold)
			res := EvaluateTransition(prev, condTrue, !sc.hasData, cfg, now)

			var valPtr *float64
			if sc.hasData {
				v := sc.value
				valPtr = &v
			}
			if _, uErr := tx.Exec(ctx, `
				INSERT INTO metric_alert_states (
					organization_id, alert_rule_id, scope_key, state,
					pending_since, firing_since, resolved_at,
					last_value, last_evaluated_at, last_notified_at,
					last_evaluation_error, consecutive_errors, updated_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, '', 0, now())
				ON CONFLICT (organization_id, alert_rule_id, scope_key)
				DO UPDATE SET
					state                 = EXCLUDED.state,
					pending_since         = EXCLUDED.pending_since,
					firing_since          = EXCLUDED.firing_since,
					resolved_at           = EXCLUDED.resolved_at,
					last_value            = EXCLUDED.last_value,
					last_evaluated_at     = EXCLUDED.last_evaluated_at,
					last_notified_at      = EXCLUDED.last_notified_at,
					last_evaluation_error = '',
					consecutive_errors    = 0,
					updated_at            = now()
			`, orgUUID, ruleID, sc.scopeKey, res.Next.State,
				res.Next.PendingSince, res.Next.FiringSince, res.Next.ResolvedAt,
				valPtr, now, res.Next.LastNotifiedAt); uErr != nil {
				return uErr
			}
			e.metrics.RulesEvaluated.Add(1)

			if res.Transition != TransitionNone {
				postCommitEvents = append(postCommitEvents, MetricAlertStreamEvent{
					OrganizationID: orgUUID.String(),
					Type:           "alert.state_changed",
					ResourceID:     ruleID.String(),
					ProjectID:      projectID.String(),
					EnvironmentID:  envStr,
					Severity:       severity,
					Status:         res.Next.State,
					OccurredAt:     now,
				})
			}

			dedupKey := fmt.Sprintf("alert_rule:%s:%s", ruleID.String(), sc.scopeKey)
			incScope := incidents.Scope{OrganizationID: orgUUID, ProjectID: projectID, EnvironmentID: envID}

			if res.OpenIncident {
				incID, created, oErr := e.incidents.Open(ctx, tx, incidents.OpenInput{
					OrganizationID: orgUUID,
					ProjectID:      projectID,
					EnvironmentID:  envID,
					SourceType:     incidents.SourceAlertRule,
					SourceID:       ruleID,
					DedupKey:       dedupKey,
					Title:          name,
					Severity:       severity,
					OccurredAt:     now,
				})
				if oErr != nil {
					return oErr
				}
				evType := "incident.updated"
				if created {
					evType = "incident.created"
				}
				postCommitEvents = append(postCommitEvents, MetricAlertStreamEvent{
					OrganizationID: orgUUID.String(),
					Type:           evType,
					ResourceID:     incID.String(),
					ProjectID:      projectID.String(),
					EnvironmentID:  envStr,
					Severity:       severity,
					Status:         incidents.StatusOpen,
					OccurredAt:     now,
				})

				if res.ShouldNotify {
					inMaint, mErr := e.incidents.InMaintenance(ctx, tx, incScope, now)
					if mErr != nil {
						return mErr
					}
					silenced := false
					if !inMaint {
						silenced, mErr = e.incidents.IsSilenced(ctx, tx, incScope, &ruleID, sc.labels, now)
						if mErr != nil {
							return mErr
						}
					}
					if inMaint {
						_ = e.incidents.RecordNotificationEvent(ctx, tx, orgUUID, incID, incidents.EventNotificationSuppressed, "all", "Suppressed by active maintenance window.")
					} else if silenced {
						_ = e.incidents.RecordNotificationEvent(ctx, tx, orgUUID, incID, incidents.EventNotificationSuppressed, "all", "Suppressed by active silence.")
					} else {
						events, nErr := e.notifier.NotifyTx(ctx, tx, IncidentNotice{
							Scope:             incScope,
							IncidentID:        incID,
							MetricAlertRuleID: &ruleID,
							Trigger:           TriggerMetric,
							Title:             name,
							Severity:          severity,
							OccurredAt:        now,
						})
						if nErr != nil {
							return nErr
						}
						postCommitEvents = append(postCommitEvents, events...)
					}
				}
			}

			if res.RecoverIncident {
				if rErr := e.incidents.Recover(ctx, tx, orgUUID, dedupKey, now); rErr != nil {
					return rErr
				}
				postCommitEvents = append(postCommitEvents, MetricAlertStreamEvent{
					OrganizationID: orgUUID.String(),
					Type:           "incident.updated",
					ResourceID:     ruleID.String(),
					ProjectID:      projectID.String(),
					EnvironmentID:  envStr,
					Severity:       severity,
					Status:         incidents.StatusResolved,
					OccurredAt:     now,
				})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Best-effort post-commit SSE fan-out (ADR-011 §3.3).
	if e.publisher != nil {
		for _, ev := range postCommitEvents {
			e.publisher.PublishStreamEvent(ctx, ev)
		}
	}
	return nil
}

func (e *MetricEvaluator) recordEvalErrorTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, projectID uuid.UUID,
	envID *uuid.UUID,
	ruleID uuid.UUID,
	ruleName, scopeKey, errMsg string,
	now time.Time,
	events *[]MetricAlertStreamEvent,
) error {
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	var consecutive int
	err := tx.QueryRow(ctx, `
		INSERT INTO metric_alert_states (
			organization_id, alert_rule_id, scope_key, state,
			last_evaluated_at, last_evaluation_error, consecutive_errors, updated_at
		) VALUES ($1, $2, $3, 'normal', $4, $5, 1, now())
		ON CONFLICT (organization_id, alert_rule_id, scope_key)
		DO UPDATE SET
			last_evaluated_at     = EXCLUDED.last_evaluated_at,
			last_evaluation_error = EXCLUDED.last_evaluation_error,
			consecutive_errors    = metric_alert_states.consecutive_errors + 1,
			updated_at            = now()
		RETURNING consecutive_errors
	`, orgID, ruleID, scopeKey, now, errMsg).Scan(&consecutive)
	if err != nil {
		return err
	}

	// Meta-alert on repeated alert engine failures (README §7.5, TASKS Fase 4).
	if consecutive >= metaAlertConsecutiveErrorThreshold {
		e.metrics.MetaAlertsTriggered.Add(1)
		incID, created, oErr := e.incidents.Open(ctx, tx, incidents.OpenInput{
			OrganizationID: orgID,
			ProjectID:      projectID,
			EnvironmentID:  envID,
			SourceType:     incidents.SourcePlatform,
			SourceID:       ruleID,
			DedupKey:       fmt.Sprintf("meta:alert_engine:%s", ruleID.String()),
			Title:          fmt.Sprintf("Alert engine evaluation failing for rule %q (%d consecutive errors)", ruleName, consecutive),
			Severity:       incidents.SeverityCritical,
			OccurredAt:     now,
		})
		if oErr == nil && created {
			*events = append(*events, MetricAlertStreamEvent{
				OrganizationID: orgID.String(),
				Type:           "incident.created",
				ResourceID:     incID.String(),
				ProjectID:      projectID.String(),
				Severity:       incidents.SeverityCritical,
				Status:         incidents.StatusOpen,
				OccurredAt:     now,
			})
		}
	}
	return nil
}

func (e *MetricEvaluator) acquireDistributedLock(ctx context.Context, ruleID, scopeKey string) (func(), bool) {
	if e.rdb == nil {
		return func() {}, true
	}
	key := "lock:alert-eval:" + ruleID + ":" + scopeKey
	token, err := uuid.NewV7()
	if err != nil {
		return func() {}, true
	}
	ok, err := e.rdb.SetNX(ctx, key, token.String(), defaultEvalLockTTL).Result()
	if err != nil {
		// Fall back to PostgreSQL advisory lock when Redis is briefly unavailable.
		return func() {}, true
	}
	if !ok {
		return func() {}, false
	}
	return func() {
		relCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// Release only if we still hold the token.
		_ = redis.NewScript(`if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`).
			Run(relCtx, e.rdb, []string{key}, token.String()).Err()
	}, true
}

func advisoryLockKey(ruleID, scopeKey string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("vigia:alert-eval:"))
	_, _ = h.Write([]byte(ruleID))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(scopeKey))
	return int64(h.Sum64() & 0x7fffffffffffffff)
}
