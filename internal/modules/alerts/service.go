package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Named business defaults from docs/decisions/business-defaults.md §4 & §4.1.
const (
	DefaultCooldownMinutes                = 15
	MinCooldownMinutes                    = 5
	MaxCooldownMinutes                    = 1440
	DefaultDigestMinutes                  = 15
	MinDigestMinutes                      = 1
	MaxDigestMinutes                      = 1440
	DefaultWindowMinutes                  = 5
	MinWindowMinutes                      = 1
	MaxWindowMinutes                      = 60
	MaxRuleTags                           = 5
	MaxNotificationsPerDestinationPerHour = 10
	MaxTestDispatchesPerRulePerHour       = 5
	SpikeRuleStatementTimeout             = "2s"

	RuleTypeNewIssue   = "new_issue"
	RuleTypeRegression = "regression"
	RuleTypeSpike      = "spike"

	SpikeScopeProject = "project"
	SpikeScopeIssue   = "issue"

	TargetKindOrgOwnersEmail = "org_owners_email"
	TargetKindPolicy         = "policy"
	// TargetKindTeam notifies the active, verified members of a team, resolved
	// at send time; if the team was deleted the rule falls back to the owners
	// so the alert is never lost (CTO #72).
	TargetKindTeam = "team"

	SuppressionCooldown    = "cooldown"
	SuppressionRateLimited = "rate_limited"
	SuppressionIgnored     = "ignored"
	SuppressionNoRecipient = "no_recipient"
	SuppressionSilenced    = "silenced"
	SuppressionMaintenance = "maintenance"
)

// Authorizer checks tenant RBAC permissions inside WithTenantTx.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// RuleLimiter tells, inside the transaction that inserts a rule, whether the
// project already has every alert rule its plan allows.
type RuleLimiter interface {
	AlertRuleLimitReachedTx(ctx context.Context, tx pgx.Tx, orgUUID, projectUUID pgtype.UUID) (bool, error)
}

// AlertRule is the domain representation of an error alert rule.
type AlertRule struct {
	ID                   string
	OrganizationID       string
	ProjectID            string
	Name                 string
	RuleType             string
	SpikeScope           string
	Environment          *string
	MinLevel             string
	Tags                 map[string]string
	Threshold            int32
	WindowMinutes        int32
	CooldownMinutes      int32
	DigestMinutes        int32
	TargetKind           string
	NotificationPolicyID *string
	TeamID               *string
	Enabled              bool
	CreatedBy            *string
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// CreateRuleInput holds validated fields for creating an alert rule.
type CreateRuleInput struct {
	ProjectID       string
	Name            string
	RuleType        string
	SpikeScope      string
	Environment     *string
	MinLevel        string
	Tags            map[string]string
	Threshold       int32
	WindowMinutes   int32
	CooldownMinutes int32
	DigestMinutes   int32
	Enabled         *bool
	// TeamID, when set, targets the team instead of the organization owners.
	TeamID *string
}

// UpdateRuleInput holds fields for patching an existing alert rule.
type UpdateRuleInput struct {
	Name            *string
	Environment     *string
	ClearEnv        bool
	MinLevel        *string
	Tags            map[string]string
	HasTags         bool
	Threshold       *int32
	WindowMinutes   *int32
	CooldownMinutes *int32
	DigestMinutes   *int32
	Enabled         *bool
	// TeamID switches the target to a team; ClearTeam switches back to the owners.
	TeamID    *string
	ClearTeam bool
}

// IssueEventEvalInput carries the facts of a newly persisted error issue event
// evaluated synchronously inside the same WithTenantTx as ProcessErrorEvent.
type IssueEventEvalInput struct {
	OrganizationID pgtype.UUID
	ProjectID      pgtype.UUID
	IssueID        pgtype.UUID
	IssueTitle     string
	IssueStatus    string
	Environment    string
	Level          string
	Tags           map[string]string
	IsNew          bool
	Regressed      bool
	EventCount     int64
	OccurredAt     time.Time
}

// EvalSummary counts notifications queued and suppressed during an evaluation.
type EvalSummary struct {
	Queued     int
	Suppressed int
}

// Service implements error alert rules CRUD, transactional new_issue/regression
// evaluation, periodic spike & digest evaluation, and anti-noise controls (TASKS 2.5).
type Service struct {
	pool     *pgxpool.Pool
	q        *sqlcgen.Queries
	authz    Authorizer
	limiter  RuleLimiter
	enqueuer TxEnqueuer
	clk      clock.Clock
	logger   *slog.Logger
}

// ServiceConfig holds explicit dependencies for the alerts Service.
type ServiceConfig struct {
	Pool       *pgxpool.Pool
	Authorizer Authorizer
	// Limiter enforces the plan limit; required wherever rules can be created.
	Limiter  RuleLimiter
	Enqueuer TxEnqueuer
	Clock    clock.Clock
	Logger   *slog.Logger
}

// NewService constructs an alerts Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("alerts: pgx pool is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		pool:     cfg.Pool,
		q:        sqlcgen.New(cfg.Pool),
		authz:    cfg.Authorizer,
		limiter:  cfg.Limiter,
		enqueuer: cfg.Enqueuer,
		clk:      clk,
		logger:   logger,
	}, nil
}

// LevelRank maps Sentry severity levels to an ordered integer for min_level filtering.
func LevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return 1
	case "info":
		return 2
	case "warning":
		return 3
	case "error":
		return 4
	case "fatal":
		return 5
	default:
		return 0
	}
}

// LevelsAtOrAbove returns all valid Sentry levels >= minLevel for SQL ANY() filters.
func LevelsAtOrAbove(minLevel string) []string {
	minRank := LevelRank(minLevel)
	if minRank == 0 {
		minRank = LevelRank("error")
	}
	all := []string{"debug", "info", "warning", "error", "fatal"}
	out := make([]string, 0, len(all))
	for _, lvl := range all {
		if LevelRank(lvl) >= minRank {
			out = append(out, lvl)
		}
	}
	return out
}

// MatchesEvent returns true when environment, min_level, and all rule tag
// equality pairs match the event.
func MatchesEvent(rule AlertRule, environment, level string, eventTags map[string]string) bool {
	if rule.Environment != nil && strings.TrimSpace(*rule.Environment) != "" {
		if !strings.EqualFold(strings.TrimSpace(*rule.Environment), strings.TrimSpace(environment)) {
			return false
		}
	}
	if LevelRank(level) < LevelRank(rule.MinLevel) {
		return false
	}
	for k, want := range rule.Tags {
		got, ok := eventTags[k]
		if !ok || got != want {
			return false
		}
	}
	return true
}

// CreateDefaultProjectRuleTx creates the default alert rule
// ("Novo issue em produção" -> email to active verified org owners)
// inside the caller's WithTenantTx when a project is created (TASKS 2.5, business-defaults.md §4.1).
func (s *Service) CreateDefaultProjectRuleTx(ctx context.Context, tx pgx.Tx, orgUUID, projectUUID, createdByUUID pgtype.UUID) error {
	now := s.clk.Now().UTC()
	prodEnv := "production"
	_, err := s.q.WithTx(tx).CreateAlertRule(ctx, sqlcgen.CreateAlertRuleParams{
		ID:              newPgUUID(),
		OrganizationID:  orgUUID,
		ProjectID:       projectUUID,
		Btrim:           "Novo issue em produção",
		RuleType:        RuleTypeNewIssue,
		SpikeScope:      SpikeScopeProject,
		Environment:     &prodEnv,
		MinLevel:        "error",
		Tags:            []byte("{}"),
		Threshold:       1,
		WindowMinutes:   DefaultWindowMinutes,
		CooldownMinutes: DefaultCooldownMinutes,
		DigestMinutes:   DefaultDigestMinutes,
		TargetKind:      TargetKindOrgOwnersEmail,
		Enabled:         true,
		CreatedBy:       createdByUUID,
		CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
	})
	return err
}

// EvaluateIssueEventTx evaluates all enabled new_issue and regression alert
// rules for a project inside the SAME WithTenantTx as ProcessErrorEvent /
// ProcessErrorEventBatch (ADR-004 §3.3).
func (s *Service) EvaluateIssueEventTx(ctx context.Context, tx pgx.Tx, ev IssueEventEvalInput) (EvalSummary, error) {
	if !ev.IsNew && !ev.Regressed {
		return EvalSummary{}, nil
	}
	qtx := s.q.WithTx(tx)
	rules, err := qtx.ListEnabledProjectEventRules(ctx, sqlcgen.ListEnabledProjectEventRulesParams{
		OrganizationID: ev.OrganizationID,
		ProjectID:      ev.ProjectID,
	})
	if err != nil {
		return EvalSummary{}, fmt.Errorf("list enabled project event rules: %w", err)
	}
	if len(rules) == 0 {
		return EvalSummary{}, nil
	}

	now := s.clk.Now().UTC()
	var sum EvalSummary
	scopeKey := "issue:" + ev.IssueID.String()
	evCount := ev.EventCount
	if evCount <= 0 {
		evCount = 1
	}

	for _, rRow := range rules {
		rule := mapAlertRule(rRow)
		if rule.RuleType == RuleTypeNewIssue && !ev.IsNew {
			continue
		}
		if rule.RuleType == RuleTypeRegression && !ev.Regressed {
			continue
		}
		if !MatchesEvent(rule, ev.Environment, ev.Level, ev.Tags) {
			continue
		}

		// Ignored issues NEVER notify, and suppression is explicitly recorded (CTO decision).
		if ev.IssueStatus == "ignored" {
			if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, ev.IssueID, rule.RuleType, "rule:"+rule.ID, "suppressed", SuppressionIgnored, evCount, map[string]any{
				"issue_title": ev.IssueTitle,
				"environment": ev.Environment,
				"level":       ev.Level,
			}, now); dErr != nil {
				return sum, dErr
			}
			sum.Suppressed++
			continue
		}

		sub, dErr := s.evaluateAndDispatchScopeTx(ctx, tx, qtx, rRow, scopeKey, ev.IssueID, ev.IssueTitle, rule.RuleType, ev.Environment, ev.Level, evCount, now, false)
		if dErr != nil {
			return sum, dErr
		}
		sum.Queued += sub.Queued
		sum.Suppressed += sub.Suppressed
	}
	return sum, nil
}

// evaluateAndDispatchScopeTx enforces cooldown, recipient resolution, 10/h
// per-destination rate limit, digest accumulation, dispatch recording, and
// transactional River InsertTx enqueueing.
func (s *Service) evaluateAndDispatchScopeTx(
	ctx context.Context,
	tx pgx.Tx,
	qtx *sqlcgen.Queries,
	rRow sqlcgen.AlertRule,
	scopeKey string,
	issueUUID pgtype.UUID,
	issueTitle string,
	triggerType string,
	environment string,
	level string,
	eventCount int64,
	now time.Time,
	bypassCooldown bool,
) (EvalSummary, error) {
	var sum EvalSummary

	// 0. Honor active maintenance windows and silences (Phase 4 applies to Phase 2 error alerts too).
	if !bypassCooldown {
		if reason, mErr := checkSilenceOrMaintenanceTx(ctx, tx, rRow.OrganizationID, rRow.ProjectID, rRow.ID, now); mErr != nil {
			return sum, mErr
		} else if reason != "" {
			if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, issueUUID, triggerType, "rule:"+rRow.ID.String(), "suppressed", reason, eventCount, map[string]any{
				"issue_title": issueTitle,
				"environment": environment,
				"level":       level,
				"scope_key":   scopeKey,
			}, now); dErr != nil {
				return sum, dErr
			}
			sum.Suppressed++
			return sum, nil
		}
	}

	// 1. Lock and inspect per-(rule, scope) state for cooldown/digest.
	var state sqlcgen.AlertRuleState
	var hasState bool
	if !bypassCooldown {
		st, sErr := qtx.GetAlertRuleStateForUpdate(ctx, sqlcgen.GetAlertRuleStateForUpdateParams{
			OrganizationID: rRow.OrganizationID,
			AlertRuleID:    rRow.ID,
			ScopeKey:       scopeKey,
		})
		if sErr != nil && !errors.Is(sErr, pgx.ErrNoRows) {
			return sum, fmt.Errorf("lock alert rule state: %w", sErr)
		}
		if sErr == nil {
			state = st
			hasState = true
		}

		if hasState && state.CooldownUntil.Valid && now.Before(state.CooldownUntil.Time) {
			// Suppressed by cooldown -> accumulate into digest window & record dispatch.
			digestEnds := state.DigestWindowEndsAt
			if !digestEnds.Valid {
				digestEnds = pgtype.Timestamptz{
					Time:  now.Add(time.Duration(rRow.DigestMinutes) * time.Minute),
					Valid: true,
				}
			}
			if _, uErr := qtx.UpsertAlertRuleState(ctx, sqlcgen.UpsertAlertRuleStateParams{
				OrganizationID:     rRow.OrganizationID,
				AlertRuleID:        rRow.ID,
				ScopeKey:           scopeKey,
				LastNotifiedAt:     state.LastNotifiedAt,
				CooldownUntil:      state.CooldownUntil,
				DigestPendingCount: state.DigestPendingCount + eventCount,
				DigestWindowEndsAt: digestEnds,
				LastEvaluatedAt:    pgtype.Timestamptz{Time: now, Valid: true},
			}); uErr != nil {
				return sum, fmt.Errorf("update cooldown digest state: %w", uErr)
			}
			if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, issueUUID, triggerType, "rule:"+rRow.ID.String(), "suppressed", SuppressionCooldown, eventCount, map[string]any{
				"issue_title": issueTitle,
				"environment": environment,
				"level":       level,
				"scope_key":   scopeKey,
			}, now); dErr != nil {
				return sum, dErr
			}
			sum.Suppressed++
			return sum, nil
		}
	}

	// 2. Resolve recipients dynamically at send time (business-defaults.md §4.1).
	owners, oErr := s.resolveRecipientsTx(ctx, qtx, rRow)
	if oErr != nil {
		return sum, oErr
	}
	if len(owners) == 0 {
		if !bypassCooldown {
			_, _ = qtx.UpsertAlertRuleState(ctx, sqlcgen.UpsertAlertRuleStateParams{
				OrganizationID:     rRow.OrganizationID,
				AlertRuleID:        rRow.ID,
				ScopeKey:           scopeKey,
				LastNotifiedAt:     state.LastNotifiedAt,
				CooldownUntil:      state.CooldownUntil,
				DigestPendingCount: state.DigestPendingCount,
				DigestWindowEndsAt: state.DigestWindowEndsAt,
				LastEvaluatedAt:    pgtype.Timestamptz{Time: now, Valid: true},
			})
		}
		if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, issueUUID, triggerType, "rule:"+rRow.ID.String(), "suppressed", SuppressionNoRecipient, eventCount, map[string]any{
			"issue_title": issueTitle,
			"environment": environment,
			"level":       level,
		}, now); dErr != nil {
			return sum, dErr
		}
		sum.Suppressed++
		return sum, nil
	}

	// 3. Enforce per-destination hourly rate limit (10/h) and enqueue River jobs inside tx.
	hourAgo := pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true}
	rateLimitedAny := false
	for _, owner := range owners {
		destKeys, kErr := recipientDestinationKeysTx(ctx, qtx, rRow.OrganizationID, owner)
		if kErr != nil {
			return sum, kErr
		}
		for _, destKey := range destKeys {
			if triggerType != "test" {
				cnt, cErr := qtx.CountQueuedDispatchesForDestinationSince(ctx, sqlcgen.CountQueuedDispatchesForDestinationSinceParams{
					OrganizationID: rRow.OrganizationID,
					DestinationKey: destKey,
					Since:          hourAgo,
				})
				if cErr != nil {
					return sum, fmt.Errorf("count destination hourly dispatches: %w", cErr)
				}
				if cnt >= MaxNotificationsPerDestinationPerHour {
					rateLimitedAny = true
					if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, issueUUID, triggerType, destKey, "suppressed", SuppressionRateLimited, eventCount, map[string]any{
						"issue_title": issueTitle,
						"environment": environment,
						"level":       level,
					}, now); dErr != nil {
						return sum, dErr
					}
					sum.Suppressed++
					continue
				}
			}

			dispatchRow, dErr := s.recordDispatchTx(ctx, qtx, rRow, issueUUID, triggerType, destKey, "queued", "", eventCount, map[string]any{
				"issue_title": issueTitle,
				"environment": environment,
				"level":       level,
			}, now)
			if dErr != nil {
				return sum, dErr
			}

			if s.enqueuer != nil {
				var issIDStr, polIDStr string
				if issueUUID.Valid {
					issIDStr = issueUUID.String()
				}
				if rRow.NotificationPolicyID.Valid {
					polIDStr = rRow.NotificationPolicyID.String()
				}
				if eErr := s.enqueuer.InsertNotificationTx(ctx, tx, AlertNotificationArgs{
					DispatchID:           dispatchRow.ID.String(),
					OrganizationID:       rRow.OrganizationID.String(),
					ProjectID:            rRow.ProjectID.String(),
					AlertRuleID:          rRow.ID.String(),
					AlertRuleName:        rRow.Name,
					IssueID:              issIDStr,
					IssueTitle:           issueTitle,
					TriggerType:          triggerType,
					Environment:          environment,
					Level:                level,
					EventCount:           eventCount,
					TargetKind:           rRow.TargetKind,
					NotificationPolicyID: polIDStr,
					RecipientUserID:      owner.ID.String(),
					DestinationKey:       destKey,
					TriggeredAt:          now,
				}); eErr != nil {
					return sum, fmt.Errorf("enqueue alert notification tx: %w", eErr)
				}
			}
			sum.Queued++
		}
	}

	// 4. Update rule state (cooldown or digest accumulation for rate-limited sends).
	if !bypassCooldown {
		lastNotified := state.LastNotifiedAt
		cooldownUntil := state.CooldownUntil
		digestPending := state.DigestPendingCount
		digestEnds := state.DigestWindowEndsAt

		if sum.Queued > 0 {
			lastNotified = pgtype.Timestamptz{Time: now, Valid: true}
			cooldownUntil = pgtype.Timestamptz{Time: now.Add(time.Duration(rRow.CooldownMinutes) * time.Minute), Valid: true}
			if triggerType == "digest" {
				digestPending = 0
				digestEnds = pgtype.Timestamptz{}
			}
		} else if rateLimitedAny {
			digestPending += eventCount
			if !digestEnds.Valid {
				digestEnds = pgtype.Timestamptz{Time: now.Add(time.Duration(rRow.DigestMinutes) * time.Minute), Valid: true}
			}
		}

		if _, uErr := qtx.UpsertAlertRuleState(ctx, sqlcgen.UpsertAlertRuleStateParams{
			OrganizationID:     rRow.OrganizationID,
			AlertRuleID:        rRow.ID,
			ScopeKey:           scopeKey,
			LastNotifiedAt:     lastNotified,
			CooldownUntil:      cooldownUntil,
			DigestPendingCount: digestPending,
			DigestWindowEndsAt: digestEnds,
			LastEvaluatedAt:    pgtype.Timestamptz{Time: now, Valid: true},
		}); uErr != nil {
			return sum, fmt.Errorf("upsert alert rule state: %w", uErr)
		}
	}

	return sum, nil
}

// recipientDestinationKeysTx lists where one recipient receives an alert: the
// account email first, then every active destination the user registered
// (Telegram, verified WhatsApp, extra emails), each as its own job and with
// its own 10/h limit (TASKS 2.6 "destinos por utilizador", 2.9 E2E). The
// dispatcher re-checks the destination status and the user's subscription
// (quiet hours, unsubscribed) at send time.
func recipientDestinationKeysTx(ctx context.Context, qtx *sqlcgen.Queries, orgID pgtype.UUID, r recipient) ([]string, error) {
	keys := []string{"user:" + r.ID.String() + ":email"}
	dests, err := qtx.ListActiveDestinationsForUser(ctx, sqlcgen.ListActiveDestinationsForUserParams{
		OrganizationID: orgID,
		OwnerUserID:    r.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("list recipient destinations: %w", err)
	}
	for _, d := range dests {
		keys = append(keys, "dest:"+d.ID.String()+":"+d.Channel)
	}
	return keys, nil
}

// recipient is a user resolved at send time to receive an alert.
type recipient struct {
	ID    pgtype.UUID
	Email string
}

// resolveRecipientsTx returns who receives a rule's alert, resolved when the
// alert fires (business-defaults.md §4.1). Team rules notify the team's
// active, verified members; a team rule whose team was deleted falls back to
// the organization owners, so the alert is never silently dropped (CTO #72).
func (s *Service) resolveRecipientsTx(ctx context.Context, qtx *sqlcgen.Queries, rRow sqlcgen.AlertRule) ([]recipient, error) {
	if rRow.TargetKind == TargetKindTeam && rRow.TeamID.Valid {
		members, err := qtx.ListActiveVerifiedTeamMembers(ctx, sqlcgen.ListActiveVerifiedTeamMembersParams{
			OrganizationID: rRow.OrganizationID,
			TeamID:         rRow.TeamID,
		})
		if err != nil {
			return nil, fmt.Errorf("list active verified team members: %w", err)
		}
		out := make([]recipient, 0, len(members))
		for _, m := range members {
			out = append(out, recipient{ID: m.ID, Email: m.Email})
		}
		return out, nil
	}
	if rRow.TargetKind == TargetKindTeam {
		s.logger.Warn("alert rule targets a deleted team; falling back to organization owners", "rule_id", rRow.ID.String())
	}
	owners, err := qtx.ListActiveVerifiedOrgOwners(ctx, rRow.OrganizationID)
	if err != nil {
		return nil, fmt.Errorf("list active verified org owners: %w", err)
	}
	out := make([]recipient, 0, len(owners))
	for _, o := range owners {
		out = append(out, recipient{ID: o.ID, Email: o.Email})
	}
	return out, nil
}

// ensureTeamInOrg makes sure the team exists in the tenant (404 otherwise, so a
// team of another organization is indistinguishable from a missing one).
func ensureTeamInOrg(ctx context.Context, qtx *sqlcgen.Queries, orgUUID, teamUUID pgtype.UUID) error {
	if _, err := qtx.GetTeamInOrg(ctx, sqlcgen.GetTeamInOrgParams{OrganizationID: orgUUID, ID: teamUUID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

func (s *Service) recordDispatchTx(
	ctx context.Context,
	qtx *sqlcgen.Queries,
	rRow sqlcgen.AlertRule,
	issueUUID pgtype.UUID,
	triggerType string,
	destKey string,
	status string,
	reason string,
	eventCount int64,
	payload map[string]any,
	now time.Time,
) (sqlcgen.AlertDispatch, error) {
	var reasonPtr *string
	if reason != "" {
		r := reason
		reasonPtr = &r
	}
	payloadJSON, _ := json.Marshal(payload)
	if len(payloadJSON) == 0 {
		payloadJSON = []byte("{}")
	}
	row, err := qtx.InsertAlertDispatch(ctx, sqlcgen.InsertAlertDispatchParams{
		ID:                newPgUUID(),
		OrganizationID:    rRow.OrganizationID,
		ProjectID:         rRow.ProjectID,
		AlertRuleID:       rRow.ID,
		IssueID:           issueUUID,
		TriggerType:       triggerType,
		DestinationKey:    destKey,
		Status:            status,
		SuppressionReason: reasonPtr,
		EventCount:        eventCount,
		Payload:           payloadJSON,
		CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return sqlcgen.AlertDispatch{}, fmt.Errorf("insert alert dispatch: %w", err)
	}
	return row, nil
}

// ListProjectRules lists all alert rules for a project.
func (s *Service) ListProjectRules(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID string) ([]AlertRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := parseUUID(projectID)
	if err != nil {
		return nil, ErrInvalidInput
	}

	var rows []sqlcgen.AlertRule
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var qErr error
		rows, qErr = s.q.WithTx(tx).ListProjectAlertRules(ctx, sqlcgen.ListProjectAlertRulesParams{
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
		})
		return qErr
	})
	if err != nil {
		return nil, err
	}
	out := make([]AlertRule, 0, len(rows))
	for _, r := range rows {
		out = append(out, mapAlertRule(r))
	}
	return out, nil
}

// GetRule returns a single alert rule by ID (404 cross-tenant).
func (s *Service) GetRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string) (AlertRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return AlertRule{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}
	rUUID, err := parseUUID(ruleID)
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}

	var row sqlcgen.AlertRule
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var qErr error
		row, qErr = s.q.WithTx(tx).GetAlertRuleByID(ctx, sqlcgen.GetAlertRuleByIDParams{
			OrganizationID: orgUUID,
			ID:             rUUID,
		})
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return qErr
	})
	if err != nil {
		return AlertRule{}, err
	}
	return mapAlertRule(row), nil
}

// CreateRule validates input and creates a new alert rule with an audit log entry.
func (s *Service) CreateRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, in CreateRuleInput) (AlertRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return AlertRule{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}
	projUUID, err := parseUUID(in.ProjectID)
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}
	actorUUID, err := parseUUID(actor.UserID)
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 120 {
		return AlertRule{}, fmt.Errorf("%w: name must be 1..120 characters", ErrInvalidInput)
	}
	switch in.RuleType {
	case RuleTypeNewIssue, RuleTypeRegression, RuleTypeSpike:
	default:
		return AlertRule{}, fmt.Errorf("%w: invalid rule_type", ErrInvalidInput)
	}
	spikeScope := in.SpikeScope
	if spikeScope == "" {
		spikeScope = SpikeScopeProject
	}
	if spikeScope != SpikeScopeProject && spikeScope != SpikeScopeIssue {
		return AlertRule{}, fmt.Errorf("%w: invalid spike_scope", ErrInvalidInput)
	}
	minLevel := strings.ToLower(strings.TrimSpace(in.MinLevel))
	if minLevel == "" {
		minLevel = "error"
	}
	if LevelRank(minLevel) == 0 {
		return AlertRule{}, fmt.Errorf("%w: invalid min_level", ErrInvalidInput)
	}
	tagsJSON, err := sanitizeRuleTags(in.Tags)
	if err != nil {
		return AlertRule{}, err
	}
	threshold := in.Threshold
	if threshold == 0 {
		threshold = 1
	}
	if threshold < 1 {
		return AlertRule{}, fmt.Errorf("%w: threshold must be >= 1", ErrInvalidInput)
	}
	windowMins := in.WindowMinutes
	if windowMins == 0 {
		windowMins = DefaultWindowMinutes
	}
	if windowMins < MinWindowMinutes || windowMins > MaxWindowMinutes {
		return AlertRule{}, fmt.Errorf("%w: window_minutes must be %d..%d", ErrInvalidInput, MinWindowMinutes, MaxWindowMinutes)
	}
	cooldownMins := in.CooldownMinutes
	if cooldownMins == 0 {
		cooldownMins = DefaultCooldownMinutes
	}
	if cooldownMins < MinCooldownMinutes || cooldownMins > MaxCooldownMinutes {
		return AlertRule{}, fmt.Errorf("%w: cooldown_minutes must be %d..%d", ErrInvalidInput, MinCooldownMinutes, MaxCooldownMinutes)
	}
	digestMins := in.DigestMinutes
	if digestMins == 0 {
		digestMins = DefaultDigestMinutes
	}
	if digestMins < MinDigestMinutes || digestMins > MaxDigestMinutes {
		return AlertRule{}, fmt.Errorf("%w: digest_minutes must be %d..%d", ErrInvalidInput, MinDigestMinutes, MaxDigestMinutes)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var envPtr *string
	if in.Environment != nil && strings.TrimSpace(*in.Environment) != "" {
		e := strings.TrimSpace(*in.Environment)
		envPtr = &e
	}

	targetKind := TargetKindOrgOwnersEmail
	var teamUUID pgtype.UUID
	if in.TeamID != nil && strings.TrimSpace(*in.TeamID) != "" {
		if teamUUID, err = parseUUID(strings.TrimSpace(*in.TeamID)); err != nil {
			return AlertRule{}, fmt.Errorf("%w: invalid team_id", ErrInvalidInput)
		}
		targetKind = TargetKindTeam
	}

	now := s.clk.Now().UTC()
	var row sqlcgen.AlertRule
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if teamUUID.Valid {
			if tErr := ensureTeamInOrg(ctx, qtx, orgUUID, teamUUID); tErr != nil {
				return tErr
			}
		}
		// Verify project belongs to this tenant (404 cross-tenant).
		if _, pErr := qtx.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{
			OrganizationID: orgUUID,
			ID:             projUUID,
		}); pErr != nil {
			if errors.Is(pErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return pErr
		}
		if s.limiter != nil {
			reached, lErr := s.limiter.AlertRuleLimitReachedTx(ctx, tx, orgUUID, projUUID)
			if lErr != nil {
				return lErr
			}
			if reached {
				return ErrQuotaExceeded
			}
		}
		var cErr error
		row, cErr = qtx.CreateAlertRule(ctx, sqlcgen.CreateAlertRuleParams{
			ID:              newPgUUID(),
			OrganizationID:  orgUUID,
			ProjectID:       projUUID,
			Btrim:           name,
			RuleType:        in.RuleType,
			SpikeScope:      spikeScope,
			Environment:     envPtr,
			MinLevel:        minLevel,
			Tags:            tagsJSON,
			Threshold:       threshold,
			WindowMinutes:   windowMins,
			CooldownMinutes: cooldownMins,
			DigestMinutes:   digestMins,
			TargetKind:      targetKind,
			TeamID:          teamUUID,
			Enabled:         enabled,
			CreatedBy:       actorUUID,
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		if cErr != nil {
			return cErr
		}
		return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.created", row.ID.String(), map[string]any{
			"project_id": projUUID.String(),
			"rule_type":  in.RuleType,
			"name":       name,
		})
	})
	if err != nil {
		return AlertRule{}, err
	}
	return mapAlertRule(row), nil
}

// UpdateRule patches an existing alert rule inside WithTenantTx and records an audit log entry.
func (s *Service) UpdateRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string, in UpdateRuleInput) (AlertRule, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return AlertRule{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}
	rUUID, err := parseUUID(ruleID)
	if err != nil {
		return AlertRule{}, ErrInvalidInput
	}

	now := s.clk.Now().UTC()
	var updated sqlcgen.AlertRule
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		cur, gErr := qtx.GetAlertRuleByID(ctx, sqlcgen.GetAlertRuleByIDParams{
			OrganizationID: orgUUID,
			ID:             rUUID,
		})
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return gErr
		}

		name := cur.Name
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
			if name == "" || len(name) > 120 {
				return fmt.Errorf("%w: name must be 1..120 characters", ErrInvalidInput)
			}
		}
		envPtr := cur.Environment
		if in.ClearEnv {
			envPtr = nil
		} else if in.Environment != nil {
			e := strings.TrimSpace(*in.Environment)
			if e == "" {
				envPtr = nil
			} else {
				envPtr = &e
			}
		}
		minLevel := cur.MinLevel
		if in.MinLevel != nil {
			ml := strings.ToLower(strings.TrimSpace(*in.MinLevel))
			if LevelRank(ml) == 0 {
				return fmt.Errorf("%w: invalid min_level", ErrInvalidInput)
			}
			minLevel = ml
		}
		tagsJSON := cur.Tags
		if in.HasTags {
			var tErr error
			tagsJSON, tErr = sanitizeRuleTags(in.Tags)
			if tErr != nil {
				return tErr
			}
		}
		threshold := cur.Threshold
		if in.Threshold != nil {
			if *in.Threshold < 1 {
				return fmt.Errorf("%w: threshold must be >= 1", ErrInvalidInput)
			}
			threshold = *in.Threshold
		}
		windowMins := cur.WindowMinutes
		if in.WindowMinutes != nil {
			if *in.WindowMinutes < MinWindowMinutes || *in.WindowMinutes > MaxWindowMinutes {
				return fmt.Errorf("%w: window_minutes must be %d..%d", ErrInvalidInput, MinWindowMinutes, MaxWindowMinutes)
			}
			windowMins = *in.WindowMinutes
		}
		cooldownMins := cur.CooldownMinutes
		if in.CooldownMinutes != nil {
			if *in.CooldownMinutes < MinCooldownMinutes || *in.CooldownMinutes > MaxCooldownMinutes {
				return fmt.Errorf("%w: cooldown_minutes must be %d..%d", ErrInvalidInput, MinCooldownMinutes, MaxCooldownMinutes)
			}
			cooldownMins = *in.CooldownMinutes
		}
		digestMins := cur.DigestMinutes
		if in.DigestMinutes != nil {
			if *in.DigestMinutes < MinDigestMinutes || *in.DigestMinutes > MaxDigestMinutes {
				return fmt.Errorf("%w: digest_minutes must be %d..%d", ErrInvalidInput, MinDigestMinutes, MaxDigestMinutes)
			}
			digestMins = *in.DigestMinutes
		}
		enabled := cur.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		targetKind := cur.TargetKind
		teamUUID := cur.TeamID
		switch {
		case in.ClearTeam:
			if targetKind == TargetKindTeam {
				targetKind = TargetKindOrgOwnersEmail
			}
			teamUUID = pgtype.UUID{}
		case in.TeamID != nil && strings.TrimSpace(*in.TeamID) != "":
			tu, pErr := parseUUID(strings.TrimSpace(*in.TeamID))
			if pErr != nil {
				return fmt.Errorf("%w: invalid team_id", ErrInvalidInput)
			}
			if tErr := ensureTeamInOrg(ctx, qtx, orgUUID, tu); tErr != nil {
				return tErr
			}
			targetKind = TargetKindTeam
			teamUUID = tu
		}

		var uErr error
		updated, uErr = qtx.UpdateAlertRule(ctx, sqlcgen.UpdateAlertRuleParams{
			OrganizationID:  orgUUID,
			ID:              rUUID,
			Btrim:           name,
			Environment:     envPtr,
			MinLevel:        minLevel,
			Tags:            tagsJSON,
			Threshold:       threshold,
			WindowMinutes:   windowMins,
			CooldownMinutes: cooldownMins,
			DigestMinutes:   digestMins,
			Enabled:         enabled,
			UpdatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
			TargetKind:      targetKind,
			TeamID:          teamUUID,
		})
		if uErr != nil {
			return uErr
		}
		return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.updated", ruleID, map[string]any{
			"name":             name,
			"enabled":          enabled,
			"cooldown_minutes": cooldownMins,
		})
	})
	if err != nil {
		return AlertRule{}, err
	}
	return mapAlertRule(updated), nil
}

// DeleteRule deletes an alert rule inside WithTenantTx and records an audit log entry.
func (s *Service) DeleteRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string) error {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectDelete); err != nil {
		return err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return ErrInvalidInput
	}
	rUUID, err := parseUUID(ruleID)
	if err != nil {
		return ErrInvalidInput
	}

	return database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if _, dErr := qtx.DeleteAlertRule(ctx, sqlcgen.DeleteAlertRuleParams{
			OrganizationID: orgUUID,
			ID:             rUUID,
		}); dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return dErr
		}
		return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.deleted", ruleID, map[string]any{})
	})
}

// TestRule sends a test notification ONLY to the requesting actor (if they have
// a verified email), enforces a 5 tests/hour per-rule limit AND counts toward
// the caller's 10/h destination limit, and writes an audit log (CTO #59).
func (s *Service) TestRule(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, ruleID string) (EvalSummary, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return EvalSummary{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return EvalSummary{}, ErrInvalidInput
	}
	rUUID, err := parseUUID(ruleID)
	if err != nil {
		return EvalSummary{}, ErrInvalidInput
	}
	actorUUID, err := parseUUID(actor.UserID)
	if err != nil {
		return EvalSummary{}, ErrInvalidInput
	}

	now := s.clk.Now().UTC()
	hourAgo := pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true}
	var sum EvalSummary
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		rRow, gErr := qtx.GetAlertRuleByID(ctx, sqlcgen.GetAlertRuleByIDParams{
			OrganizationID: orgUUID,
			ID:             rUUID,
		})
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return gErr
		}

		// Per-rule test rate limit: max 5 tests/hour (CTO #59).
		testCnt, tErr := qtx.CountTestDispatchesForRuleSince(ctx, sqlcgen.CountTestDispatchesForRuleSinceParams{
			OrganizationID: orgUUID,
			AlertRuleID:    rUUID,
			Since:          hourAgo,
		})
		if tErr != nil {
			return fmt.Errorf("count rule test dispatches: %w", tErr)
		}
		if testCnt >= MaxTestDispatchesPerRulePerHour {
			return ErrRateLimited
		}

		env := "production"
		if rRow.Environment != nil && strings.TrimSpace(*rRow.Environment) != "" {
			env = *rRow.Environment
		}
		payload := map[string]any{
			"issue_title": "Test notification for " + rRow.Name,
			"environment": env,
			"level":       rRow.MinLevel,
		}

		// Recipient is ONLY the requesting actor with a verified email (CTO #59).
		caller, uErr := qtx.GetVerifiedActiveUserByID(ctx, actorUUID)
		if uErr != nil {
			if errors.Is(uErr, pgx.ErrNoRows) {
				if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, pgtype.UUID{}, "test", "rule:"+rRow.ID.String(), "suppressed", SuppressionNoRecipient, 1, payload, now); dErr != nil {
					return dErr
				}
				sum.Suppressed = 1
				return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.tested", ruleID, map[string]any{
					"queued": 0, "suppressed": 1, "reason": SuppressionNoRecipient,
				})
			}
			return fmt.Errorf("get verified caller: %w", uErr)
		}

		// Counts toward the caller's 10/h destination limit (CTO #59).
		destKey := "user:" + caller.ID.String() + ":email"
		destCnt, dCntErr := qtx.CountQueuedDispatchesForDestinationSince(ctx, sqlcgen.CountQueuedDispatchesForDestinationSinceParams{
			OrganizationID: orgUUID,
			DestinationKey: destKey,
			Since:          hourAgo,
		})
		if dCntErr != nil {
			return fmt.Errorf("count caller hourly dispatches: %w", dCntErr)
		}
		if destCnt >= MaxNotificationsPerDestinationPerHour {
			if _, dErr := s.recordDispatchTx(ctx, qtx, rRow, pgtype.UUID{}, "test", destKey, "suppressed", SuppressionRateLimited, 1, payload, now); dErr != nil {
				return dErr
			}
			sum.Suppressed = 1
			return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.tested", ruleID, map[string]any{
				"queued": 0, "suppressed": 1, "reason": SuppressionRateLimited,
			})
		}

		dispatchRow, dErr := s.recordDispatchTx(ctx, qtx, rRow, pgtype.UUID{}, "test", destKey, "queued", "", 1, payload, now)
		if dErr != nil {
			return dErr
		}
		if s.enqueuer != nil {
			var polIDStr string
			if rRow.NotificationPolicyID.Valid {
				polIDStr = rRow.NotificationPolicyID.String()
			}
			if eErr := s.enqueuer.InsertNotificationTx(ctx, tx, AlertNotificationArgs{
				DispatchID:           dispatchRow.ID.String(),
				OrganizationID:       rRow.OrganizationID.String(),
				ProjectID:            rRow.ProjectID.String(),
				AlertRuleID:          rRow.ID.String(),
				AlertRuleName:        rRow.Name,
				IssueTitle:           "Test notification for " + rRow.Name,
				TriggerType:          "test",
				Environment:          env,
				Level:                rRow.MinLevel,
				EventCount:           1,
				TargetKind:           rRow.TargetKind,
				NotificationPolicyID: polIDStr,
				RecipientUserID:      caller.ID.String(),
				DestinationKey:       destKey,
				TriggeredAt:          now,
			}); eErr != nil {
				return fmt.Errorf("enqueue test alert tx: %w", eErr)
			}
		}
		sum.Queued = 1
		return insertAlertAuditLog(ctx, qtx, orgUUID, actor, "alert_rule.tested", ruleID, map[string]any{
			"queued":     sum.Queued,
			"suppressed": sum.Suppressed,
		})
	})
	return sum, err
}

func (s *Service) authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if s.authz == nil {
		return ErrForbidden
	}
	_, err := s.authz.Authorize(ctx, tenantID, actor, perm)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, organizations.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, organizations.ErrMFASetupRequired):
		return ErrMFARequired
	case errors.Is(err, organizations.ErrForbidden):
		return ErrForbidden
	default:
		return err
	}
}

func sanitizeRuleTags(in map[string]string) ([]byte, error) {
	if len(in) == 0 {
		return []byte("{}"), nil
	}
	if len(in) > MaxRuleTags {
		return nil, fmt.Errorf("%w: at most %d tag filters are allowed", ErrInvalidInput, MaxRuleTags)
	}
	clean := make(map[string]string, len(in))
	for k, v := range in {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" || len(k) > 64 || len(v) > 128 {
			return nil, fmt.Errorf("%w: invalid tag filter", ErrInvalidInput)
		}
		clean[k] = v
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return nil, ErrInvalidInput
	}
	return b, nil
}

func insertAlertAuditLog(
	ctx context.Context,
	qtx *sqlcgen.Queries,
	orgUUID pgtype.UUID,
	actor organizations.Actor,
	action string,
	ruleID string,
	changes map[string]any,
) error {
	actorUUID, err := parseUUID(actor.UserID)
	if err != nil {
		return ErrInvalidInput
	}
	resID := ruleID
	changesJSON, _ := json.Marshal(changes)
	reqID := strings.TrimSpace(actor.RequestID)
	if reqID == "" {
		reqID = "internal"
	}
	return qtx.InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID:             newPgUUID(),
		OrganizationID: orgUUID,
		ActorType:      "user",
		ActorID:        actorUUID,
		Action:         action,
		ResourceType:   "alert_rule",
		ResourceID:     &resID,
		Result:         "success",
		IpPrefix:       actor.IPPrefix,
		UserAgent:      actor.UserAgent,
		RequestID:      reqID,
		Changes:        changesJSON,
	})
}

func mapAlertRule(r sqlcgen.AlertRule) AlertRule {
	tags := make(map[string]string)
	if len(r.Tags) > 0 {
		_ = json.Unmarshal(r.Tags, &tags)
	}
	out := AlertRule{
		ID:              r.ID.String(),
		OrganizationID:  r.OrganizationID.String(),
		ProjectID:       r.ProjectID.String(),
		Name:            r.Name,
		RuleType:        r.RuleType,
		SpikeScope:      r.SpikeScope,
		Environment:     r.Environment,
		MinLevel:        r.MinLevel,
		Tags:            tags,
		Threshold:       r.Threshold,
		WindowMinutes:   r.WindowMinutes,
		CooldownMinutes: r.CooldownMinutes,
		DigestMinutes:   r.DigestMinutes,
		TargetKind:      r.TargetKind,
		Enabled:         r.Enabled,
		CreatedAt:       r.CreatedAt.Time.UTC(),
		UpdatedAt:       r.UpdatedAt.Time.UTC(),
	}
	if r.TeamID.Valid {
		t := r.TeamID.String()
		out.TeamID = &t
	}
	if r.NotificationPolicyID.Valid {
		s := r.NotificationPolicyID.String()
		out.NotificationPolicyID = &s
	}
	if r.CreatedBy.Valid {
		s := r.CreatedBy.String()
		out.CreatedBy = &s
	}
	return out
}

func parseUUID(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(strings.TrimSpace(s)); err != nil {
		return pgtype.UUID{}, err
	}
	return u, nil
}

func newPgUUID() pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(uuid.NewString())
	return u
}
