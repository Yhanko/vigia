package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// SpikeEvalReport summarizes a single periodic spike + digest sweep.
type SpikeEvalReport struct {
	RulesChecked int
	Queued       int
	Suppressed   int
	RuleErrors   int
}

// EvaluateSpikesAndDigests discovers active spike rules and rules with pending
// digests via the parameterless SECURITY DEFINER list_active_spike_alert_rules(),
// then evaluates each rule inside its own WithTenantTx with a 2s statement_timeout
// (TASKS 2.5, CTO decision 2026-11-28, business-defaults.md §4.1).
func (s *Service) EvaluateSpikesAndDigests(ctx context.Context) (SpikeEvalReport, error) {
	targets, err := s.q.ListActiveSpikeAlertRules(ctx)
	if err != nil {
		return SpikeEvalReport{}, fmt.Errorf("list active spike alert rules: %w", err)
	}

	now := s.clk.Now().UTC()
	var rep SpikeEvalReport
	for _, tgt := range targets {
		rep.RulesChecked++
		tid, tErr := database.ParseTenantID(tgt.OrganizationID.String())
		if tErr != nil {
			rep.RuleErrors++
			continue
		}

		sub, rErr := s.evaluateSingleRuleTx(ctx, tid, tgt.OrganizationID, tgt.RuleID, now)
		if rErr != nil {
			rep.RuleErrors++
			s.logger.Warn("alert spike rule evaluation failed",
				slog.String("organization_id", tgt.OrganizationID.String()),
				slog.String("rule_id", tgt.RuleID.String()),
				slog.String("error", rErr.Error()),
			)
			continue
		}
		rep.Queued += sub.Queued
		rep.Suppressed += sub.Suppressed
	}
	return rep, nil
}

func (s *Service) evaluateSingleRuleTx(
	ctx context.Context,
	tid database.TenantID,
	orgUUID pgtype.UUID,
	ruleUUID pgtype.UUID,
	now time.Time,
) (EvalSummary, error) {
	var sum EvalSummary
	err := database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		// Enforce 2s per-rule statement_timeout so a heavy query never starves other tenants.
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '"+SpikeRuleStatementTimeout+"'"); err != nil {
			return fmt.Errorf("set local statement_timeout: %w", err)
		}

		qtx := s.q.WithTx(tx)
		rRow, gErr := qtx.GetAlertRuleByID(ctx, sqlcgen.GetAlertRuleByIDParams{
			OrganizationID: orgUUID,
			ID:             ruleUUID,
		})
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil
			}
			return gErr
		}
		if !rRow.Enabled {
			return nil
		}

		envLabel := ""
		if rRow.Environment != nil {
			envLabel = *rRow.Environment
		}

		// 1. Flush any due suppression digests for this rule (15m default window).
		dueDigests, dErr := qtx.ListDueDigestStatesForRule(ctx, sqlcgen.ListDueDigestStatesForRuleParams{
			OrganizationID: orgUUID,
			AlertRuleID:    ruleUUID,
			Now:            pgtype.Timestamptz{Time: now, Valid: true},
		})
		if dErr != nil {
			return fmt.Errorf("list due digests: %w", dErr)
		}
		for _, st := range dueDigests {
			var issUUID pgtype.UUID
			if idPart, ok := strings.CutPrefix(st.ScopeKey, "issue:"); ok {
				if parsed, pErr := parseUUID(idPart); pErr == nil {
					issUUID = parsed
				}
			}
			sub, eErr := s.evaluateAndDispatchScopeTx(
				ctx, tx, qtx, rRow, st.ScopeKey, issUUID,
				fmt.Sprintf("Digest: %d suppressed occurrences for %s", st.DigestPendingCount, rRow.Name),
				"digest", envLabel, rRow.MinLevel, st.DigestPendingCount, now, true,
			)
			if eErr != nil {
				return eErr
			}
			sum.Queued += sub.Queued
			sum.Suppressed += sub.Suppressed

			// Reset digest accumulator if at least one digest notification was queued;
			// if rate-limited again, push digest window forward by DigestMinutes.
			newPending := int64(0)
			var newDigestEnds pgtype.Timestamptz
			newLastNotified := st.LastNotifiedAt
			newCooldownUntil := st.CooldownUntil
			if sub.Queued > 0 {
				newLastNotified = pgtype.Timestamptz{Time: now, Valid: true}
				newCooldownUntil = pgtype.Timestamptz{Time: now.Add(time.Duration(rRow.CooldownMinutes) * time.Minute), Valid: true}
			} else {
				newPending = st.DigestPendingCount
				newDigestEnds = pgtype.Timestamptz{Time: now.Add(time.Duration(rRow.DigestMinutes) * time.Minute), Valid: true}
			}
			if _, uErr := qtx.UpsertAlertRuleState(ctx, sqlcgen.UpsertAlertRuleStateParams{
				OrganizationID:     orgUUID,
				AlertRuleID:        ruleUUID,
				ScopeKey:           st.ScopeKey,
				LastNotifiedAt:     newLastNotified,
				CooldownUntil:      newCooldownUntil,
				DigestPendingCount: newPending,
				DigestWindowEndsAt: newDigestEnds,
				LastEvaluatedAt:    pgtype.Timestamptz{Time: now, Valid: true},
			}); uErr != nil {
				return fmt.Errorf("reset digest state: %w", uErr)
			}
		}

		// 2. Evaluate spike condition directly on issue_events (no Redis buckets).
		if rRow.RuleType != RuleTypeSpike {
			return nil
		}

		windowStart := now.Add(-time.Duration(rRow.WindowMinutes) * time.Minute)
		allowedLevels := LevelsAtOrAbove(rRow.MinLevel)
		reqTags := rRow.Tags
		if len(reqTags) == 0 {
			reqTags = []byte("{}")
		}

		switch rRow.SpikeScope {
		case SpikeScopeProject:
			cnt, cErr := qtx.CountProjectSpikeEvents(ctx, sqlcgen.CountProjectSpikeEventsParams{
				OrganizationID: orgUUID,
				ProjectID:      rRow.ProjectID,
				WindowStart:    pgtype.Timestamptz{Time: windowStart, Valid: true},
				WindowEnd:      pgtype.Timestamptz{Time: now, Valid: true},
				Environment:    rRow.Environment,
				AllowedLevels:  allowedLevels,
				RequiredTags:   reqTags,
			})
			if cErr != nil {
				return fmt.Errorf("count project spike events: %w", cErr)
			}
			if cnt >= int64(rRow.Threshold) {
				scopeKey := "project:" + rRow.ProjectID.String()
				sub, eErr := s.evaluateAndDispatchScopeTx(
					ctx, tx, qtx, rRow, scopeKey, pgtype.UUID{},
					fmt.Sprintf("Spike: %d events in %dm (%s)", cnt, rRow.WindowMinutes, rRow.Name),
					RuleTypeSpike, envLabel, rRow.MinLevel, cnt, now, false,
				)
				if eErr != nil {
					return eErr
				}
				sum.Queued += sub.Queued
				sum.Suppressed += sub.Suppressed
			}

		case SpikeScopeIssue:
			spiked, lErr := qtx.ListIssueSpikeCounts(ctx, sqlcgen.ListIssueSpikeCountsParams{
				OrganizationID: orgUUID,
				ProjectID:      rRow.ProjectID,
				WindowStart:    pgtype.Timestamptz{Time: windowStart, Valid: true},
				WindowEnd:      pgtype.Timestamptz{Time: now, Valid: true},
				Environment:    rRow.Environment,
				AllowedLevels:  allowedLevels,
				RequiredTags:   reqTags,
				Threshold:      int64(rRow.Threshold),
			})
			if lErr != nil {
				return fmt.Errorf("list issue spike counts: %w", lErr)
			}
			for _, sp := range spiked {
				issRow, iErr := qtx.GetIssueByID(ctx, sqlcgen.GetIssueByIDParams{
					OrganizationID: orgUUID,
					ID:             sp.IssueID,
				})
				title := rRow.Name
				if iErr == nil && issRow.Title != "" {
					title = issRow.Title
				}
				scopeKey := "issue:" + sp.IssueID.String()
				sub, eErr := s.evaluateAndDispatchScopeTx(
					ctx, tx, qtx, rRow, scopeKey, sp.IssueID,
					title, RuleTypeSpike, envLabel, rRow.MinLevel, sp.EventCount, now, false,
				)
				if eErr != nil {
					return eErr
				}
				sum.Queued += sub.Queued
				sum.Suppressed += sub.Suppressed
			}
		}
		return nil
	})
	return sum, err
}

// SpikeEvaluatorWorker runs EvaluateSpikesAndDigests on the River alerts queue
// every minute (non-overlapping via EvaluateSpikesArgs.InsertOpts UniqueOpts).
type SpikeEvaluatorWorker struct {
	river.WorkerDefaults[EvaluateSpikesArgs]
	svc *Service
}

// NewSpikeEvaluatorWorker constructs a SpikeEvaluatorWorker.
func NewSpikeEvaluatorWorker(svc *Service) *SpikeEvaluatorWorker {
	return &SpikeEvaluatorWorker{svc: svc}
}

// Work executes one periodic spike and digest sweep.
func (w *SpikeEvaluatorWorker) Work(ctx context.Context, _ *river.Job[EvaluateSpikesArgs]) error {
	_, err := w.svc.EvaluateSpikesAndDigests(ctx)
	return err
}
