package oncall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Authorizer checks the role of a person in an organization.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Service holds the escalation policy and the schedules.
type Service struct {
	pool  *pgxpool.Pool
	authz Authorizer
	clk   clock.Clock
}

// NewService constructs a Service.
func NewService(pool *pgxpool.Pool, authz Authorizer, clk clock.Clock) (*Service, error) {
	if pool == nil || authz == nil || clk == nil {
		return nil, errors.New("oncall: pool, authorizer and clock are required")
	}
	return &Service{pool: pool, authz: authz, clk: clk}, nil
}

// inTx authorizes the person and runs f as the organization.
func (s *Service) inTx(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission, f func(tx pgx.Tx, org uuid.UUID) error) error {
	if _, err := s.authz.Authorize(ctx, tenant, actor, perm); err != nil {
		return err
	}
	org, err := uuid.Parse(tenant.String())
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error { return f(tx, org) })
}

// Policy returns the escalation policy; it is disabled until somebody saves one.
func (s *Service) Policy(ctx context.Context, tenant database.TenantID, actor organizations.Actor) (p Policy, err error) {
	err = s.inTx(ctx, tenant, actor, organizations.PermProjectRead, func(tx pgx.Tx, org uuid.UUID) (err error) {
		p, err = policyTx(ctx, tx, org)
		return err
	})
	return p, err
}

// SavePolicy replaces the escalation policy.
func (s *Service) SavePolicy(ctx context.Context, tenant database.TenantID, actor organizations.Actor, p Policy) (Policy, error) {
	if p.Levels == nil {
		p.Levels = []Level{}
	}
	err := s.inTx(ctx, tenant, actor, organizations.PermOnCallManage, func(tx pgx.Tx, org uuid.UUID) error {
		if err := checkPolicyTx(ctx, tx, org, p); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO escalation_policies (organization_id, enabled, min_severity, repeat_count, levels)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (organization_id) DO UPDATE SET enabled = EXCLUDED.enabled, min_severity = EXCLUDED.min_severity,
				repeat_count = EXCLUDED.repeat_count, levels = EXCLUDED.levels, updated_at = now()`,
			org, p.Enabled, p.MinSeverity, p.RepeatCount, p.Levels); err != nil {
			return fmt.Errorf("save escalation policy: %w", err)
		}
		return auditTx(ctx, tx, org, actor, "escalation_policy.updated", "escalation_policy", org.String(), p)
	})
	return p, err
}

func checkPolicyTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, p Policy) error {
	switch {
	case !slices.Contains([]string{incidents.SeverityInfo, incidents.SeverityWarning, incidents.SeverityCritical}, p.MinSeverity):
		return fmt.Errorf("%w: min_severity must be info, warning or critical", ErrInvalidInput)
	case p.RepeatCount < 0 || p.RepeatCount > MaxRepeats:
		return fmt.Errorf("%w: repeat_count must be 0 to %d", ErrInvalidInput, MaxRepeats)
	case len(p.Levels) > MaxLevels || p.Enabled && len(p.Levels) == 0:
		return fmt.Errorf("%w: the policy needs 1 to %d levels", ErrInvalidInput, MaxLevels)
	}
	wanted := map[string][]uuid.UUID{}
	for i, l := range p.Levels {
		if l.WaitMinutes < 1 || l.WaitMinutes > MaxWaitMinutes {
			return fmt.Errorf("%w: level %d: wait_minutes must be 1 to %d", ErrInvalidInput, i+1, MaxWaitMinutes)
		}
		if len(l.Targets) == 0 || len(l.Targets) > MaxTargets {
			return fmt.Errorf("%w: level %d needs 1 to %d targets", ErrInvalidInput, i+1, MaxTargets)
		}
		for _, t := range l.Targets {
			id, err := uuid.Parse(t.ID)
			if err != nil || !slices.Contains([]string{TargetUser, TargetSchedule, TargetDestination}, t.Type) {
				return fmt.Errorf("%w: level %d has an invalid target", ErrInvalidInput, i+1)
			}
			wanted[t.Type] = append(wanted[t.Type], id)
		}
	}
	if err := checkPeopleTx(ctx, tx, org, wanted[TargetUser]); err != nil {
		return err
	}
	if ids := wanted[TargetSchedule]; len(ids) > 0 {
		// The lock keeps a schedule from being deleted while the policy is saved.
		rows, err := tx.Query(ctx, `SELECT id FROM oncall_schedules WHERE organization_id = $1 AND id = ANY($2) FOR SHARE`, org, ids)
		if err != nil {
			return fmt.Errorf("check schedules: %w", err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return fmt.Errorf("check schedules: %w", err)
		}
		for _, id := range ids {
			if !slices.Contains(found, id) {
				return fmt.Errorf("%w: a schedule does not exist", ErrInvalidInput)
			}
		}
	}
	if ids := wanted[TargetDestination]; len(ids) > 0 {
		shared, err := integrationsTx(ctx, tx, org)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, ok := shared[id]; !ok {
				return fmt.Errorf("%w: a destination is not an active integration of the organization", ErrInvalidInput)
			}
		}
	}
	return nil
}

func checkPeopleTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	active, err := activePeopleTx(ctx, tx, org, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !active[id] {
			return fmt.Errorf("%w: a person is not an active member of the organization", ErrInvalidInput)
		}
	}
	return nil
}

// Schedules lists the schedules, with who is on call now.
func (s *Service) Schedules(ctx context.Context, tenant database.TenantID, actor organizations.Actor) (out []Schedule, err error) {
	err = s.inTx(ctx, tenant, actor, organizations.PermProjectRead, func(tx pgx.Tx, org uuid.UUID) error {
		out, err = s.viewTx(ctx, tx, org, nil)
		return err
	})
	return out, err
}

func (s *Service) viewTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, id *uuid.UUID) ([]Schedule, error) {
	now := s.clk.Now().UTC()
	stored, err := schedulesTx(ctx, tx, org, id, now)
	if err != nil {
		return nil, err
	}
	out := make([]Schedule, len(stored))
	var current []uuid.UUID
	for i, st := range stored {
		r, err := st.rotation()
		if err != nil {
			return nil, err
		}
		out[i] = Schedule{
			ID: st.id.String(), Name: st.name, Timezone: st.zone, Rotation: st.kind, HandoverTime: st.handover,
			StartDate: st.start.Format(time.DateOnly), Participants: make([]string, len(st.participants)),
			Overrides: make([]Override, len(st.overrides)), NextHandover: r.next(now).UTC(),
		}
		for j, p := range st.participants {
			out[i].Participants[j] = p.String()
		}
		for j, o := range st.overrides {
			out[i].Overrides[j] = Override{ID: o.id.String(), UserID: o.user.String(), StartsAt: o.start.UTC(), EndsAt: o.end.UTC()}
		}
		if user, ok := onCall(r, st.overrides, now); ok {
			out[i].OnCallUserID = user.String()
			current = append(current, user)
		}
	}
	// Somebody who left is not on call, whatever the rotation says.
	active, err := activePeopleTx(ctx, tx, org, current)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].OnCallUserID != "" && !active[uuid.MustParse(out[i].OnCallUserID)] {
			out[i].OnCallUserID = ""
		}
	}
	return out, nil
}

// SaveSchedule creates a schedule, or replaces the one with that ID.
func (s *Service) SaveSchedule(ctx context.Context, tenant database.TenantID, actor organizations.Actor, scheduleID string, in ScheduleInput) (out Schedule, err error) {
	in.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(in.Name); n == 0 || n > 120 {
		return Schedule{}, fmt.Errorf("%w: name must have 1 to 120 characters", ErrInvalidInput)
	}
	if len(in.Participants) == 0 || len(in.Participants) > MaxParticipants {
		return Schedule{}, fmt.Errorf("%w: a schedule needs 1 to %d people", ErrInvalidInput, MaxParticipants)
	}
	people := make([]uuid.UUID, len(in.Participants))
	for i, p := range in.Participants {
		if people[i], err = uuid.Parse(p); err != nil || slices.Contains(people[:i], people[i]) {
			return Schedule{}, fmt.Errorf("%w: participants must be different user IDs", ErrInvalidInput)
		}
	}
	r, err := newRotation(in.Timezone, in.Rotation, in.HandoverTime, in.StartDate, people)
	if err != nil {
		return Schedule{}, err
	}
	id, action := uuid.Must(uuid.NewV7()), "oncall_schedule.created"
	if scheduleID != "" {
		action = "oncall_schedule.updated"
		if id, err = uuid.Parse(scheduleID); err != nil {
			return Schedule{}, ErrNotFound
		}
	}
	err = s.inTx(ctx, tenant, actor, organizations.PermOnCallManage, func(tx pgx.Tx, org uuid.UUID) error {
		if scheduleID != "" {
			if err := lockScheduleTx(ctx, tx, org, id); err != nil {
				return err
			}
		}
		if err := checkPeopleTx(ctx, tx, org, people); err != nil {
			return err
		}
		var tag pgconn.CommandTag
		var err error
		if scheduleID == "" {
			tag, err = tx.Exec(ctx, `
				INSERT INTO oncall_schedules (id, organization_id, name, timezone, rotation, handover_time, start_date, participants)
				SELECT $1, $2, $3, $4, $5, $6, $7, $8
				WHERE (SELECT count(*) FROM oncall_schedules WHERE organization_id = $2) < $9`,
				id, org, in.Name, in.Timezone, in.Rotation, in.HandoverTime, r.start, people, maxSchedules)
		} else {
			tag, err = tx.Exec(ctx, `
				UPDATE oncall_schedules SET name = $3, timezone = $4, rotation = $5, handover_time = $6, start_date = $7, participants = $8, updated_at = now()
				WHERE id = $1 AND organization_id = $2`,
				id, org, in.Name, in.Timezone, in.Rotation, in.HandoverTime, r.start, people)
		}
		if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.ConstraintName == "oncall_schedules_org_name_key" {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("save schedule: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: an organization has at most %d schedules", ErrInvalidInput, maxSchedules)
		}
		if err := auditTx(ctx, tx, org, actor, action, "oncall_schedule", id.String(), in); err != nil {
			return err
		}
		list, err := s.viewTx(ctx, tx, org, &id)
		if err != nil {
			return err
		}
		out = list[0]
		return nil
	})
	return out, err
}

func lockScheduleTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) error {
	err := tx.QueryRow(ctx, `SELECT id FROM oncall_schedules WHERE organization_id = $1 AND id = $2 FOR UPDATE`, org, id).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock schedule: %w", err)
	}
	return nil
}

// DeleteSchedule deletes a schedule that the escalation policy does not use.
func (s *Service) DeleteSchedule(ctx context.Context, tenant database.TenantID, actor organizations.Actor, scheduleID string) error {
	id, err := uuid.Parse(scheduleID)
	if err != nil {
		return ErrNotFound
	}
	return s.inTx(ctx, tenant, actor, organizations.PermOnCallManage, func(tx pgx.Tx, org uuid.UUID) error {
		tag, err := tx.Exec(ctx, `DELETE FROM oncall_schedules WHERE organization_id = $1 AND id = $2`, org, id)
		if err != nil {
			return fmt.Errorf("delete schedule: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		// After the delete: a policy being saved meanwhile holds its lock.
		p, err := policyTx(ctx, tx, org)
		if err != nil {
			return err
		}
		for _, l := range p.Levels {
			if slices.ContainsFunc(l.Targets, func(t Target) bool { return t.Type == TargetSchedule && strings.EqualFold(t.ID, id.String()) }) {
				return ErrInUse
			}
		}
		return auditTx(ctx, tx, org, actor, "oncall_schedule.deleted", "oncall_schedule", id.String(), nil)
	})
}

// AddOverride replaces who is on call for a time.
func (s *Service) AddOverride(ctx context.Context, tenant database.TenantID, actor organizations.Actor, scheduleID string, in OverrideInput) (Override, error) {
	schedule, err := uuid.Parse(scheduleID)
	if err != nil {
		return Override{}, ErrNotFound
	}
	user, err := uuid.Parse(in.UserID)
	if err != nil {
		return Override{}, fmt.Errorf("%w: user_id must be a user ID", ErrInvalidInput)
	}
	start, end := in.StartsAt.UTC().Truncate(time.Microsecond), in.EndsAt.UTC().Truncate(time.Microsecond)
	if !end.After(start) || !end.After(s.clk.Now()) || end.Sub(start) > maxOverrideTime {
		return Override{}, fmt.Errorf("%w: a replacement ends in the future and lasts at most 90 days", ErrInvalidInput)
	}
	id := uuid.Must(uuid.NewV7())
	out := Override{ID: id.String(), UserID: user.String(), StartsAt: start, EndsAt: end}
	err = s.inTx(ctx, tenant, actor, organizations.PermOnCallManage, func(tx pgx.Tx, org uuid.UUID) error {
		// The lock orders the replacements of a schedule, so that the limit holds.
		if err := lockScheduleTx(ctx, tx, org, schedule); err != nil {
			return err
		}
		if err := checkPeopleTx(ctx, tx, org, []uuid.UUID{user}); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO oncall_overrides (id, organization_id, schedule_id, user_id, starts_at, ends_at, created_at)
			SELECT $1, $2, $3, $4, $5, $6, clock_timestamp()
			WHERE (SELECT count(*) FROM oncall_overrides WHERE organization_id = $2 AND schedule_id = $3 AND ends_at > $7) < $8`,
			id, org, schedule, user, start, end, s.clk.Now(), maxOverrides)
		if err != nil {
			return fmt.Errorf("add override: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: a schedule has at most %d replacements", ErrInvalidInput, maxOverrides)
		}
		return auditTx(ctx, tx, org, actor, "oncall_override.created", "oncall_schedule", schedule.String(), out)
	})
	if err != nil {
		return Override{}, err
	}
	return out, nil
}

// DeleteOverride gives the shift back to the rotation.
func (s *Service) DeleteOverride(ctx context.Context, tenant database.TenantID, actor organizations.Actor, scheduleID, overrideID string) error {
	schedule, err := uuid.Parse(scheduleID)
	if err != nil {
		return ErrNotFound
	}
	id, err := uuid.Parse(overrideID)
	if err != nil {
		return ErrNotFound
	}
	return s.inTx(ctx, tenant, actor, organizations.PermOnCallManage, func(tx pgx.Tx, org uuid.UUID) error {
		tag, err := tx.Exec(ctx, `DELETE FROM oncall_overrides WHERE organization_id = $1 AND schedule_id = $2 AND id = $3`, org, schedule, id)
		if err != nil {
			return fmt.Errorf("delete override: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, org, actor, "oncall_override.deleted", "oncall_schedule", schedule.String(), map[string]string{"override_id": id.String()})
	})
}

func auditTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, actor organizations.Actor, action, resource, resourceID string, changes any) error {
	if changes == nil {
		changes = struct{}{}
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	user, err := uuid.Parse(actor.UserID)
	if err != nil {
		return ErrInvalidInput
	}
	requestID := actor.RequestID
	if requestID == "" {
		requestID = "req-unknown"
	}
	return sqlcgen.New(tx).InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID: pgtype.UUID{Bytes: uuid.Must(uuid.NewV7()), Valid: true}, OrganizationID: pgtype.UUID{Bytes: org, Valid: true},
		ActorType: "user", ActorID: pgtype.UUID{Bytes: user, Valid: true}, Action: action, ResourceType: resource, ResourceID: &resourceID,
		Result: "success", IpPrefix: actor.IPPrefix, UserAgent: actor.UserAgent, RequestID: requestID, Changes: raw,
	})
}
