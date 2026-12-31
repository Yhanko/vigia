package oncall

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// policyTx returns the policy of the organization; without one, a disabled one.
func policyTx(ctx context.Context, tx pgx.Tx, org uuid.UUID) (Policy, error) {
	p := Policy{MinSeverity: incidents.SeverityWarning}
	err := tx.QueryRow(ctx, `SELECT enabled, min_severity, repeat_count, levels FROM escalation_policies WHERE organization_id = $1`, org).
		Scan(&p.Enabled, &p.MinSeverity, &p.RepeatCount, &p.Levels)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, fmt.Errorf("read escalation policy: %w", err)
	}
	if p.Levels == nil {
		p.Levels = []Level{}
	}
	return p, nil
}

type storedSchedule struct {
	id           uuid.UUID
	name         string
	zone, kind   string
	handover     string
	start        time.Time
	participants []uuid.UUID
	overrides    []override
}

func (s storedSchedule) rotation() (rotation, error) {
	return newRotation(s.zone, s.kind, s.handover, s.start.Format(time.DateOnly), s.participants)
}

// schedulesTx returns one schedule, or all of them when id is nil, with the
// overrides that have not finished.
func schedulesTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, id *uuid.UUID, now time.Time) ([]storedSchedule, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, name, timezone, rotation, handover_time, start_date, participants
		FROM oncall_schedules WHERE organization_id = $1 AND ($2::uuid IS NULL OR id = $2)
		ORDER BY lower(name)`, org, id)
	if err != nil {
		return nil, fmt.Errorf("list schedules: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s storedSchedule, err error) {
		err = row.Scan(&s.id, &s.name, &s.zone, &s.kind, &s.handover, &s.start, &s.participants)
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("list schedules: %w", err)
	}
	index := make(map[uuid.UUID]int, len(list))
	for i, s := range list {
		index[s.id] = i
	}
	rows, err = tx.Query(ctx, `
		SELECT schedule_id, id, user_id, starts_at, ends_at FROM oncall_overrides
		WHERE organization_id = $1 AND ($2::uuid IS NULL OR schedule_id = $2) AND ends_at > $3
		ORDER BY created_at, id`, org, id, now)
	if err != nil {
		return nil, fmt.Errorf("list overrides: %w", err)
	}
	var schedule uuid.UUID
	var o override
	if _, err := pgx.ForEachRow(rows, []any{&schedule, &o.id, &o.user, &o.start, &o.end}, func() error {
		if i, ok := index[schedule]; ok {
			list[i].overrides = append(list[i].overrides, o)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("list overrides: %w", err)
	}
	return list, nil
}

// activePeopleTx returns which of these people belong to the organization and
// may be told about its incidents.
func activePeopleTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := tx.Query(ctx, `
		SELECT u.id FROM memberships m JOIN users u ON u.id = m.user_id
		WHERE m.organization_id = $1 AND m.user_id = ANY($2) AND m.status = 'active'
		  AND u.status = 'active' AND u.email_verified_at IS NOT NULL`, org, ids)
	if err != nil {
		return nil, fmt.Errorf("list active people: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list active people: %w", err)
	}
	out := make(map[uuid.UUID]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, nil
}

// integrationsTx returns the active destinations of the whole organization by
// ID. One that belongs to a project is not a target: incidents come from all.
func integrationsTx(ctx context.Context, tx pgx.Tx, org uuid.UUID) (map[uuid.UUID]alerts.SharedDestination, error) {
	list, err := sqlcgen.New(tx).ListActiveSharedDestinations(ctx, sqlcgen.ListActiveSharedDestinationsParams{OrganizationID: pgtype.UUID{Bytes: org, Valid: true}})
	if err != nil {
		return nil, fmt.Errorf("list shared destinations: %w", err)
	}
	out := make(map[uuid.UUID]alerts.SharedDestination, len(list))
	for _, d := range list {
		out[d.ID.Bytes] = d
	}
	return out, nil
}
