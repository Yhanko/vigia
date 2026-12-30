package issues

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// IssueEvent represents a stored error event returned by EventStore.
type IssueEvent struct {
	ID             string
	OrganizationID string
	ProjectID      string
	IssueID        string
	EventID        string
	Environment    string
	Release        string
	Level          string
	Platform       string
	PayloadSize    int32
	ReceivedAt     time.Time
	OccurredAt     time.Time
	Tags           map[string]string
	Payload        json.RawMessage
	TraceID        string // lowercase hex; empty without a trace
}

// InsertEventParams holds the fields required to persist a single event via EventStore.
type InsertEventParams struct {
	ID             pgtype.UUID
	OrganizationID pgtype.UUID
	ProjectID      pgtype.UUID
	IssueID        pgtype.UUID
	EventID        string
	Environment    string
	Release        string
	Level          string
	Platform       string
	PayloadSize    int32
	ReceivedAt     time.Time
	OccurredAt     time.Time
	Tags           []byte
	Payload        []byte
	TraceID        []byte // 16 bytes, or nil
}

// ListEventsFilter configures cursor-based pagination for EventStore.ListByIssueTx.
type ListEventsFilter struct {
	OrganizationID   pgtype.UUID
	IssueID          pgtype.UUID
	CursorReceivedAt *time.Time
	CursorID         *pgtype.UUID
	Limit            int32
}

// EventStore is the sole storage boundary for issue_events (ADR-003 §3.7).
// Isolating all event reads/writes behind this interface allows migrating
// event storage (e.g. to ClickHouse) without touching domain or HTTP layers.
type EventStore interface {
	InsertTx(ctx context.Context, tx pgx.Tx, params InsertEventParams) error
	ListByIssueTx(ctx context.Context, tx pgx.Tx, filter ListEventsFilter) ([]IssueEvent, error)
	DeleteByIssueTx(ctx context.Context, tx pgx.Tx, orgUUID, issueUUID pgtype.UUID) (int64, error)
	DropOldChunks(ctx context.Context, olderThan time.Time) (int32, error)
}

// PostgresEventStore implements EventStore on top of the TimescaleDB hypertable
// using sqlc-generated queries inside WithTenantTx.
type PostgresEventStore struct {
	q *sqlcgen.Queries
}

// NewPostgresEventStore constructs a PostgresEventStore.
func NewPostgresEventStore(q *sqlcgen.Queries) *PostgresEventStore {
	return &PostgresEventStore{q: q}
}

func (s *PostgresEventStore) InsertTx(ctx context.Context, tx pgx.Tx, p InsertEventParams) error {
	tags := p.Tags
	if len(tags) == 0 {
		tags = []byte("{}")
	}
	return s.q.WithTx(tx).InsertIssueEvent(ctx, sqlcgen.InsertIssueEventParams{
		ID:             p.ID,
		OrganizationID: p.OrganizationID,
		ProjectID:      p.ProjectID,
		IssueID:        p.IssueID,
		EventID:        p.EventID,
		Environment:    p.Environment,
		Release:        p.Release,
		Level:          p.Level,
		Platform:       p.Platform,
		PayloadSize:    p.PayloadSize,
		ReceivedAt:     pgtype.Timestamptz{Time: p.ReceivedAt.UTC(), Valid: true},
		OccurredAt:     pgtype.Timestamptz{Time: p.OccurredAt.UTC(), Valid: true},
		Tags:           tags,
		Payload:        p.Payload,
		TraceID:        p.TraceID,
	})
}

func (s *PostgresEventStore) ListByIssueTx(ctx context.Context, tx pgx.Tx, f ListEventsFilter) ([]IssueEvent, error) {
	var curRec pgtype.Timestamptz
	var curID pgtype.UUID
	if f.CursorReceivedAt != nil && f.CursorID != nil {
		curRec = pgtype.Timestamptz{Time: f.CursorReceivedAt.UTC(), Valid: true}
		curID = *f.CursorID
	}
	rows, err := s.q.WithTx(tx).ListIssueEventsByIssue(ctx, sqlcgen.ListIssueEventsByIssueParams{
		OrganizationID:   f.OrganizationID,
		IssueID:          f.IssueID,
		CursorReceivedAt: curRec,
		CursorID:         curID,
		PageLimit:        f.Limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]IssueEvent, 0, len(rows))
	for _, r := range rows {
		tags := make(map[string]string)
		if len(r.Tags) > 0 {
			_ = json.Unmarshal(r.Tags, &tags)
		}
		out = append(out, IssueEvent{
			ID:             r.ID.String(),
			OrganizationID: r.OrganizationID.String(),
			ProjectID:      r.ProjectID.String(),
			IssueID:        r.IssueID.String(),
			EventID:        r.EventID,
			Environment:    r.Environment,
			Release:        r.Release,
			Level:          r.Level,
			Platform:       r.Platform,
			PayloadSize:    r.PayloadSize,
			ReceivedAt:     r.ReceivedAt.Time.UTC(),
			OccurredAt:     r.OccurredAt.Time.UTC(),
			Tags:           tags,
			Payload:        r.Payload,
			TraceID:        hex.EncodeToString(r.TraceID),
		})
	}
	return out, nil
}

func (s *PostgresEventStore) DeleteByIssueTx(ctx context.Context, tx pgx.Tx, orgUUID, issueUUID pgtype.UUID) (int64, error) {
	return s.q.WithTx(tx).DeleteIssueEventsByIssue(ctx, sqlcgen.DeleteIssueEventsByIssueParams{
		OrganizationID: orgUUID,
		IssueID:        issueUUID,
	})
}

func (s *PostgresEventStore) DropOldChunks(ctx context.Context, olderThan time.Time) (int32, error) {
	return s.q.DropOldIssueEventChunks(ctx, pgtype.Timestamptz{Time: olderThan.UTC(), Valid: true})
}
