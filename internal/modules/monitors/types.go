package monitors

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
)

// Errors the HTTP handler turns into API errors.
var (
	ErrInvalidInput  = errors.New("monitors: invalid input")
	ErrNotFound      = errors.New("monitors: not found")
	ErrForbidden     = errors.New("monitors: forbidden")
	ErrMFARequired   = errors.New("monitors: mfa setup required")
	ErrQuotaExceeded = errors.New("monitors: plan monitor limit exceeded")
)

// Monitor states. A monitor is pending until its first scheduled check.
const (
	StatePending = "pending"
	StateUp      = "up"
	StateDown    = "down"
)

// Error codes of a check besides the ones of package ssrf.
const (
	CodeUnexpectedStatus = "UNEXPECTED_STATUS"
	CodeContentMismatch  = "CONTENT_MISMATCH"
)

// Authorizer checks the caller's permission in the organization.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Limiter tells, inside the transaction that inserts a monitor, whether the
// organization already has every monitor its plan allows.
type Limiter interface {
	MonitorLimitReachedTx(ctx context.Context, tx pgx.Tx, orgUUID pgtype.UUID) (bool, error)
}

// Enqueuer inserts checks in the caller's transaction.
type Enqueuer interface {
	EnqueueChecksTx(ctx context.Context, tx pgx.Tx, checks []CheckArgs) error
}

// Incidents is what this module needs from incident management (contract in
// docs/plans/fases-3-a-10.md §3). Every call runs in the caller's transaction.
type Incidents interface {
	// Open creates an incident, or returns the one already open with the same key.
	Open(ctx context.Context, tx pgx.Tx, in OpenInput) (incidentID uuid.UUID, created bool, err error)
	// Recover records the recovery and resolves the open incident if policy allows.
	Recover(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (incidentID uuid.UUID, err error)
	// InMaintenance tells whether the scope is inside a maintenance window.
	InMaintenance(ctx context.Context, tx pgx.Tx, scope Scope, at time.Time) (bool, error)
}

// Scope is what a maintenance window applies to.
type Scope struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	EnvironmentID  *uuid.UUID
}

// OpenInput describes the incident of a monitor that went down.
type OpenInput struct {
	Scope
	SourceType string
	SourceID   uuid.UUID
	DedupKey   string
	Title      string
	Severity   string
	OccurredAt time.Time
}

// noIncidents is used where incident management is not wired yet: monitors
// check and keep their state, but nothing is opened and there is no maintenance.
type noIncidents struct{}

func (noIncidents) Open(context.Context, pgx.Tx, OpenInput) (uuid.UUID, bool, error) {
	return uuid.Nil, false, nil
}
func (noIncidents) Recover(context.Context, pgx.Tx, uuid.UUID, string, time.Time) (uuid.UUID, error) {
	return uuid.Nil, nil
}
func (noIncidents) InMaintenance(context.Context, pgx.Tx, Scope, time.Time) (bool, error) {
	return false, nil
}

func dedupKey(monitorID pgtype.UUID) string { return "monitor:" + monitorID.String() }
