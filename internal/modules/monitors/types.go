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

// Publish sends the real-time events of a change, after its commit. It may be nil.
type Publish func(ctx context.Context)

// Incidents is what this module needs from incident management. Every call
// runs in the caller's transaction, so an incident and the state of its monitor
// are saved together, and people are told about both or neither.
type Incidents interface {
	// Open creates an incident, or finds the one already open with the same key.
	Open(ctx context.Context, tx pgx.Tx, in OpenInput) (Publish, error)
	// StillDown is called for each failure after Open: whoever was not told
	// because of a silence is told when it ends.
	StillDown(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (Publish, error)
	// Recover resolves the active incident because the monitor is up again.
	Recover(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (Publish, error)
	// Close resolves the incidents of a monitor that somebody changed, disabled
	// or deleted. That is no recovery: nobody is told.
	Close(ctx context.Context, tx pgx.Tx, organizationID, monitorID uuid.UUID, reason string, at time.Time) error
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

// noIncidents keeps the state of the monitors and nothing else.
type noIncidents struct{}

func (noIncidents) Open(context.Context, pgx.Tx, OpenInput) (Publish, error) { return nil, nil }
func (noIncidents) StillDown(context.Context, pgx.Tx, uuid.UUID, string, time.Time) (Publish, error) {
	return nil, nil
}
func (noIncidents) Recover(context.Context, pgx.Tx, uuid.UUID, string, time.Time) (Publish, error) {
	return nil, nil
}
func (noIncidents) Close(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, string, time.Time) error {
	return nil
}
func (noIncidents) InMaintenance(context.Context, pgx.Tx, Scope, time.Time) (bool, error) {
	return false, nil
}

func dedupKey(monitorID pgtype.UUID) string { return "monitor:" + monitorID.String() }
