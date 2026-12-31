// Package incidents implements incident lifecycle management (open ->
// acknowledged -> resolved), append-only incident timelines, silences,
// maintenance windows, and the transaction-scoped contract consumed by
// Phase 4 metric alerts and Phase 7 uptime monitors (docs/plans/fases-3-a-10.md §3).
package incidents

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
)

const (
	SourceAlertRule = "alert_rule"
	SourceMonitor   = "monitor"
	SourceIssue     = "issue"
	SourcePlatform  = "platform"

	StatusOpen         = "open"
	StatusAcknowledged = "acknowledged"
	StatusResolved     = "resolved"

	ReopenPolicyReopen      = "reopen"
	ReopenPolicyNewIncident = "new_incident"

	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"

	EventOpened                 = "opened"
	EventReopened               = "reopened"
	EventAcknowledged           = "acknowledged"
	EventResolved               = "resolved"
	EventAssigned               = "assigned"
	EventNote                   = "note"
	EventIssueLinked            = "issue_linked"
	EventNotificationSent       = "notification_sent"
	EventNotificationFailed     = "notification_failed"
	EventNotificationSuppressed = "notification_suppressed"
	EventEscalated              = "escalated"
	EventEscalationSkipped      = "escalation_skipped"
	EventEscalationEnded        = "escalation_ended"
)

var (
	ErrInvalidInput = errors.New("incidents: invalid input")
	ErrForbidden    = errors.New("incidents: forbidden")
	ErrMFARequired  = errors.New("incidents: mfa setup required")
	ErrNotFound     = errors.New("incidents: not found")
	ErrInvalidState = errors.New("incidents: invalid state transition")
)

// Scope identifies an organization/project/environment target for silences
// and maintenance windows (shared contract with Dev B monitors, §3).
type Scope struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	EnvironmentID  *uuid.UUID
}

// OpenInput defines the transaction-scoped incident open parameters required
// by the Phase 4 / Phase 7 shared contract (docs/plans/fases-3-a-10.md §3).
type OpenInput struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	EnvironmentID  *uuid.UUID
	SourceType     string // alert_rule | monitor | issue | platform
	SourceID       uuid.UUID
	DedupKey       string
	Title          string
	Severity       string // info | warning | critical
	OccurredAt     time.Time
	ReopenPolicy   string // optional: reopen (default) | new_incident
	LinkedIssueID  *uuid.UUID
}

// Incident is the domain model of an operational incident.
type Incident struct {
	ID              string     `json:"id"`
	OrganizationID  string     `json:"organization_id"`
	ProjectID       string     `json:"project_id"`
	EnvironmentID   *string    `json:"environment_id,omitempty"`
	SourceType      string     `json:"source_type"`
	SourceID        string     `json:"source_id"`
	DedupKey        string     `json:"dedup_key"`
	Title           string     `json:"title"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	ReopenPolicy    string     `json:"reopen_policy"`
	AssignedTo      *string    `json:"assigned_to,omitempty"`
	LinkedIssueID   *string    `json:"linked_issue_id,omitempty"`
	OpenedAt        time.Time  `json:"opened_at"`
	AcknowledgedAt  *time.Time `json:"acknowledged_at,omitempty"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	LastOccurredAt  time.Time  `json:"last_occurred_at"`
	OccurrenceCount int64      `json:"occurrence_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// IncidentEvent is an immutable append-only timeline entry.
type IncidentEvent struct {
	ID          string         `json:"id"`
	IncidentID  string         `json:"incident_id"`
	EventType   string         `json:"event_type"`
	ActorUserID *string        `json:"actor_user_id,omitempty"`
	Body        string         `json:"body"`
	Metadata    map[string]any `json:"metadata"`
	CreatedAt   time.Time      `json:"created_at"`
}

// Silence suppresses alert notifications matching its scope/rule/labels.
type Silence struct {
	ID             string            `json:"id"`
	OrganizationID string            `json:"organization_id"`
	ProjectID      *string           `json:"project_id,omitempty"`
	EnvironmentID  *string           `json:"environment_id,omitempty"`
	AlertRuleID    *string           `json:"alert_rule_id,omitempty"`
	MatchLabels    map[string]string `json:"match_labels"`
	Reason         string            `json:"reason"`
	StartsAt       time.Time         `json:"starts_at"`
	EndsAt         time.Time         `json:"ends_at"`
	CreatedBy      *string           `json:"created_by,omitempty"`
	CancelledAt    *time.Time        `json:"cancelled_at,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// MaintenanceWindow suppresses alerts and excludes uptime checks for its scope.
type MaintenanceWindow struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      *string    `json:"project_id,omitempty"`
	EnvironmentID  *string    `json:"environment_id,omitempty"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	StartsAt       time.Time  `json:"starts_at"`
	EndsAt         time.Time  `json:"ends_at"`
	CreatedBy      *string    `json:"created_by,omitempty"`
	CancelledAt    *time.Time `json:"cancelled_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// StreamEvent is the minimal (< 1 KiB, zero PII) real-time notification payload
// published after transaction commit (ADR-011 §3.3).
type StreamEvent struct {
	OrganizationID string
	Type           string // incident.created | incident.updated
	ResourceID     string
	ProjectID      string
	EnvironmentID  string
	Severity       string
	Status         string
	OccurredAt     time.Time
}

// StreamPublisher broadcasts post-commit incident events to the SSE broker.
type StreamPublisher interface {
	PublishIncidentEvent(ctx context.Context, ev StreamEvent)
}

// Authorizer checks tenant RBAC permissions inside WithTenantTx.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Contract defines the exact transaction-scoped methods shared with Dev B's monitors.
type Contract interface {
	Open(ctx context.Context, tx pgx.Tx, in OpenInput) (incidentID uuid.UUID, created bool, err error)
	Recover(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (incidentID uuid.UUID, err error)
	InMaintenance(ctx context.Context, tx pgx.Tx, scope Scope, at time.Time) (bool, error)
}
