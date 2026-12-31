package incidents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

// ServiceConfig wires explicit dependencies into incidents.Service.
type ServiceConfig struct {
	Pool       *pgxpool.Pool
	Authorizer Authorizer
	Publisher  StreamPublisher
	Clock      clock.Clock
	Logger     *slog.Logger
}

// Service implements incident lifecycle, append-only timeline, silences,
// maintenance windows, and the shared Dev B monitors contract.
type Service struct {
	pool      *pgxpool.Pool
	authz     Authorizer
	publisher StreamPublisher
	clk       clock.Clock
	logger    *slog.Logger
}

// NewService constructs an incidents Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("incidents: pgx pool is required")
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
		pool:      cfg.Pool,
		authz:     cfg.Authorizer,
		publisher: cfg.Publisher,
		clk:       clk,
		logger:    logger,
	}, nil
}

// Open creates an incident or returns the existing open/acknowledged incident
// matching (organization_id, dedup_key) inside the caller's transaction.
// When a recently resolved incident exists and reopen_policy == "reopen", it
// reopens it; otherwise a new incident is created.
// Satisfies docs/plans/fases-3-a-10.md §3 contract for Dev B monitors.
func (s *Service) Open(ctx context.Context, tx pgx.Tx, in OpenInput) (uuid.UUID, bool, error) {
	if in.OrganizationID == uuid.Nil || in.ProjectID == uuid.Nil || in.SourceID == uuid.Nil {
		return uuid.Nil, false, fmt.Errorf("%w: organization_id, project_id, and source_id are required", ErrInvalidInput)
	}
	switch in.SourceType {
	case SourceAlertRule, SourceMonitor, SourceIssue, SourcePlatform:
	default:
		return uuid.Nil, false, fmt.Errorf("%w: invalid source_type %q", ErrInvalidInput, in.SourceType)
	}
	dedupKey := strings.TrimSpace(in.DedupKey)
	title := strings.TrimSpace(redaction.ScrubString(in.Title))
	if dedupKey == "" || len(dedupKey) > 256 || title == "" {
		return uuid.Nil, false, fmt.Errorf("%w: dedup_key and title are required", ErrInvalidInput)
	}
	title = textutil.Truncate(title, 256)
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if sev == "" {
		sev = SeverityWarning
	}
	switch sev {
	case SeverityInfo, SeverityWarning, SeverityCritical:
	default:
		return uuid.Nil, false, fmt.Errorf("%w: invalid severity %q", ErrInvalidInput, in.Severity)
	}
	policy := strings.ToLower(strings.TrimSpace(in.ReopenPolicy))
	if policy == "" {
		policy = ReopenPolicyReopen
	}
	if policy != ReopenPolicyReopen && policy != ReopenPolicyNewIncident {
		return uuid.Nil, false, fmt.Errorf("%w: invalid reopen_policy %q", ErrInvalidInput, in.ReopenPolicy)
	}
	occurredAt := in.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = s.clk.Now().UTC()
	}

	// 1. Check for an already-active (open or acknowledged) incident with the same dedup_key.
	var existingID uuid.UUID
	var status, before, after string
	err := tx.QueryRow(ctx, `
		SELECT id, status, severity
		FROM incidents
		WHERE organization_id = $1
		  AND dedup_key = $2
		  AND status IN ('open', 'acknowledged')
		FOR UPDATE
	`, in.OrganizationID, dedupKey).Scan(&existingID, &status, &before)
	if err == nil {
		if uErr := tx.QueryRow(ctx, `
			UPDATE incidents
			SET last_occurred_at = GREATEST(last_occurred_at, $3),
			    occurrence_count = occurrence_count + 1,
			    severity = CASE
			        WHEN $4 = 'critical' OR severity = 'critical' THEN 'critical'
			        WHEN $4 = 'warning'  OR severity = 'warning'  THEN 'warning'
			        ELSE 'info'
			    END,
			    updated_at = now()
			WHERE organization_id = $1 AND id = $2
			RETURNING severity
		`, in.OrganizationID, existingID, occurredAt, sev).Scan(&after); uErr != nil {
			return uuid.Nil, false, fmt.Errorf("update incident: %w", uErr)
		}
		if status == StatusOpen && after != before {
			// It got worse: the policy may only cover it now.
			return existingID, false, startEscalationTx(ctx, tx, in.OrganizationID, existingID, after, false, s.clk.Now())
		}
		return existingID, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, fmt.Errorf("lookup active incident: %w", err)
	}

	// 2. If reopen_policy == "reopen", check whether a resolved incident can be reopened.
	if policy == ReopenPolicyReopen {
		var resolvedID uuid.UUID
		var prevPolicy string
		rErr := tx.QueryRow(ctx, `
			SELECT id, reopen_policy
			FROM incidents
			WHERE organization_id = $1
			  AND dedup_key = $2
			  AND status = 'resolved'
			ORDER BY resolved_at DESC NULLS LAST, updated_at DESC
			LIMIT 1
			FOR UPDATE
		`, in.OrganizationID, dedupKey).Scan(&resolvedID, &prevPolicy)
		if rErr == nil && prevPolicy == ReopenPolicyReopen {
			if _, uErr := tx.Exec(ctx, `
				UPDATE incidents
				SET status = 'open',
				    resolved_at = NULL,
				    acknowledged_at = NULL,
				    severity = $3,
				    last_occurred_at = GREATEST(last_occurred_at, $4),
				    occurrence_count = occurrence_count + 1,
				    updated_at = now()
				WHERE organization_id = $1 AND id = $2
			`, in.OrganizationID, resolvedID, sev, occurredAt); uErr != nil {
				return uuid.Nil, false, fmt.Errorf("reopen incident: %w", uErr)
			}
			if eErr := appendEventTx(ctx, tx, in.OrganizationID, resolvedID, EventReopened, nil, "Incident reopened on recurring condition.", map[string]any{"source_type": in.SourceType}); eErr != nil {
				return uuid.Nil, false, eErr
			}
			return resolvedID, false, startEscalationTx(ctx, tx, in.OrganizationID, resolvedID, sev, true, s.clk.Now())
		}
		if rErr != nil && !errors.Is(rErr, pgx.ErrNoRows) {
			return uuid.Nil, false, fmt.Errorf("lookup resolved incident: %w", rErr)
		}
	}

	// 3. Create new incident + append "opened" timeline entry.
	newID, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("generate incident uuid: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO incidents (
			id, organization_id, project_id, environment_id,
			source_type, source_id, dedup_key, title, severity,
			status, reopen_policy, linked_issue_id,
			opened_at, last_occurred_at, occurrence_count
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, $7, $8, $9,
			'open', $10, $11,
			$12, $12, 1
		)
	`, newID, in.OrganizationID, in.ProjectID, in.EnvironmentID,
		in.SourceType, in.SourceID, dedupKey, title, sev,
		policy, in.LinkedIssueID, occurredAt); err != nil {
		return uuid.Nil, false, fmt.Errorf("insert incident: %w", err)
	}
	if err := appendEventTx(ctx, tx, in.OrganizationID, newID, EventOpened, nil, title, map[string]any{
		"source_type": in.SourceType,
		"severity":    sev,
	}); err != nil {
		return uuid.Nil, false, err
	}
	return newID, true, startEscalationTx(ctx, tx, in.OrganizationID, newID, sev, true, s.clk.Now())
}

// Recover resolves an active incident matching (organization_id, dedup_key)
// inside the caller's transaction and appends a "resolved" event to its timeline.
// It returns the incident, or uuid.Nil when none was active.
// Satisfies docs/plans/fases-3-a-10.md §3 contract for Dev B monitors.
func (s *Service) Recover(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (uuid.UUID, error) {
	if organizationID == uuid.Nil || strings.TrimSpace(dedupKey) == "" {
		return uuid.Nil, fmt.Errorf("%w: organization_id and dedup_key are required", ErrInvalidInput)
	}
	if at.IsZero() {
		at = s.clk.Now().UTC()
	} else {
		at = at.UTC()
	}

	var incID uuid.UUID
	err := tx.QueryRow(ctx, `
		UPDATE incidents
		SET status = 'resolved',
		    resolved_at = $3,
		    updated_at = now()
		WHERE organization_id = $1
		  AND dedup_key = $2
		  AND status IN ('open', 'acknowledged')
		RETURNING id
	`, organizationID, strings.TrimSpace(dedupKey), at).Scan(&incID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil // idempotent when already resolved or absent
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("recover incident: %w", err)
	}
	return incID, appendEventTx(ctx, tx, organizationID, incID, EventResolved, nil, "Automatically resolved on condition recovery.", map[string]any{"auto_recovered": true})
}

// ResolveBySourceTx resolves every active incident of a source that was
// disabled, changed or deleted, and returns them.
func ResolveBySourceTx(ctx context.Context, tx pgx.Tx, organizationID, sourceID uuid.UUID, reason string, at time.Time) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		UPDATE incidents SET status = 'resolved', resolved_at = $3, updated_at = now()
		WHERE organization_id = $1 AND source_id = $2 AND status IN ('open', 'acknowledged')
		RETURNING id
	`, organizationID, sourceID, at.UTC())
	if err != nil {
		return nil, fmt.Errorf("resolve incidents of source: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("resolve incidents of source: %w", err)
	}
	for _, id := range ids {
		if err := appendEventTx(ctx, tx, organizationID, id, EventResolved, nil, reason, nil); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// InMaintenance reports whether scope falls inside an active, non-cancelled
// maintenance window at instant `at`.
// Satisfies docs/plans/fases-3-a-10.md §3 contract for Dev B monitors.
func (s *Service) InMaintenance(ctx context.Context, tx pgx.Tx, scope Scope, at time.Time) (bool, error) {
	if at.IsZero() {
		at = s.clk.Now()
	}
	return InMaintenanceTx(ctx, tx, scope, at)
}

// InMaintenanceTx is InMaintenance for callers without a Service.
func InMaintenanceTx(ctx context.Context, tx pgx.Tx, scope Scope, at time.Time) (bool, error) {
	if scope.OrganizationID == uuid.Nil {
		return false, fmt.Errorf("%w: organization_id is required", ErrInvalidInput)
	}
	at = at.UTC()
	var projArg *uuid.UUID
	if scope.ProjectID != uuid.Nil {
		p := scope.ProjectID
		projArg = &p
	}
	var active bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM maintenance_windows mw
			WHERE mw.organization_id = $1
			  AND mw.cancelled_at IS NULL
			  AND mw.starts_at <= $2
			  AND mw.ends_at > $2
			  AND (mw.project_id IS NULL OR mw.project_id = $3)
			  AND (mw.environment_id IS NULL OR mw.environment_id = $4)
		)
	`, scope.OrganizationID, at, projArg, scope.EnvironmentID).Scan(&active)
	return active, err
}

// IsSilenced reports whether an active, non-cancelled silence covers the given
// scope, optional alert rule ID, and label set at instant `at`.
// Applies to BOTH Phase 4 metric alerts AND Phase 2 error alerts!
func (s *Service) IsSilenced(ctx context.Context, tx pgx.Tx, scope Scope, ruleID *uuid.UUID, labels map[string]string, at time.Time) (bool, error) {
	if at.IsZero() {
		at = s.clk.Now()
	}
	return IsSilencedTx(ctx, tx, scope, ruleID, labels, at)
}

// IsSilencedTx is IsSilenced for callers without a Service.
func IsSilencedTx(ctx context.Context, tx pgx.Tx, scope Scope, ruleID *uuid.UUID, labels map[string]string, at time.Time) (bool, error) {
	if scope.OrganizationID == uuid.Nil {
		return false, fmt.Errorf("%w: organization_id is required", ErrInvalidInput)
	}
	at = at.UTC()
	var projArg *uuid.UUID
	if scope.ProjectID != uuid.Nil {
		p := scope.ProjectID
		projArg = &p
	}
	if labels == nil {
		labels = map[string]string{}
	}
	lblJSON, err := json.Marshal(labels)
	if err != nil {
		return false, err
	}
	var active bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM silences sl
			WHERE sl.organization_id = $1
			  AND sl.cancelled_at IS NULL
			  AND sl.starts_at <= $2
			  AND sl.ends_at > $2
			  AND (sl.project_id IS NULL OR sl.project_id = $3)
			  AND (sl.environment_id IS NULL OR sl.environment_id = $4)
			  AND (sl.alert_rule_id IS NULL OR sl.alert_rule_id = $5)
			  AND ($6::jsonb @> sl.match_labels)
		)
	`, scope.OrganizationID, at, projArg, scope.EnvironmentID, ruleID, lblJSON).Scan(&active)
	return active, err
}

// RecordNotificationEvent appends a notification_sent / notification_failed /
// notification_suppressed event to the incident's append-only timeline.
func (s *Service) RecordNotificationEvent(ctx context.Context, tx pgx.Tx, organizationID, incidentID uuid.UUID, eventType, channel, detail string) error {
	switch eventType {
	case EventNotificationSent, EventNotificationFailed, EventNotificationSuppressed:
	default:
		return fmt.Errorf("%w: invalid notification event type %q", ErrInvalidInput, eventType)
	}
	return appendEventTx(ctx, tx, organizationID, incidentID, eventType, nil, redaction.ScrubString(detail), map[string]any{
		"channel": channel,
	})
}

func appendEventTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, incID uuid.UUID,
	eventType string,
	actorUserID *uuid.UUID,
	body string,
	metadata map[string]any,
) error {
	evID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate incident_event uuid: %w", err)
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	metaBytes, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("marshal incident_event metadata: %w", err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO incident_events (id, organization_id, incident_id, event_type, actor_user_id, body, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, evID, orgID, incID, eventType, actorUserID, body, metaBytes)
	return err
}

func (s *Service) authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if s.authz == nil {
		return nil
	}
	_, err := s.authz.Authorize(ctx, tenantID, actor, perm)
	switch {
	case errors.Is(err, organizations.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, organizations.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, organizations.ErrMFASetupRequired):
		return ErrMFARequired
	default:
		return err
	}
}

func (s *Service) writeAuditTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, actor organizations.Actor, action, resourceType, resourceID string, meta map[string]any) error {
	aid, err := uuid.NewV7()
	if err != nil {
		return err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}
	reqID := strings.TrimSpace(actor.RequestID)
	if reqID == "" {
		reqID = "req_internal"
	}
	if meta == nil {
		meta = map[string]any{}
	}
	metaBytes, _ := json.Marshal(meta)
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			id, organization_id, actor_type, actor_id, action,
			resource_type, resource_id, result, ip_prefix, user_agent, request_id, changes
		) VALUES ($1, $2, 'user', $3, $4, $5, $6, 'success', $7, $8, $9, $10)
	`, aid, orgID, actorPtr, action, resourceType, resourceID, actor.IPPrefix, actor.UserAgent, reqID, metaBytes)
	return err
}

// ListIncidents returns cursor-paginated incidents for an organization.
func (s *Service) ListIncidents(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID, status, severity string, limit int) ([]Incident, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	var projPtr *uuid.UUID
	if projectID != "" {
		u, pErr := uuid.Parse(projectID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		projPtr = &u
	}

	var list []Incident
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, organization_id, project_id, environment_id,
			       source_type, source_id, dedup_key, title, severity, status,
			       reopen_policy, assigned_to, linked_issue_id,
			       opened_at, acknowledged_at, resolved_at, last_occurred_at,
			       occurrence_count, created_at, updated_at
			FROM incidents
			WHERE organization_id = $1
			  AND ($2::uuid IS NULL OR project_id = $2)
			  AND ($3 = '' OR status = $3)
			  AND ($4 = '' OR severity = $4)
			ORDER BY opened_at DESC, id DESC
			LIMIT $5
		`, orgUUID, projPtr, status, severity, limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		list = make([]Incident, 0)
		for rows.Next() {
			inc, sErr := scanIncident(rows)
			if sErr != nil {
				return sErr
			}
			list = append(list, inc)
		}
		return rows.Err()
	})
	return list, err
}

// GetIncident retrieves a single incident scoped to tenantID.
func (s *Service) GetIncident(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID string) (Incident, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return Incident{}, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	var out Incident
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		out, err = GetTx(ctx, tx, orgUUID, incUUID)
		return err
	})
	return out, err
}

const selectIncident = `
	SELECT id, organization_id, project_id, environment_id,
	       source_type, source_id, dedup_key, title, severity, status,
	       reopen_policy, assigned_to, linked_issue_id,
	       opened_at, acknowledged_at, resolved_at, last_occurred_at,
	       occurrence_count, created_at, updated_at
	FROM incidents`

// GetTx returns an incident of the organization, or ErrNotFound.
func GetTx(ctx context.Context, tx pgx.Tx, organizationID, id uuid.UUID) (Incident, error) {
	return oneIncident(tx.QueryRow(ctx, selectIncident+` WHERE organization_id = $1 AND id = $2`, organizationID, id))
}

// OpenByKeyTx returns the incident with that key that nobody acknowledged or
// resolved yet, or ErrNotFound.
func OpenByKeyTx(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string) (Incident, error) {
	return oneIncident(tx.QueryRow(ctx, selectIncident+` WHERE organization_id = $1 AND dedup_key = $2 AND status = 'open'`, organizationID, dedupKey))
}

func oneIncident(row pgx.Row) (Incident, error) {
	inc, err := scanIncident(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, ErrNotFound
	}
	return inc, err
}

// ListIncidentEvents returns the append-only timeline of an incident.
func (s *Service) ListIncidentEvents(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID string) ([]IncidentEvent, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var events []IncidentEvent
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM incidents WHERE organization_id = $1 AND id = $2)`, orgUUID, incUUID).Scan(&exists); qErr != nil {
			return qErr
		}
		if !exists {
			return ErrNotFound
		}
		rows, qErr := tx.Query(ctx, `
			SELECT id, incident_id, event_type, actor_user_id, body, metadata, created_at
			FROM incident_events
			WHERE organization_id = $1 AND incident_id = $2
			ORDER BY created_at ASC, id ASC
			LIMIT 500
		`, orgUUID, incUUID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		events = make([]IncidentEvent, 0)
		for rows.Next() {
			var (
				ev        IncidentEvent
				id, iid   uuid.UUID
				actorID   *uuid.UUID
				metaBytes []byte
			)
			if sErr := rows.Scan(&id, &iid, &ev.EventType, &actorID, &ev.Body, &metaBytes, &ev.CreatedAt); sErr != nil {
				return sErr
			}
			ev.ID = id.String()
			ev.IncidentID = iid.String()
			if actorID != nil {
				as := actorID.String()
				ev.ActorUserID = &as
			}
			ev.Metadata = map[string]any{}
			if len(metaBytes) > 0 {
				_ = json.Unmarshal(metaBytes, &ev.Metadata)
			}
			events = append(events, ev)
		}
		return rows.Err()
	})
	return events, err
}

// Acknowledge transitions an open incident to acknowledged, audits the change,
// appends to incident_events, and publishes an SSE incident.updated event.
func (s *Service) Acknowledge(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID string) (Incident, error) {
	return s.transitionStatus(ctx, tenantID, actor, incidentID, StatusAcknowledged)
}

// Resolve transitions an open or acknowledged incident to resolved.
func (s *Service) Resolve(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID string) (Incident, error) {
	return s.transitionStatus(ctx, tenantID, actor, incidentID, StatusResolved)
}

func (s *Service) transitionStatus(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID, targetStatus string) (Incident, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Incident{}, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}
	now := s.clk.Now().UTC()

	var updated Incident
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var curStatus string
		if qErr := tx.QueryRow(ctx, `SELECT status FROM incidents WHERE organization_id = $1 AND id = $2 FOR UPDATE`, orgUUID, incUUID).Scan(&curStatus); qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return qErr
		}
		if targetStatus == StatusAcknowledged && curStatus != StatusOpen {
			return fmt.Errorf("%w: cannot acknowledge incident in status %q", ErrInvalidState, curStatus)
		}
		if targetStatus == StatusResolved && curStatus == StatusResolved {
			return fmt.Errorf("%w: incident is already resolved", ErrInvalidState)
		}

		var sqlStmt, evType, auditAction string
		if targetStatus == StatusAcknowledged {
			sqlStmt = `UPDATE incidents SET status = 'acknowledged', acknowledged_at = $3, updated_at = now() WHERE organization_id = $1 AND id = $2 RETURNING id, organization_id, project_id, environment_id, source_type, source_id, dedup_key, title, severity, status, reopen_policy, assigned_to, linked_issue_id, opened_at, acknowledged_at, resolved_at, last_occurred_at, occurrence_count, created_at, updated_at`
			evType = EventAcknowledged
			auditAction = "incident.acknowledged"
		} else {
			sqlStmt = `UPDATE incidents SET status = 'resolved', resolved_at = $3, updated_at = now() WHERE organization_id = $1 AND id = $2 RETURNING id, organization_id, project_id, environment_id, source_type, source_id, dedup_key, title, severity, status, reopen_policy, assigned_to, linked_issue_id, opened_at, acknowledged_at, resolved_at, last_occurred_at, occurrence_count, created_at, updated_at`
			evType = EventResolved
			auditAction = "incident.resolved"
		}
		inc, sErr := scanIncident(tx.QueryRow(ctx, sqlStmt, orgUUID, incUUID, now))
		if sErr != nil {
			return sErr
		}
		if eErr := appendEventTx(ctx, tx, orgUUID, incUUID, evType, actorPtr, "", map[string]any{"from_status": curStatus, "to_status": targetStatus}); eErr != nil {
			return eErr
		}
		if aErr := s.writeAuditTx(ctx, tx, orgUUID, actor, auditAction, "incident", incUUID.String(), map[string]any{"from_status": curStatus, "to_status": targetStatus}); aErr != nil {
			return aErr
		}
		updated = inc
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	s.publishPostCommit(ctx, "incident.updated", updated)
	return updated, nil
}

// Assign assigns (or unassigns when assigneeID == "") an incident to an org member.
func (s *Service) Assign(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID, assigneeID string) (Incident, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Incident{}, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	var assigneePtr *uuid.UUID
	if strings.TrimSpace(assigneeID) != "" {
		u, pErr := uuid.Parse(assigneeID)
		if pErr != nil {
			return Incident{}, ErrInvalidInput
		}
		assigneePtr = &u
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var updated Incident
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if assigneePtr != nil {
			var isMember bool
			if mErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE organization_id = $1 AND user_id = $2 AND status = 'active')`, orgUUID, *assigneePtr).Scan(&isMember); mErr != nil {
				return mErr
			}
			if !isMember {
				return fmt.Errorf("%w: assignee is not an active organization member", ErrInvalidInput)
			}
		}
		inc, sErr := scanIncident(tx.QueryRow(ctx, `
			UPDATE incidents SET assigned_to = $3, updated_at = now()
			WHERE organization_id = $1 AND id = $2
			RETURNING id, organization_id, project_id, environment_id, source_type, source_id, dedup_key, title, severity, status, reopen_policy, assigned_to, linked_issue_id, opened_at, acknowledged_at, resolved_at, last_occurred_at, occurrence_count, created_at, updated_at
		`, orgUUID, incUUID, assigneePtr))
		if errors.Is(sErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if sErr != nil {
			return sErr
		}
		if eErr := appendEventTx(ctx, tx, orgUUID, incUUID, EventAssigned, actorPtr, "", map[string]any{"assigned_to": assigneeID}); eErr != nil {
			return eErr
		}
		if aErr := s.writeAuditTx(ctx, tx, orgUUID, actor, "incident.assigned", "incident", incUUID.String(), map[string]any{"assigned_to": assigneeID}); aErr != nil {
			return aErr
		}
		updated = inc
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	s.publishPostCommit(ctx, "incident.updated", updated)
	return updated, nil
}

// AddNote appends a redacted operator note to the incident timeline.
func (s *Service) AddNote(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID, body string) (IncidentEvent, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return IncidentEvent{}, err
	}
	cleanBody := strings.TrimSpace(redaction.ScrubString(body))
	if cleanBody == "" || len(cleanBody) > 4000 {
		return IncidentEvent{}, fmt.Errorf("%w: note body must be 1..4000 characters", ErrInvalidInput)
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return IncidentEvent{}, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return IncidentEvent{}, ErrInvalidInput
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}
	evID, err := uuid.NewV7()
	if err != nil {
		return IncidentEvent{}, err
	}

	var out IncidentEvent
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM incidents WHERE organization_id = $1 AND id = $2)`, orgUUID, incUUID).Scan(&exists); qErr != nil {
			return qErr
		}
		if !exists {
			return ErrNotFound
		}
		var createdAt time.Time
		if iErr := tx.QueryRow(ctx, `
			INSERT INTO incident_events (id, organization_id, incident_id, event_type, actor_user_id, body, metadata)
			VALUES ($1, $2, $3, 'note', $4, $5, '{}'::jsonb)
			RETURNING created_at
		`, evID, orgUUID, incUUID, actorPtr, cleanBody).Scan(&createdAt); iErr != nil {
			return iErr
		}
		out = IncidentEvent{
			ID:         evID.String(),
			IncidentID: incUUID.String(),
			EventType:  EventNote,
			Body:       cleanBody,
			Metadata:   map[string]any{},
			CreatedAt:  createdAt.UTC(),
		}
		if actorPtr != nil {
			as := actorPtr.String()
			out.ActorUserID = &as
		}
		return nil
	})
	return out, err
}

// LinkIssue links a Phase 2 error issue in the same organization to an incident.
func (s *Service) LinkIssue(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, incidentID, issueID string) (Incident, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Incident{}, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	incUUID, err := uuid.Parse(incidentID)
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	issUUID, err := uuid.Parse(issueID)
	if err != nil {
		return Incident{}, ErrInvalidInput
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var updated Incident
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var issueExists bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM issues WHERE organization_id = $1 AND id = $2)`, orgUUID, issUUID).Scan(&issueExists); qErr != nil {
			return qErr
		}
		if !issueExists {
			return ErrNotFound
		}
		inc, sErr := scanIncident(tx.QueryRow(ctx, `
			UPDATE incidents SET linked_issue_id = $3, updated_at = now()
			WHERE organization_id = $1 AND id = $2
			RETURNING id, organization_id, project_id, environment_id, source_type, source_id, dedup_key, title, severity, status, reopen_policy, assigned_to, linked_issue_id, opened_at, acknowledged_at, resolved_at, last_occurred_at, occurrence_count, created_at, updated_at
		`, orgUUID, incUUID, issUUID))
		if errors.Is(sErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if sErr != nil {
			return sErr
		}
		if eErr := appendEventTx(ctx, tx, orgUUID, incUUID, EventIssueLinked, actorPtr, "", map[string]any{"issue_id": issUUID.String()}); eErr != nil {
			return eErr
		}
		if aErr := s.writeAuditTx(ctx, tx, orgUUID, actor, "incident.issue_linked", "incident", incUUID.String(), map[string]any{"issue_id": issUUID.String()}); aErr != nil {
			return aErr
		}
		updated = inc
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	s.publishPostCommit(ctx, "incident.updated", updated)
	return updated, nil
}

// CreateSilence creates a scoped alert silence.
func (s *Service) CreateSilence(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID, envID, ruleID *string, matchLabels map[string]string, reason string, startsAt, endsAt time.Time) (Silence, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Silence{}, err
	}
	reason = strings.TrimSpace(redaction.ScrubString(reason))
	if reason == "" || utf8.RuneCountInString(reason) > 512 || !endsAt.After(startsAt) {
		return Silence{}, fmt.Errorf("%w: valid reason and ends_at > starts_at are required", ErrInvalidInput)
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return Silence{}, ErrInvalidInput
	}
	projUUID, err := parseOptUUID(projectID)
	if err != nil {
		return Silence{}, ErrInvalidInput
	}
	envUUID, err := parseOptUUID(envID)
	if err != nil {
		return Silence{}, ErrInvalidInput
	}
	ruleUUID, err := parseOptUUID(ruleID)
	if err != nil {
		return Silence{}, ErrInvalidInput
	}
	if matchLabels == nil {
		matchLabels = map[string]string{}
	}
	lblJSON, err := json.Marshal(matchLabels)
	if err != nil {
		return Silence{}, ErrInvalidInput
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Silence{}, err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var out Silence
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if qErr := checkScopeTx(ctx, tx, orgUUID, projUUID, envUUID, ruleUUID); qErr != nil {
			return qErr
		}
		var createdAt time.Time
		if qErr := tx.QueryRow(ctx, `
			INSERT INTO silences (id, organization_id, project_id, environment_id, alert_rule_id, match_labels, reason, starts_at, ends_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING created_at
		`, id, orgUUID, projUUID, envUUID, ruleUUID, lblJSON, reason, startsAt.UTC(), endsAt.UTC(), actorPtr).Scan(&createdAt); qErr != nil {
			return qErr
		}
		out = Silence{
			ID:             id.String(),
			OrganizationID: orgUUID.String(),
			ProjectID:      projectID,
			EnvironmentID:  envID,
			AlertRuleID:    ruleID,
			MatchLabels:    matchLabels,
			Reason:         reason,
			StartsAt:       startsAt.UTC(),
			EndsAt:         endsAt.UTC(),
			CreatedAt:      createdAt.UTC(),
		}
		if actorPtr != nil {
			as := actorPtr.String()
			out.CreatedBy = &as
		}
		return s.writeAuditTx(ctx, tx, orgUUID, actor, "silence.created", "silence", out.ID, map[string]any{
			"project_id": projUUID, "environment_id": envUUID, "alert_rule_id": ruleUUID, "match_labels": matchLabels,
			"reason": reason, "starts_at": out.StartsAt, "ends_at": out.EndsAt,
		})
	})
	return out, err
}

// ListSilences lists silences for an organization.
func (s *Service) ListSilences(ctx context.Context, tenantID database.TenantID, actor organizations.Actor) ([]Silence, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	var out []Silence
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, organization_id, project_id, environment_id, alert_rule_id,
			       match_labels, reason, starts_at, ends_at, created_by, cancelled_at, created_at
			FROM silences
			WHERE organization_id = $1
			ORDER BY created_at DESC
			LIMIT 200
		`, orgUUID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		out = make([]Silence, 0)
		for rows.Next() {
			var (
				sl               Silence
				id, oid          uuid.UUID
				pid, eid, rid, c *uuid.UUID
				lblBytes         []byte
			)
			if sErr := rows.Scan(&id, &oid, &pid, &eid, &rid, &lblBytes, &sl.Reason, &sl.StartsAt, &sl.EndsAt, &c, &sl.CancelledAt, &sl.CreatedAt); sErr != nil {
				return sErr
			}
			sl.ID = id.String()
			sl.OrganizationID = oid.String()
			sl.ProjectID = uuidToStrPtr(pid)
			sl.EnvironmentID = uuidToStrPtr(eid)
			sl.AlertRuleID = uuidToStrPtr(rid)
			sl.CreatedBy = uuidToStrPtr(c)
			sl.MatchLabels = map[string]string{}
			_ = json.Unmarshal(lblBytes, &sl.MatchLabels)
			out = append(out, sl)
		}
		return rows.Err()
	})
	return out, err
}

// CancelSilence cancels an active silence.
func (s *Service) CancelSilence(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, silenceID string) error {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return ErrInvalidInput
	}
	sUUID, err := uuid.Parse(silenceID)
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		tag, qErr := tx.Exec(ctx, `
			UPDATE silences SET cancelled_at = now()
			WHERE organization_id = $1 AND id = $2 AND cancelled_at IS NULL
		`, orgUUID, sUUID)
		if qErr != nil {
			return qErr
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return s.writeAuditTx(ctx, tx, orgUUID, actor, "silence.cancelled", "silence", sUUID.String(), nil)
	})
}

// CreateMaintenanceWindow creates a scoped maintenance window.
func (s *Service) CreateMaintenanceWindow(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID, envID *string, title, description string, startsAt, endsAt time.Time) (MaintenanceWindow, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return MaintenanceWindow{}, err
	}
	title = strings.TrimSpace(redaction.ScrubString(title))
	description = strings.TrimSpace(redaction.ScrubString(description))
	if title == "" || utf8.RuneCountInString(title) > 160 || !endsAt.After(startsAt) {
		return MaintenanceWindow{}, fmt.Errorf("%w: valid title and ends_at > starts_at are required", ErrInvalidInput)
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return MaintenanceWindow{}, ErrInvalidInput
	}
	projUUID, err := parseOptUUID(projectID)
	if err != nil {
		return MaintenanceWindow{}, ErrInvalidInput
	}
	envUUID, err := parseOptUUID(envID)
	if err != nil {
		return MaintenanceWindow{}, ErrInvalidInput
	}
	id, err := uuid.NewV7()
	if err != nil {
		return MaintenanceWindow{}, err
	}
	actorUUID, _ := uuid.Parse(actor.UserID)
	var actorPtr *uuid.UUID
	if actorUUID != uuid.Nil {
		actorPtr = &actorUUID
	}

	var out MaintenanceWindow
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if qErr := checkScopeTx(ctx, tx, orgUUID, projUUID, envUUID, nil); qErr != nil {
			return qErr
		}
		var createdAt time.Time
		if qErr := tx.QueryRow(ctx, `
			INSERT INTO maintenance_windows (id, organization_id, project_id, environment_id, title, description, starts_at, ends_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING created_at
		`, id, orgUUID, projUUID, envUUID, title, description, startsAt.UTC(), endsAt.UTC(), actorPtr).Scan(&createdAt); qErr != nil {
			return qErr
		}
		out = MaintenanceWindow{
			ID:             id.String(),
			OrganizationID: orgUUID.String(),
			ProjectID:      projectID,
			EnvironmentID:  envID,
			Title:          title,
			Description:    description,
			StartsAt:       startsAt.UTC(),
			EndsAt:         endsAt.UTC(),
			CreatedBy:      uuidToStrPtr(actorPtr),
			CreatedAt:      createdAt.UTC(),
		}
		return s.writeAuditTx(ctx, tx, orgUUID, actor, "maintenance_window.created", "maintenance_window", out.ID, map[string]any{
			"project_id": projUUID, "environment_id": envUUID, "title": title, "starts_at": out.StartsAt, "ends_at": out.EndsAt,
		})
	})
	return out, err
}

// ListMaintenanceWindows lists maintenance windows for an organization.
func (s *Service) ListMaintenanceWindows(ctx context.Context, tenantID database.TenantID, actor organizations.Actor) ([]MaintenanceWindow, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	var out []MaintenanceWindow
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, organization_id, project_id, environment_id,
			       title, description, starts_at, ends_at, created_by, cancelled_at, created_at
			FROM maintenance_windows
			WHERE organization_id = $1
			ORDER BY starts_at DESC
			LIMIT 200
		`, orgUUID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		out = make([]MaintenanceWindow, 0)
		for rows.Next() {
			var (
				mw           MaintenanceWindow
				id, oid      uuid.UUID
				pid, eid, cb *uuid.UUID
			)
			if sErr := rows.Scan(&id, &oid, &pid, &eid, &mw.Title, &mw.Description, &mw.StartsAt, &mw.EndsAt, &cb, &mw.CancelledAt, &mw.CreatedAt); sErr != nil {
				return sErr
			}
			mw.ID = id.String()
			mw.OrganizationID = oid.String()
			mw.ProjectID = uuidToStrPtr(pid)
			mw.EnvironmentID = uuidToStrPtr(eid)
			mw.CreatedBy = uuidToStrPtr(cb)
			out = append(out, mw)
		}
		return rows.Err()
	})
	return out, err
}

// CancelMaintenanceWindow cancels an active maintenance window.
func (s *Service) CancelMaintenanceWindow(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, windowID string) error {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return err
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return ErrInvalidInput
	}
	wUUID, err := uuid.Parse(windowID)
	if err != nil {
		return ErrInvalidInput
	}
	return database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		tag, qErr := tx.Exec(ctx, `
			UPDATE maintenance_windows SET cancelled_at = now()
			WHERE organization_id = $1 AND id = $2 AND cancelled_at IS NULL
		`, orgUUID, wUUID)
		if qErr != nil {
			return qErr
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return s.writeAuditTx(ctx, tx, orgUUID, actor, "maintenance_window.cancelled", "maintenance_window", wUUID.String(), nil)
	})
}

func (s *Service) publishPostCommit(ctx context.Context, evType string, inc Incident) {
	if s.publisher == nil {
		return
	}
	envID := ""
	if inc.EnvironmentID != nil {
		envID = *inc.EnvironmentID
	}
	s.publisher.PublishIncidentEvent(ctx, StreamEvent{
		OrganizationID: inc.OrganizationID,
		Type:           evType,
		ResourceID:     inc.ID,
		ProjectID:      inc.ProjectID,
		EnvironmentID:  envID,
		Severity:       inc.Severity,
		Status:         inc.Status,
		OccurredAt:     s.clk.Now().UTC(),
	})
}

type incidentScanner interface {
	Scan(dest ...any) error
}

func scanIncident(row incidentScanner) (Incident, error) {
	var (
		inc              Incident
		id, oid, pid, si uuid.UUID
		eid, at, li      *uuid.UUID
	)
	if err := row.Scan(
		&id, &oid, &pid, &eid,
		&inc.SourceType, &si, &inc.DedupKey, &inc.Title, &inc.Severity, &inc.Status,
		&inc.ReopenPolicy, &at, &li,
		&inc.OpenedAt, &inc.AcknowledgedAt, &inc.ResolvedAt, &inc.LastOccurredAt,
		&inc.OccurrenceCount, &inc.CreatedAt, &inc.UpdatedAt,
	); err != nil {
		return Incident{}, err
	}
	inc.ID = id.String()
	inc.OrganizationID = oid.String()
	inc.ProjectID = pid.String()
	inc.SourceID = si.String()
	inc.EnvironmentID = uuidToStrPtr(eid)
	inc.AssignedTo = uuidToStrPtr(at)
	inc.LinkedIssueID = uuidToStrPtr(li)
	return inc, nil
}

func parseOptUUID(raw *string) (*uuid.UUID, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	u, err := uuid.Parse(strings.TrimSpace(*raw))
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func uuidToStrPtr(u *uuid.UUID) *string {
	if u == nil {
		return nil
	}
	s := u.String()
	return &s
}

// checkScopeTx makes sure that a silence or a window covers something that
// exists in the organization, with an environment of the same project.
func checkScopeTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, projectID, envID, ruleID *uuid.UUID) error {
	var ok bool
	if err := tx.QueryRow(ctx, `
		SELECT ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM projects WHERE organization_id = $1 AND id = $2))
		   AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM environments
				WHERE organization_id = $1 AND id = $3 AND ($2::uuid IS NULL OR project_id = $2)))
		   AND ($4::uuid IS NULL
				OR EXISTS (SELECT 1 FROM alert_rules WHERE organization_id = $1 AND id = $4)
				OR EXISTS (SELECT 1 FROM metric_alert_rules WHERE organization_id = $1 AND id = $4))
	`, orgID, projectID, envID, ruleID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: the project, environment or alert rule does not exist", ErrInvalidInput)
	}
	return nil
}
