package monitors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the production image has no zone files

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	// maxCheckTime bounds (retries+1) x timeout, so that a check always ends
	// before River's default job timeout of one minute.
	maxCheckTime = 45 * time.Second
	// MaxRange is the longest period of a results or uptime query, and what is kept.
	MaxRange = 31 * 24 * time.Hour
	// MaxResults is the most results one request returns.
	MaxResults = 500
	// manualWindow makes repeated clicks on "test" the same check.
	manualWindow = 10 * time.Second
)

// Settings are the fields a user can set.
type Settings struct {
	EnvironmentID     string // empty: none
	Name              string
	URL               string
	Method            string
	IntervalSeconds   int32
	TimeoutMS         int32
	Retries           int32
	ExpectedStatuses  []int32
	ExpectedContent   string
	FollowRedirects   bool
	FailureThreshold  int32
	RecoveryThreshold int32
	Severity          string
	Enabled           bool
}

// DefaultSettings returns the values used for what a request leaves out.
func DefaultSettings() Settings {
	return Settings{
		Method: "GET", IntervalSeconds: 60, TimeoutMS: 10_000, Retries: 1,
		FailureThreshold: 3, RecoveryThreshold: 2, Severity: "critical", Enabled: true,
	}
}

func (s *Settings) validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalidInput}, args...)...)
	}
	between := func(name string, v, lo, hi int32) error {
		if v < lo || v > hi {
			return invalid("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	s.Name = strings.TrimSpace(s.Name)
	if n := len([]rune(s.Name)); n < 1 || n > 120 {
		return invalid("name must have 1 to 120 characters")
	}
	s.URL = strings.TrimSpace(s.URL)
	// Only the shape: the address is checked by the fetcher at every request.
	if _, _, _, err := ssrf.ValidateURL(s.URL, ssrf.URLOptions{}); err != nil {
		var e *ssrf.Error
		if errors.As(err, &e) {
			return invalid("url: %s", e.Message)
		}
		return invalid("url is not valid")
	}
	if s.Method != "GET" && s.Method != "HEAD" {
		return invalid("method must be GET or HEAD")
	}
	if s.Severity != "warning" && s.Severity != "critical" {
		return invalid("severity must be warning or critical")
	}
	if err := errors.Join(
		between("intervalSeconds", s.IntervalSeconds, 60, 3600),
		between("timeoutMs", s.TimeoutMS, 1000, 30_000),
		between("retries", s.Retries, 0, 3),
		between("failureThreshold", s.FailureThreshold, 1, 10),
		between("recoveryThreshold", s.RecoveryThreshold, 1, 10),
	); err != nil {
		return err
	}
	if time.Duration(s.TimeoutMS)*time.Millisecond*time.Duration(s.Retries+1) > maxCheckTime {
		return invalid("timeoutMs times the number of attempts must not exceed %d seconds", int(maxCheckTime.Seconds()))
	}
	if len(s.ExpectedStatuses) > 20 {
		return invalid("expectedStatuses accepts at most 20 codes")
	}
	for _, c := range s.ExpectedStatuses {
		if c < 100 || c > 599 {
			return invalid("expectedStatuses must be HTTP status codes")
		}
	}
	if s.ExpectedStatuses == nil {
		s.ExpectedStatuses = []int32{}
	}
	if n := len([]rune(s.ExpectedContent)); n > 200 || strings.ContainsRune(s.ExpectedContent, 0) {
		return invalid("expectedContent must have at most 200 characters")
	}
	if s.ExpectedContent != "" && s.Method == "HEAD" {
		return invalid("expectedContent needs the GET method")
	}
	return nil
}

// Service manages monitors for the API.
type Service struct {
	pool      *pgxpool.Pool
	authz     Authorizer
	limiter   Limiter
	enqueuer  Enqueuer
	incidents Incidents
	clk       clock.Clock
}

// ServiceConfig holds the dependencies of Service. Incidents may be nil.
type ServiceConfig struct {
	Pool       *pgxpool.Pool
	Authorizer Authorizer
	Limiter    Limiter
	Enqueuer   Enqueuer
	Incidents  Incidents
	Clock      clock.Clock
}

// NewService returns a Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil || cfg.Authorizer == nil || cfg.Limiter == nil || cfg.Enqueuer == nil || cfg.Clock == nil {
		return nil, errors.New("monitors: pool, authorizer, limiter, enqueuer and clock are required")
	}
	if cfg.Incidents == nil {
		cfg.Incidents = noIncidents{}
	}
	return &Service{cfg.Pool, cfg.Authorizer, cfg.Limiter, cfg.Enqueuer, cfg.Incidents, cfg.Clock}, nil
}

// inTenant authorizes the actor and runs fn in a transaction of the organization.
func (s *Service) inTenant(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission,
	fn func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error,
) error {
	if _, err := s.authz.Authorize(ctx, tenant, actor, perm); err != nil {
		switch {
		case errors.Is(err, organizations.ErrNotFound):
			return ErrNotFound
		case errors.Is(err, organizations.ErrMFASetupRequired):
			return ErrMFARequired
		case errors.Is(err, organizations.ErrForbidden):
			return ErrForbidden
		}
		return err
	}
	org, err := parseID(tenant.String())
	if err != nil {
		return err
	}
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error { return fn(tx, sqlcgen.New(tx), org) })
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// List returns the monitors of a project.
func (s *Service) List(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string) (list []sqlcgen.Monitor, err error) {
	project, err := parseID(projectID)
	if err != nil {
		return nil, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) (err error) {
		if _, err := q.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{OrganizationID: org, ID: project}); err != nil {
			return err
		}
		list, err = q.ListProjectMonitors(ctx, sqlcgen.ListProjectMonitorsParams{OrganizationID: org, ProjectID: project})
		return err
	})
	return list, err
}

// Get returns one monitor.
func (s *Service) Get(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string) (m sqlcgen.Monitor, err error) {
	id, err := parseID(monitorID)
	if err != nil {
		return m, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) (err error) {
		m, err = q.GetMonitor(ctx, sqlcgen.GetMonitorParams{OrganizationID: org, ID: id})
		return err
	})
	return m, err
}

// Create adds a monitor; its first check runs within ScheduleInterval.
func (s *Service) Create(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, in Settings) (m sqlcgen.Monitor, err error) {
	if err := in.validate(); err != nil {
		return m, err
	}
	project, err := parseID(projectID)
	if err != nil {
		return m, ErrNotFound
	}
	user, err := parseID(actor.UserID)
	if err != nil {
		return m, ErrForbidden
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		if _, err := q.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{OrganizationID: org, ID: project}); err != nil {
			return err
		}
		env, err := environment(ctx, q, org, project, in.EnvironmentID)
		if err != nil {
			return err
		}
		reached, err := s.limiter.MonitorLimitReachedTx(ctx, tx, org)
		if err != nil {
			return err
		}
		if reached {
			return ErrQuotaExceeded
		}
		m, err = q.CreateMonitor(ctx, sqlcgen.CreateMonitorParams{
			ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, OrganizationID: org, ProjectID: project, EnvironmentID: env,
			Name: in.Name, Url: in.URL, Method: in.Method, IntervalSeconds: in.IntervalSeconds, TimeoutMs: in.TimeoutMS,
			Retries: in.Retries, ExpectedStatuses: in.ExpectedStatuses, ExpectedContent: optional(in.ExpectedContent),
			FollowRedirects: in.FollowRedirects, FailureThreshold: in.FailureThreshold, RecoveryThreshold: in.RecoveryThreshold,
			Severity: in.Severity, Enabled: in.Enabled, Now: s.now(), CreatedBy: user,
		})
		if err != nil {
			return err
		}
		return audit(ctx, q, actor, m, "monitor.created")
	})
	return m, err
}

// Update applies change to the current settings. A new URL, or being turned
// off, makes the state start again and closes the open incident.
func (s *Service) Update(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string, change func(*Settings)) (m sqlcgen.Monitor, err error) {
	id, err := parseID(monitorID)
	if err != nil {
		return m, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		cur, err := q.GetMonitorForUpdate(ctx, sqlcgen.GetMonitorForUpdateParams{OrganizationID: org, ID: id})
		if err != nil {
			return err
		}
		in := settingsOf(cur)
		change(&in)
		if err := in.validate(); err != nil {
			return err
		}
		env, err := environment(ctx, q, org, cur.ProjectID, in.EnvironmentID)
		if err != nil {
			return err
		}
		now := s.now()
		p := sqlcgen.UpdateMonitorParams{
			OrganizationID: org, ID: id, EnvironmentID: env, Name: in.Name, Url: in.URL, Method: in.Method,
			IntervalSeconds: in.IntervalSeconds, TimeoutMs: in.TimeoutMS, Retries: in.Retries, ExpectedStatuses: in.ExpectedStatuses,
			ExpectedContent: optional(in.ExpectedContent), FollowRedirects: in.FollowRedirects, FailureThreshold: in.FailureThreshold,
			RecoveryThreshold: in.RecoveryThreshold, Severity: in.Severity, Enabled: in.Enabled,
			State: cur.State, ConsecutiveFailures: cur.ConsecutiveFailures, ConsecutiveSuccesses: cur.ConsecutiveSuccesses,
			StateChangedAt: cur.StateChangedAt, NextCheckAt: cur.NextCheckAt, UpdatedAt: now,
		}
		if in.URL != cur.Url || in.Enabled != cur.Enabled {
			if err := s.closeIncident(ctx, tx, cur, "Resolved because the monitor was changed or disabled."); err != nil {
				return err
			}
			p.State, p.ConsecutiveFailures, p.ConsecutiveSuccesses, p.StateChangedAt, p.NextCheckAt = StatePending, 0, 0, now, now
		} else if in.IntervalSeconds != cur.IntervalSeconds {
			p.NextCheckAt = now
		}
		if m, err = q.UpdateMonitor(ctx, p); err != nil {
			return err
		}
		return audit(ctx, q, actor, m, "monitor.updated")
	})
	return m, err
}

// Delete removes a monitor and its results, and closes its open incident.
func (s *Service) Delete(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string) error {
	id, err := parseID(monitorID)
	if err != nil {
		return ErrNotFound
	}
	return s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		cur, err := q.GetMonitorForUpdate(ctx, sqlcgen.GetMonitorForUpdateParams{OrganizationID: org, ID: id})
		if err != nil {
			return err
		}
		if err := s.closeIncident(ctx, tx, cur, "Resolved because the monitor was deleted."); err != nil {
			return err
		}
		if _, err := q.DeleteMonitor(ctx, sqlcgen.DeleteMonitorParams{OrganizationID: org, ID: id}); err != nil {
			return err
		}
		return audit(ctx, q, actor, cur, "monitor.deleted")
	})
}

// Test enqueues one check now, also for a disabled monitor. The result shows
// up in Results at the returned time; it changes neither state nor uptime.
func (s *Service) Test(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string) (at time.Time, err error) {
	id, err := parseID(monitorID)
	if err != nil {
		return at, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(tx pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		m, err := q.GetMonitor(ctx, sqlcgen.GetMonitorParams{OrganizationID: org, ID: id})
		if err != nil {
			return err
		}
		at = s.clk.Now().UTC().Truncate(manualWindow)
		return s.enqueuer.EnqueueChecksTx(ctx, tx, []CheckArgs{{
			OrganizationID: tenant.String(), MonitorID: m.ID.String(), ScheduledAt: at, Manual: true,
		}})
	})
	return at, err
}

// Results returns the newest results of [from, to) and whether there are more.
func (s *Service) Results(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string, from, to time.Time, limit int32) (list []sqlcgen.MonitorCheckResult, more bool, err error) {
	if err := validRange(from, to); err != nil {
		return nil, false, err
	}
	if limit < 1 || limit > MaxResults {
		return nil, false, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxResults)
	}
	id, err := parseID(monitorID)
	if err != nil {
		return nil, false, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		if _, err := q.GetMonitor(ctx, sqlcgen.GetMonitorParams{OrganizationID: org, ID: id}); err != nil {
			return err
		}
		list, err = q.ListMonitorCheckResults(ctx, sqlcgen.ListMonitorCheckResultsParams{
			OrganizationID: org, MonitorID: id, FromTime: timestamptz(from), ToTime: timestamptz(to), RowLimit: limit + 1,
		})
		return err
	})
	if len(list) > int(limit) {
		list, more = list[:limit], true
	}
	return list, more, err
}

// Uptime is the availability of a monitor in a period: successful checks
// divided by checks made. Manual checks, checks in maintenance and periods
// without checks (monitor off, Vigia down) are left out, not counted as down.
type Uptime struct {
	Timezone string
	Checks   int
	UpChecks int
	Days     []sqlcgen.MonitorUptimeByDayRow // only days with checks; each starts at midnight in Timezone
}

// Uptime computes the availability in [from, to), split by day in timezone.
func (s *Service) Uptime(ctx context.Context, tenant database.TenantID, actor organizations.Actor, monitorID string, from, to time.Time, timezone string) (u Uptime, err error) {
	if err := validRange(from, to); err != nil {
		return u, err
	}
	if timezone == "" {
		timezone = "UTC"
	}
	// "Local" is a Go name, not a time zone.
	if _, err := time.LoadLocation(timezone); err != nil || timezone == "Local" {
		return u, fmt.Errorf("%w: timezone must be an IANA name such as Africa/Luanda", ErrInvalidInput)
	}
	id, err := parseID(monitorID)
	if err != nil {
		return u, ErrNotFound
	}
	u.Timezone = timezone
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(_ pgx.Tx, q *sqlcgen.Queries, org pgtype.UUID) error {
		if _, err := q.GetMonitor(ctx, sqlcgen.GetMonitorParams{OrganizationID: org, ID: id}); err != nil {
			return err
		}
		u.Days, err = q.MonitorUptimeByDay(ctx, sqlcgen.MonitorUptimeByDayParams{
			OrganizationID: org, MonitorID: id, FromTime: timestamptz(from), ToTime: timestamptz(to), Timezone: timezone,
		})
		return err
	})
	for _, d := range u.Days {
		u.Checks += int(d.Checks)
		u.UpChecks += int(d.UpChecks)
	}
	return u, err
}

func (s *Service) closeIncident(ctx context.Context, tx pgx.Tx, m sqlcgen.Monitor, reason string) error {
	if m.State != StateDown {
		return nil
	}
	if err := s.incidents.Close(ctx, tx, uuid.UUID(m.OrganizationID.Bytes), uuid.UUID(m.ID.Bytes), reason, s.clk.Now().UTC()); err != nil {
		return fmt.Errorf("close incident: %w", err)
	}
	return nil
}

func (s *Service) now() pgtype.Timestamptz { return timestamptz(s.clk.Now().UTC()) }

func settingsOf(m sqlcgen.Monitor) Settings {
	s := Settings{
		Name: m.Name, URL: m.Url, Method: m.Method, IntervalSeconds: m.IntervalSeconds, TimeoutMS: m.TimeoutMs, Retries: m.Retries,
		ExpectedStatuses: slices.Clone(m.ExpectedStatuses), FollowRedirects: m.FollowRedirects, FailureThreshold: m.FailureThreshold,
		RecoveryThreshold: m.RecoveryThreshold, Severity: m.Severity, Enabled: m.Enabled,
	}
	if m.EnvironmentID.Valid {
		s.EnvironmentID = m.EnvironmentID.String()
	}
	if m.ExpectedContent != nil {
		s.ExpectedContent = *m.ExpectedContent
	}
	return s
}

func environment(ctx context.Context, q *sqlcgen.Queries, org, project pgtype.UUID, id string) (pgtype.UUID, error) {
	if id == "" {
		return pgtype.UUID{}, nil
	}
	env, err := parseID(id)
	if err == nil {
		var found bool
		if found, err = q.EnvironmentInProject(ctx, sqlcgen.EnvironmentInProjectParams{OrganizationID: org, ProjectID: project, ID: env}); err != nil {
			return pgtype.UUID{}, err
		}
		if found {
			return env, nil
		}
	}
	return pgtype.UUID{}, fmt.Errorf("%w: environmentId is not an environment of this project", ErrInvalidInput)
}

func validRange(from, to time.Time) error {
	if !from.Before(to) || to.Sub(from) > MaxRange {
		return fmt.Errorf("%w: from must be before to, at most 31 days apart", ErrInvalidInput)
	}
	return nil
}

// audit records who changed what. Only the host of the URL is kept: paths and
// query strings may carry tokens.
func audit(ctx context.Context, q *sqlcgen.Queries, actor organizations.Actor, m sqlcgen.Monitor, action string) error {
	user, err := parseID(actor.UserID)
	if err != nil {
		return ErrForbidden
	}
	host := ""
	if u, err := url.Parse(m.Url); err == nil {
		host = u.Hostname()
	}
	changes, err := json.Marshal(map[string]any{
		"project_id": m.ProjectID.String(), "name": m.Name, "host": host, "enabled": m.Enabled,
		"interval_seconds": m.IntervalSeconds, "severity": m.Severity,
	})
	if err != nil {
		return err
	}
	requestID := strings.TrimSpace(actor.RequestID)
	if requestID == "" {
		requestID = "internal"
	}
	resource := m.ID.String()
	return q.InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, OrganizationID: m.OrganizationID, ActorType: "user", ActorID: user,
		Action: action, ResourceType: "monitor", ResourceID: &resource, Result: "success",
		IpPrefix: actor.IPPrefix, UserAgent: actor.UserAgent, RequestID: requestID, Changes: changes,
	})
}

func timestamptz(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func parseID(s string) (pgtype.UUID, error) {
	u, err := uuid.Parse(s)
	if err != nil || len(s) != 36 {
		return pgtype.UUID{}, fmt.Errorf("%w: invalid id", ErrInvalidInput)
	}
	return pgtype.UUID{Bytes: u, Valid: true}, nil
}

func parseIDs(orgID, id string) (org, parsed pgtype.UUID, err error) {
	if org, err = parseID(orgID); err != nil {
		return org, parsed, err
	}
	parsed, err = parseID(id)
	return org, parsed, err
}
