// Package dashboards stores the dashboards users build (README §7.4). It keeps
// only what to show; the data comes from the endpoints of each source, with
// their own permissions and limits.
package dashboards

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// MaxPerOrganization limits the dashboards of an organization.
const MaxPerOrganization = 50

// Errors the HTTP handler turns into API errors.
var (
	ErrInvalidInput  = errors.New("dashboards: invalid input")
	ErrNotFound      = errors.New("dashboards: not found")
	ErrForbidden     = errors.New("dashboards: forbidden")
	ErrMFARequired   = errors.New("dashboards: mfa setup required")
	ErrQuotaExceeded = errors.New("dashboards: limit reached")
	// ErrStale means somebody else changed the dashboard since it was read.
	ErrStale = errors.New("dashboards: revision is not the current one")
)

// Authorizer checks the caller's permission in the organization.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Service manages saved dashboards.
type Service struct {
	pool  *pgxpool.Pool
	authz Authorizer
	clk   clock.Clock
}

// NewService returns a Service.
func NewService(pool *pgxpool.Pool, authz Authorizer, clk clock.Clock) *Service {
	return &Service{pool: pool, authz: authz, clk: clk}
}

func (s *Service) inTenant(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission,
	fn func(q *sqlcgen.Queries, org pgtype.UUID) error,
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
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error { return fn(sqlcgen.New(tx), org) })
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// List returns the dashboards of the organization.
func (s *Service) List(ctx context.Context, tenant database.TenantID, actor organizations.Actor) (list []sqlcgen.Dashboard, err error) {
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(q *sqlcgen.Queries, org pgtype.UUID) (err error) {
		list, err = q.ListDashboards(ctx, org)
		return err
	})
	return list, err
}

// Get returns one dashboard.
func (s *Service) Get(ctx context.Context, tenant database.TenantID, actor organizations.Actor, dashboardID string) (d sqlcgen.Dashboard, err error) {
	id, err := parseID(dashboardID)
	if err != nil {
		return d, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectRead, func(q *sqlcgen.Queries, org pgtype.UUID) (err error) {
		d, err = q.GetDashboard(ctx, sqlcgen.GetDashboardParams{OrganizationID: org, ID: id})
		return err
	})
	return d, err
}

// Create saves a new dashboard, of a project or (projectID empty) of the
// whole organization.
func (s *Service) Create(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID, name string, config []byte) (d sqlcgen.Dashboard, err error) {
	name, stored, err := check(name, config)
	if err != nil {
		return d, err
	}
	user, err := parseID(actor.UserID)
	if err != nil {
		return d, ErrForbidden
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(q *sqlcgen.Queries, org pgtype.UUID) error {
		var project pgtype.UUID
		if projectID != "" {
			if project, err = parseID(projectID); err != nil {
				return ErrNotFound
			}
			if _, err := q.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{OrganizationID: org, ID: project}); err != nil {
				return err
			}
		}
		if err := q.LockOrganizationQuota(ctx, sqlcgen.LockOrganizationQuotaParams{Resource: "dashboards", OrganizationID: org}); err != nil {
			return err
		}
		n, err := q.CountDashboardsByOrg(ctx, org)
		if err != nil {
			return err
		}
		if n >= MaxPerOrganization {
			return ErrQuotaExceeded
		}
		d, err = q.CreateDashboard(ctx, sqlcgen.CreateDashboardParams{
			ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, OrganizationID: org, ProjectID: project,
			Name: name, Config: stored, CreatedBy: user, Now: s.now(),
		})
		if err != nil {
			return err
		}
		return audit(ctx, q, actor, d, "dashboard.created")
	})
	return d, err
}

// Update replaces name and config if revision is still the current one.
func (s *Service) Update(ctx context.Context, tenant database.TenantID, actor organizations.Actor, dashboardID string, revision int, name string, config []byte) (d sqlcgen.Dashboard, err error) {
	name, stored, err := check(name, config)
	if err != nil {
		return d, err
	}
	id, err := parseID(dashboardID)
	if err != nil {
		return d, ErrNotFound
	}
	err = s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(q *sqlcgen.Queries, org pgtype.UUID) error {
		cur, err := q.GetDashboard(ctx, sqlcgen.GetDashboardParams{OrganizationID: org, ID: id})
		if err != nil {
			return err
		}
		if int(cur.Revision) != revision {
			return ErrStale
		}
		d, err = q.UpdateDashboard(ctx, sqlcgen.UpdateDashboardParams{
			OrganizationID: org, ID: id, Revision: cur.Revision, Name: name, Config: stored, UpdatedAt: s.now(),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStale
		}
		if err != nil {
			return err
		}
		return audit(ctx, q, actor, d, "dashboard.updated")
	})
	return d, err
}

// Delete removes a dashboard.
func (s *Service) Delete(ctx context.Context, tenant database.TenantID, actor organizations.Actor, dashboardID string) error {
	id, err := parseID(dashboardID)
	if err != nil {
		return ErrNotFound
	}
	return s.inTenant(ctx, tenant, actor, organizations.PermProjectUpdate, func(q *sqlcgen.Queries, org pgtype.UUID) error {
		d, err := q.GetDashboard(ctx, sqlcgen.GetDashboardParams{OrganizationID: org, ID: id})
		if err != nil {
			return err
		}
		if _, err := q.DeleteDashboard(ctx, sqlcgen.DeleteDashboardParams{OrganizationID: org, ID: id}); err != nil {
			return err
		}
		return audit(ctx, q, actor, d, "dashboard.deleted")
	})
}

func (s *Service) now() pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}
}

func check(name string, config []byte) (string, []byte, error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 120 {
		return "", nil, fmt.Errorf("%w: name must have 1 to 120 characters", ErrInvalidInput)
	}
	c, err := Parse(config)
	if err != nil {
		return "", nil, err
	}
	stored, err := json.Marshal(c)
	return name, stored, err
}

func audit(ctx context.Context, q *sqlcgen.Queries, actor organizations.Actor, d sqlcgen.Dashboard, action string) error {
	user, err := parseID(actor.UserID)
	if err != nil {
		return ErrForbidden
	}
	changes, err := json.Marshal(map[string]any{"name": d.Name, "revision": d.Revision})
	if err != nil {
		return err
	}
	requestID := strings.TrimSpace(actor.RequestID)
	if requestID == "" {
		requestID = "internal"
	}
	resource := d.ID.String()
	return q.InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID: pgtype.UUID{Bytes: uuid.New(), Valid: true}, OrganizationID: d.OrganizationID, ActorType: "user", ActorID: user,
		Action: action, ResourceType: "dashboard", ResourceID: &resource, Result: "success",
		IpPrefix: actor.IPPrefix, UserAgent: actor.UserAgent, RequestID: requestID, Changes: changes,
	})
}

func parseID(s string) (pgtype.UUID, error) {
	u, err := uuid.Parse(s)
	if err != nil || len(s) != 36 {
		return pgtype.UUID{}, fmt.Errorf("%w: invalid id", ErrInvalidInput)
	}
	return pgtype.UUID{Bytes: u, Valid: true}, nil
}
