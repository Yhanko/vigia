package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Limits of a search (ADR-022 §3.4 and §3.5).
const (
	maxPeriod         = 7 * 24 * time.Hour
	maxScanPeriod     = 24 * time.Hour // text and attributes have no index
	maxMapPeriod      = time.Hour
	maxPage           = 100
	maxTraceSpans     = 2000
	maxTraceErrors    = 50
	maxMapSpans       = 50_000
	maxSearchesPerOrg = 3
	mapCacheTTL       = time.Minute
	minTextLength     = 3
	maxTextLength     = 200
)

// queryTimeout is how long one search may run in PostgreSQL.
var queryTimeout = 3 * time.Second

// Errors of the read API.
var (
	ErrInvalidInput    = errors.New("invalid input")
	ErrInvalidPeriod   = errors.New("invalid period")
	ErrNotFound        = errors.New("telemetry: not found")
	ErrForbidden       = errors.New("telemetry: forbidden")
	ErrMFARequired     = errors.New("telemetry: mfa setup required")
	ErrTooExpensive    = errors.New("telemetry: query took too long")
	ErrTooManySearches = errors.New("telemetry: too many searches at the same time")
)

// Authorizer checks the permissions of a member.
type Authorizer interface {
	Authorize(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Service searches logs and traces.
type Service struct {
	pool   *pgxpool.Pool
	authz  Authorizer
	rdb    *redis.Client
	clk    clock.Clock
	logger *slog.Logger

	mu     sync.Mutex
	active map[string]int // searches running, by organization
}

// NewService returns a Service. rdb caches service maps and may be nil.
func NewService(pool *pgxpool.Pool, authz Authorizer, rdb *redis.Client, clk clock.Clock, logger *slog.Logger) *Service {
	return &Service{pool: pool, authz: authz, rdb: rdb, clk: clk, logger: logger, active: map[string]int{}}
}

// Period is [From, To).
type Period struct{ From, To time.Time }

func (p Period) validate(longest time.Duration) error {
	if !p.To.After(p.From) {
		return fmt.Errorf("%w: to must be after from", ErrInvalidPeriod)
	}
	if p.To.Sub(p.From) > longest {
		return fmt.Errorf("%w: at most %s between from and to", ErrInvalidPeriod, longest)
	}
	return nil
}

func (p Period) pg() (from, to pgtype.Timestamptz) {
	return pgtype.Timestamptz{Time: p.From, Valid: true}, pgtype.Timestamptz{Time: p.To, Valid: true}
}

// Position is where the next page starts.
type Position struct {
	Time time.Time
	ID   pgtype.UUID
}

func (p *Position) pg() (pgtype.Timestamptz, pgtype.UUID) {
	if p == nil {
		return pgtype.Timestamptz{}, pgtype.UUID{}
	}
	return pgtype.Timestamptz{Time: p.Time, Valid: true}, p.ID
}

// LogFilter selects logs. Zero values do not filter.
type LogFilter struct {
	Period
	MinSeverity    *int16
	Service        *string
	EnvironmentID  *string
	TraceID        []byte
	Text           *string
	AttributeKey   *string
	AttributeValue *string
	After          *Position
	Limit          int
}

// SearchLogs returns the logs of a project, newest first.
func (s *Service) SearchLogs(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, f LogFilter) (logs []sqlcgen.SearchLogsRow, err error) {
	longest := maxPeriod
	if f.Text != nil || f.AttributeKey != nil {
		longest = maxScanPeriod
	}
	if err := f.validate(longest); err != nil {
		return nil, err
	}
	if (f.AttributeKey == nil) != (f.AttributeValue == nil) {
		return nil, fmt.Errorf("%w: attributeKey and attributeValue go together", ErrInvalidInput)
	}
	if err := checkText(f.Service, f.AttributeKey, f.AttributeValue); err != nil {
		return nil, err
	}
	p := sqlcgen.SearchLogsParams{
		TraceID: f.TraceID, Service: f.Service, MinSeverity: f.MinSeverity,
		AttributeKey: f.AttributeKey, AttributeValue: f.AttributeValue, PageLimit: pageLimit(f.Limit),
	}
	p.FromTime, p.ToTime = f.pg()
	p.CursorTime, p.CursorID = f.After.pg()
	if f.Text != nil {
		if n := utf8.RuneCountInString(*f.Text); n < minTextLength || n > maxTextLength {
			return nil, fmt.Errorf("%w: q must have %d to %d characters", ErrInvalidInput, minTextLength, maxTextLength)
		}
		if err := checkText(f.Text); err != nil {
			return nil, err
		}
		like := "%" + likeEscaper.Replace(*f.Text) + "%"
		p.BodyLike = &like
	}
	if p.EnvironmentID, err = optionalID(f.EnvironmentID); err != nil {
		return nil, err
	}
	err = s.search(ctx, tenant, actor, projectID, longest == maxScanPeriod, func(q *sqlcgen.Queries, org, project pgtype.UUID) (err error) {
		p.OrganizationID, p.ProjectID = org, project
		logs, err = q.SearchLogs(ctx, p)
		return err
	})
	return logs, err
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// TraceFilter selects traces by their root span.
type TraceFilter struct {
	Period
	Service       *string
	EnvironmentID *string
	Failed        *bool
	MinDuration   *time.Duration
	After         *Position // ID holds the span id, see spanPosition
	Limit         int
}

// ListTraces returns the root spans of a project, newest first.
func (s *Service) ListTraces(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, f TraceFilter) (roots []sqlcgen.ListRootSpansRow, err error) {
	if err := f.validate(maxPeriod); err != nil {
		return nil, err
	}
	if err := checkText(f.Service); err != nil {
		return nil, err
	}
	p := sqlcgen.ListRootSpansParams{Service: f.Service, Failed: f.Failed, PageLimit: pageLimit(f.Limit)}
	p.FromTime, p.ToTime = f.pg()
	if f.After != nil {
		p.CursorTime = pgtype.Timestamptz{Time: f.After.Time, Valid: true}
		p.CursorSpanID = f.After.ID.Bytes[:8]
	}
	if f.MinDuration != nil {
		us := f.MinDuration.Microseconds()
		p.MinDurationUs = &us
	}
	if p.EnvironmentID, err = optionalID(f.EnvironmentID); err != nil {
		return nil, err
	}
	err = s.search(ctx, tenant, actor, projectID, false, func(q *sqlcgen.Queries, org, project pgtype.UUID) (err error) {
		p.OrganizationID, p.ProjectID = org, project
		roots, err = q.ListRootSpans(ctx, p)
		return err
	})
	return roots, err
}

// Trace is the spans of a trace, by start time, and the errors linked to it.
type Trace struct {
	Spans     []sqlcgen.GetTraceSpansRow
	Errors    []sqlcgen.ListTraceErrorsRow
	Truncated bool
}

// GetTrace returns a trace. It may cross projects of the organization.
func (s *Service) GetTrace(ctx context.Context, tenant database.TenantID, actor organizations.Actor, traceID []byte) (t Trace, err error) {
	err = s.search(ctx, tenant, actor, "", false, func(q *sqlcgen.Queries, org, _ pgtype.UUID) (err error) {
		if t.Spans, err = q.GetTraceSpans(ctx, sqlcgen.GetTraceSpansParams{OrganizationID: org, TraceID: traceID, SpanLimit: maxTraceSpans + 1}); err != nil {
			return err
		}
		t.Errors, err = q.ListTraceErrors(ctx, sqlcgen.ListTraceErrorsParams{OrganizationID: org, TraceID: traceID, ErrorLimit: maxTraceErrors})
		return err
	})
	if err != nil {
		return Trace{}, err
	}
	if len(t.Spans) == 0 && len(t.Errors) == 0 {
		return Trace{}, ErrNotFound
	}
	if len(t.Spans) > maxTraceSpans {
		t.Spans, t.Truncated = t.Spans[:maxTraceSpans], true
	}
	return t, nil
}

// ServiceMap is the services of a project and the calls between them.
type ServiceMap struct {
	Nodes     []sqlcgen.ServiceMapNodesRow `json:"nodes"`
	Edges     []sqlcgen.ServiceMapEdgesRow `json:"edges"`
	Truncated bool                         `json:"truncated"`
}

// ServiceMap computes the map of a period, to the minute.
func (s *Service) ServiceMap(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, period Period) (m ServiceMap, err error) {
	if err := period.validate(maxMapPeriod); err != nil {
		return m, err
	}
	period = Period{period.From.Truncate(time.Minute), period.To.Add(time.Minute - 1).Truncate(time.Minute)}
	key := fmt.Sprintf("telemetry:map:%s:%s:%d:%d", tenant, projectID, period.From.Unix(), period.To.Unix())
	from, to := period.pg()
	cached := false
	err = s.search(ctx, tenant, actor, projectID, false, func(q *sqlcgen.Queries, org, project pgtype.UUID) (err error) {
		if s.cachedMap(ctx, key, &m) {
			cached = true
			return nil
		}
		if m.Nodes, err = q.ServiceMapNodes(ctx, sqlcgen.ServiceMapNodesParams{
			OrganizationID: org, ProjectID: project, FromTime: from, ToTime: to, SpanLimit: maxMapSpans,
		}); err != nil {
			return err
		}
		m.Edges, err = q.ServiceMapEdges(ctx, sqlcgen.ServiceMapEdgesParams{
			OrganizationID: org, ProjectID: project, FromTime: from, ToTime: to, SpanLimit: maxMapSpans,
		})
		return err
	})
	if err != nil || cached {
		return m, err
	}
	var spans int64
	for _, n := range m.Nodes {
		spans += n.Spans
	}
	m.Truncated = spans >= maxMapSpans
	s.cacheMap(ctx, key, m)
	return m, nil
}

func (s *Service) cachedMap(ctx context.Context, key string, m *ServiceMap) bool {
	if s.rdb == nil {
		return false
	}
	raw, err := s.rdb.Get(ctx, key).Bytes()
	return err == nil && json.Unmarshal(raw, m) == nil
}

func (s *Service) cacheMap(ctx context.Context, key string, m ServiceMap) {
	if s.rdb == nil {
		return
	}
	raw, err := json.Marshal(m)
	if err == nil {
		err = s.rdb.Set(ctx, key, raw, mapCacheTTL).Err()
	}
	if err != nil {
		s.logger.WarnContext(ctx, "service map not cached", "error", err)
	}
}

// search authorizes the actor and runs fn read-only, with little time and few
// others at once, so no search can stop the database for everybody. Without a
// projectID, fn covers the organization. scan is for searches that must read
// every row of the period.
func (s *Service) search(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, scan bool,
	fn func(q *sqlcgen.Queries, org, project pgtype.UUID) error,
) error {
	if _, err := s.authz.Authorize(ctx, tenant, actor, organizations.PermTelemetryRead); err != nil {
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
	var org, project pgtype.UUID
	if err := org.Scan(tenant.String()); err != nil {
		return err
	}
	if projectID != "" {
		if err := project.Scan(projectID); err != nil {
			return ErrNotFound
		}
	}
	if !s.begin(tenant.String()) {
		return ErrTooManySearches
	}
	defer s.end(tenant.String())

	err := database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		// With custom plans, filters that were not given cost nothing and chunks
		// outside the period are not even opened.
		if _, err := tx.Exec(ctx, fmt.Sprintf(
			"SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = %d; SET LOCAL plan_cache_mode = force_custom_plan",
			queryTimeout.Milliseconds())); err != nil {
			return err
		}
		if scan {
			// An index scan reads one row at a time; a bitmap reads many at once
			// (cold, 50 000 rows: 6 s against 1 s).
			if _, err := tx.Exec(ctx, "SET LOCAL enable_indexscan = off"); err != nil {
				return err
			}
		}
		q := sqlcgen.New(tx)
		if projectID != "" {
			p, err := q.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{OrganizationID: org, ID: project})
			if err != nil {
				return err
			}
			if p.Status != "active" {
				return ErrNotFound
			}
		}
		return fn(q, org, project)
	})
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case errors.As(err, &pg) && pg.Code == "57014" && ctx.Err() == nil: // query_canceled
		return ErrTooExpensive
	}
	return err
}

func (s *Service) begin(org string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[org] >= maxSearchesPerOrg {
		return false
	}
	s.active[org]++
	return true
}

func (s *Service) end(org string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[org]--; s.active[org] <= 0 {
		delete(s.active, org)
	}
}

func pageLimit(n int) int32 { return int32(min(max(n, 1), maxPage)) + 1 } //nolint:gosec // G115: bounded here

func optionalID(s *string) (id pgtype.UUID, err error) {
	if s == nil {
		return id, nil
	}
	if err := id.Scan(*s); err != nil {
		return id, fmt.Errorf("%w: environmentId is not valid", ErrInvalidInput)
	}
	return id, nil
}

// checkText refuses what PostgreSQL cannot hold in a text.
func checkText(values ...*string) error {
	for _, v := range values {
		if v != nil && (strings.ContainsRune(*v, 0) || !utf8.ValidString(*v) || len(*v) > maxValueBytes) {
			return fmt.Errorf("%w: text with characters that are not valid", ErrInvalidInput)
		}
	}
	return nil
}
