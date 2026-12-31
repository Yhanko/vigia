package issues

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

const (
	defaultPageLimit = 50
	maxPageLimit     = 100
)

// Authorizer checks tenant RBAC permissions inside WithTenantTx.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// IssueAlertEvent carries issue-state transition facts to the alert evaluator
// inside the same WithTenantTx (ADR-004 §3.3, TASKS 2.5).
type IssueAlertEvent struct {
	OrganizationID pgtype.UUID
	ProjectID      pgtype.UUID
	IssueID        pgtype.UUID
	IssueTitle     string
	IssueStatus    string
	Environment    string
	Level          string
	Tags           map[string]string
	IsNew          bool
	Regressed      bool
	EventCount     int64
	OccurredAt     time.Time
}

// AlertEvaluator evaluates new_issue and regression alert rules inside the
// caller's active WithTenantTx transaction.
type AlertEvaluator interface {
	EvaluateIssueAlertTx(ctx context.Context, tx pgx.Tx, ev IssueAlertEvent) error
}

// EventDeminifier synchronously deminifies stacktrace frames BEFORE grouping
// within a strict 500ms budget (TASKS 2.4, ADR-017 §7.4).
type EventDeminifier interface {
	DeminifyPayload(ctx context.Context, orgID, projectID string, payload json.RawMessage) json.RawMessage
}

// Issue is the domain representation of a grouped error issue.
type Issue struct {
	ID                    string
	OrganizationID        string
	ProjectID             string
	GroupingVersion       string
	Title                 string
	Culprit               string
	Level                 string
	Status                string
	AssignedTo            *string
	FirstSeen             time.Time
	LastSeen              time.Time
	ResolvedAt            *time.Time
	EventCount            int64
	AffectedUsersEstimate int64
	LastEnvironment       string
	LastRelease           string
	// ResolvedInRelease is set when the issue was resolved in a release: only
	// an event from a newer release regresses it (CTO #73).
	ResolvedInRelease *string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// Release is a project release seen in error events (TASKS 2.4, CTO #73).
type Release struct {
	Version    string
	FirstSeen  time.Time
	LastSeen   time.Time
	EventCount int64
}

// ProcessResult reports the outcome of processing a single error event.
type ProcessResult struct {
	IssueID   string
	EventID   string
	Duplicate bool
	IsNew     bool
	Regressed bool
}

// ListIssuesFilter defines query filters and cursor pagination for ListIssues.
type ListIssuesFilter struct {
	ProjectID      string
	Status         string
	Environment    string
	Release        string
	Level          string
	Search         string
	CursorLastSeen *time.Time
	CursorID       string
	Limit          int
}

// RetentionReport summarizes rows/chunks removed during a retention sweep.
type RetentionReport struct {
	DroppedEventChunks     int32
	DeletedEventIDs        int64
	DeletedIssues          int64
	DeletedUsage           int64
	DeletedSessions        int64
	DeletedUserTokens      int64
	DeletedAlertDispatches int64
	DeletedNotifications   int64
	DeletedLinkTokens      int64
	DeletedInvitations     int64
	DeletedSourcemaps      int64
	DeletedArtifactChunks  int64
	DeletedAuditLogs       int64
}

// Service implements error event processing, grouping, issue lifecycle,
// tenant-scoped reads, deletion, and retention sweeps (TASKS 2.3).
type Service struct {
	pool       *pgxpool.Pool
	q          *sqlcgen.Queries
	eventStore EventStore
	authz      Authorizer
	alertEval  AlertEvaluator
	deminifier EventDeminifier
	clk        clock.Clock
	logger     *slog.Logger
}

// ServiceConfig holds explicit dependencies for the issues Service.
type ServiceConfig struct {
	Pool           *pgxpool.Pool
	EventStore     EventStore
	Authorizer     Authorizer
	AlertEvaluator AlertEvaluator
	Deminifier     EventDeminifier
	Clock          clock.Clock
	Logger         *slog.Logger
}

// NewService constructs an issues Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("issues: pgx pool is required")
	}
	q := sqlcgen.New(cfg.Pool)
	es := cfg.EventStore
	if es == nil {
		es = NewPostgresEventStore(q)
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
		pool:       cfg.Pool,
		q:          q,
		eventStore: es,
		authz:      cfg.Authorizer,
		alertEval:  cfg.AlertEvaluator,
		deminifier: cfg.Deminifier,
		clk:        clk,
		logger:     logger,
	}, nil
}

// ProcessErrorEvent durably deduplicates, groups (v1), upserts the issue
// (with resolved -> regressed transition), and stores the event in a single
// WithTenantTx transaction. Strictly idempotent on repeated execution.
func (s *Service) ProcessErrorEvent(ctx context.Context, args ingestion.ProcessErrorEventArgs) (ProcessResult, error) {
	tid, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return ProcessResult{}, fmt.Errorf("%w: invalid organization_id", ErrInvalidInput)
	}
	orgUUID, err := parseUUID(args.OrganizationID)
	if err != nil {
		return ProcessResult{}, ErrInvalidInput
	}
	projUUID, err := parseUUID(args.ProjectID)
	if err != nil {
		return ProcessResult{}, ErrInvalidInput
	}
	if len(args.EventID) != 32 {
		return ProcessResult{}, fmt.Errorf("%w: invalid event_id", ErrInvalidInput)
	}

	receivedAt := args.ReceivedAt.UTC()
	if receivedAt.IsZero() {
		receivedAt = s.clk.Now().UTC()
	}
	env := strings.TrimSpace(args.Environment)
	if env == "" {
		env = "production"
	}

	payload := args.Payload
	if s.deminifier != nil {
		payload = s.deminifier.DeminifyPayload(ctx, args.OrganizationID, args.ProjectID, payload)
	}
	grp := ComputeGrouping(payload, receivedAt)
	grp.Release = clampRelease(grp.Release)
	tagsJSON, _ := json.Marshal(grp.Tags)

	var userInc int64
	if grp.HasUser {
		userInc = 1
	}

	var res ProcessResult
	res.EventID = args.EventID

	err = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)

		// 1. Durable dedup inside the same transaction (ADR-003 §3.4).
		_, dErr := qtx.InsertIssueEventDedupID(ctx, sqlcgen.InsertIssueEventDedupIDParams{
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
			EventID:        args.EventID,
			ReceivedAt:     pgtype.Timestamptz{Time: receivedAt, Valid: true},
		})
		if errors.Is(dErr, pgx.ErrNoRows) {
			res.Duplicate = true
			return nil
		}
		if dErr != nil {
			return fmt.Errorf("dedup event id: %w", dErr)
		}

		// 2. Capture prior status under row lock (CTO #50) and upsert issue atomically
		// (handles regression resolved -> regressed; ignored stays ignored).
		prevStatus, pErr := qtx.GetIssueStatusForUpdate(ctx, sqlcgen.GetIssueStatusForUpdateParams{
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
			Fingerprint:    grp.Fingerprint[:],
		})
		if pErr != nil && !errors.Is(pErr, pgx.ErrNoRows) {
			return fmt.Errorf("lock issue status: %w", pErr)
		}

		newIssueUUID := newPgUUID()
		issRow, uErr := qtx.UpsertIssue(ctx, sqlcgen.UpsertIssueParams{
			ID:                    newIssueUUID,
			OrganizationID:        orgUUID,
			ProjectID:             projUUID,
			Fingerprint:           grp.Fingerprint[:],
			GroupingVersion:       grp.GroupingVersion,
			Title:                 grp.Title,
			Culprit:               grp.Culprit,
			Level:                 grp.Level,
			FirstSeen:             pgtype.Timestamptz{Time: receivedAt, Valid: true},
			LastSeen:              pgtype.Timestamptz{Time: receivedAt, Valid: true},
			AffectedUsersEstimate: userInc,
			LastEnvironment:       env,
			LastRelease:           grp.Release,
		})
		if uErr != nil {
			return fmt.Errorf("upsert issue: %w", uErr)
		}

		// 3. Persist event via EventStore interface (ADR-003 §3.7).
		if err := s.eventStore.InsertTx(ctx, tx, InsertEventParams{
			ID:             newPgUUID(),
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
			IssueID:        issRow.ID,
			EventID:        args.EventID,
			Environment:    env,
			Release:        grp.Release,
			Level:          grp.Level,
			Platform:       grp.Platform,
			PayloadSize:    int32(len(payload)), //nolint:gosec // payload capped <= 1 MiB at ingestion
			ReceivedAt:     receivedAt,
			OccurredAt:     grp.OccurredAt,
			Tags:           tagsJSON,
			Payload:        payload,
			TraceID:        traceIDOf(payload),
		}); err != nil {
			return fmt.Errorf("insert issue event: %w", err)
		}

		// 3b. Track project release first_seen / last_seen / event_count (TASKS 2.4).
		if err := upsertReleaseTx(ctx, qtx, orgUUID, projUUID, grp.Release, receivedAt, 1); err != nil {
			return err
		}

		res.IssueID = issRow.ID.String()
		res.IsNew = issRow.IsNew
		res.Regressed = !issRow.IsNew && prevStatus == "resolved" && issRow.Status == "regressed"

		// 4. Evaluate new_issue / regression alert rules inside the SAME WithTenantTx (ADR-004 §3.3, TASKS 2.5).
		if s.alertEval != nil && (res.IsNew || res.Regressed) {
			if aErr := s.alertEval.EvaluateIssueAlertTx(ctx, tx, IssueAlertEvent{
				OrganizationID: orgUUID,
				ProjectID:      projUUID,
				IssueID:        issRow.ID,
				IssueTitle:     issRow.Title,
				IssueStatus:    issRow.Status,
				Environment:    env,
				Level:          grp.Level,
				Tags:           grp.Tags,
				IsNew:          res.IsNew,
				Regressed:      res.Regressed,
				EventCount:     1,
				OccurredAt:     grp.OccurredAt,
			}); aErr != nil {
				return fmt.Errorf("evaluate issue alerts: %w", aErr)
			}
		}
		return nil
	})
	return res, err
}

// ProcessErrorEventBatch processes a micro-batch of error events with per-issue
// aggregation inside a single WithTenantTx per organization (ADR-003 §3.2, CTO #53).
// Eliminates row-lock contention on hot fingerprints while preserving durable
// per-event deduplication, strict RLS tenant isolation, and exact IsNew/Regressed
// transition semantics.
func (s *Service) ProcessErrorEventBatch(ctx context.Context, batch []ingestion.ProcessErrorEventArgs) ([]ProcessResult, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	if len(batch) == 1 {
		r, err := s.ProcessErrorEvent(ctx, batch[0])
		if err != nil {
			return nil, err
		}
		return []ProcessResult{r}, nil
	}

	type preparedEvent struct {
		idx        int
		args       ingestion.ProcessErrorEventArgs
		tid        database.TenantID
		orgUUID    pgtype.UUID
		projUUID   pgtype.UUID
		receivedAt time.Time
		env        string
		grp        GroupingResult
		tagsJSON   []byte
		userInc    int64
	}

	results := make([]ProcessResult, len(batch))
	byOrg := make(map[string][]preparedEvent)
	orgOrder := make([]string, 0, 4)

	for i, args := range batch {
		tid, err := database.ParseTenantID(args.OrganizationID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid organization_id", ErrInvalidInput)
		}
		orgUUID, err := parseUUID(args.OrganizationID)
		if err != nil {
			return nil, ErrInvalidInput
		}
		projUUID, err := parseUUID(args.ProjectID)
		if err != nil {
			return nil, ErrInvalidInput
		}
		if len(args.EventID) != 32 {
			return nil, fmt.Errorf("%w: invalid event_id", ErrInvalidInput)
		}

		receivedAt := args.ReceivedAt.UTC()
		if receivedAt.IsZero() {
			receivedAt = s.clk.Now().UTC()
		}
		env := strings.TrimSpace(args.Environment)
		if env == "" {
			env = "production"
		}
		// Same order as ProcessErrorEvent: de-minify BEFORE grouping, so batched
		// events group and display by their original frames (ADR-017 §7.4).
		if s.deminifier != nil {
			args.Payload = s.deminifier.DeminifyPayload(ctx, args.OrganizationID, args.ProjectID, args.Payload)
		}
		grp := ComputeGrouping(args.Payload, receivedAt)
		grp.Release = clampRelease(grp.Release)
		tagsJSON, _ := json.Marshal(grp.Tags)
		var userInc int64
		if grp.HasUser {
			userInc = 1
		}

		results[i].EventID = args.EventID
		if _, exists := byOrg[args.OrganizationID]; !exists {
			orgOrder = append(orgOrder, args.OrganizationID)
		}
		byOrg[args.OrganizationID] = append(byOrg[args.OrganizationID], preparedEvent{
			idx:        i,
			args:       args,
			tid:        tid,
			orgUUID:    orgUUID,
			projUUID:   projUUID,
			receivedAt: receivedAt,
			env:        env,
			grp:        grp,
			tagsJSON:   tagsJSON,
			userInc:    userInc,
		})
	}
	sort.Strings(orgOrder)

	type issueKey struct {
		projectID   string
		fingerprint [32]byte
	}
	type issueAgg struct {
		key       issueKey
		orgUUID   pgtype.UUID
		projUUID  pgtype.UUID
		grp       GroupingResult
		env       string
		firstSeen time.Time
		lastSeen  time.Time
		count     int64
		userInc   int64
		events    []preparedEvent
	}

	for _, orgKey := range orgOrder {
		evs := byOrg[orgKey]
		tid := evs[0].tid

		err := database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
			qtx := s.q.WithTx(tx)

			// 1. Durable per-event deduplication inside the tenant transaction.
			aggMap := make(map[issueKey]*issueAgg)
			for _, ev := range evs {
				_, dErr := qtx.InsertIssueEventDedupID(ctx, sqlcgen.InsertIssueEventDedupIDParams{
					OrganizationID: ev.orgUUID,
					ProjectID:      ev.projUUID,
					EventID:        ev.args.EventID,
					ReceivedAt:     pgtype.Timestamptz{Time: ev.receivedAt, Valid: true},
				})
				if errors.Is(dErr, pgx.ErrNoRows) {
					results[ev.idx].Duplicate = true
					continue
				}
				if dErr != nil {
					return fmt.Errorf("dedup event id: %w", dErr)
				}

				k := issueKey{projectID: ev.args.ProjectID, fingerprint: ev.grp.Fingerprint}
				agg, ok := aggMap[k]
				if !ok {
					agg = &issueAgg{
						key:       k,
						orgUUID:   ev.orgUUID,
						projUUID:  ev.projUUID,
						grp:       ev.grp,
						env:       ev.env,
						firstSeen: ev.receivedAt,
						lastSeen:  ev.receivedAt,
					}
					aggMap[k] = agg
				}
				agg.count++
				agg.userInc += ev.userInc
				if ev.receivedAt.Before(agg.firstSeen) {
					agg.firstSeen = ev.receivedAt
				}
				if !ev.receivedAt.Before(agg.lastSeen) {
					agg.lastSeen = ev.receivedAt
					agg.env = ev.env
					if ev.grp.Release != "" {
						agg.grp.Release = ev.grp.Release
					}
					agg.grp.Level = ev.grp.Level
				}
				agg.events = append(agg.events, ev)
			}

			if len(aggMap) == 0 {
				return nil
			}

			// 2. Sort issue keys deterministically before FOR UPDATE locking to prevent deadlocks.
			aggs := make([]*issueAgg, 0, len(aggMap))
			for _, a := range aggMap {
				aggs = append(aggs, a)
			}
			sort.Slice(aggs, func(i, j int) bool {
				if aggs[i].key.projectID != aggs[j].key.projectID {
					return aggs[i].key.projectID < aggs[j].key.projectID
				}
				return bytes.Compare(aggs[i].key.fingerprint[:], aggs[j].key.fingerprint[:]) < 0
			})

			// 3. One UpsertIssueBatch per unique issue in the batch (ADR-003 §3.2).
			for _, agg := range aggs {
				prevStatus, pErr := qtx.GetIssueStatusForUpdate(ctx, sqlcgen.GetIssueStatusForUpdateParams{
					OrganizationID: agg.orgUUID,
					ProjectID:      agg.projUUID,
					Fingerprint:    agg.key.fingerprint[:],
				})
				if pErr != nil && !errors.Is(pErr, pgx.ErrNoRows) {
					return fmt.Errorf("lock issue status: %w", pErr)
				}

				issRow, uErr := qtx.UpsertIssueBatch(ctx, sqlcgen.UpsertIssueBatchParams{
					ID:                    newPgUUID(),
					OrganizationID:        agg.orgUUID,
					ProjectID:             agg.projUUID,
					Fingerprint:           agg.key.fingerprint[:],
					GroupingVersion:       agg.grp.GroupingVersion,
					Title:                 agg.grp.Title,
					Culprit:               agg.grp.Culprit,
					Level:                 agg.grp.Level,
					FirstSeen:             pgtype.Timestamptz{Time: agg.firstSeen, Valid: true},
					LastSeen:              pgtype.Timestamptz{Time: agg.lastSeen, Valid: true},
					AffectedUsersEstimate: agg.userInc,
					LastEnvironment:       agg.env,
					LastRelease:           agg.grp.Release,
					EventCount:            agg.count,
				})
				if uErr != nil {
					return fmt.Errorf("upsert issue batch: %w", uErr)
				}

				isRegressed := !issRow.IsNew && prevStatus == "resolved" && issRow.Status == "regressed"
				releaseCounts := make(map[string]int64)
				releaseFirst := make(map[string]time.Time)
				for _, ev := range agg.events {
					if ev.grp.Release == "" {
						continue
					}
					releaseCounts[ev.grp.Release]++
					if t, ok := releaseFirst[ev.grp.Release]; !ok || ev.receivedAt.Before(t) {
						releaseFirst[ev.grp.Release] = ev.receivedAt
					}
				}
				for rel, n := range releaseCounts {
					if err := upsertReleaseTx(ctx, qtx, agg.orgUUID, agg.projUUID, rel, releaseFirst[rel], n); err != nil {
						return err
					}
				}
				for j, ev := range agg.events {
					if err := s.eventStore.InsertTx(ctx, tx, InsertEventParams{
						ID:             newPgUUID(),
						OrganizationID: ev.orgUUID,
						ProjectID:      ev.projUUID,
						IssueID:        issRow.ID,
						EventID:        ev.args.EventID,
						Environment:    ev.env,
						Release:        ev.grp.Release,
						Level:          ev.grp.Level,
						Platform:       ev.grp.Platform,
						PayloadSize:    int32(len(ev.args.Payload)), //nolint:gosec // payload capped <= 1 MiB at ingestion
						ReceivedAt:     ev.receivedAt,
						OccurredAt:     ev.grp.OccurredAt,
						Tags:           ev.tagsJSON,
						Payload:        ev.args.Payload,
						TraceID:        traceIDOf(ev.args.Payload),
					}); err != nil {
						return fmt.Errorf("insert issue event: %w", err)
					}
					results[ev.idx].IssueID = issRow.ID.String()
					if j == 0 {
						results[ev.idx].IsNew = issRow.IsNew
						results[ev.idx].Regressed = isRegressed
					}
				}

				if s.alertEval != nil && (issRow.IsNew || isRegressed) {
					if aErr := s.alertEval.EvaluateIssueAlertTx(ctx, tx, IssueAlertEvent{
						OrganizationID: agg.orgUUID,
						ProjectID:      agg.projUUID,
						IssueID:        issRow.ID,
						IssueTitle:     issRow.Title,
						IssueStatus:    issRow.Status,
						Environment:    agg.env,
						Level:          agg.grp.Level,
						Tags:           agg.grp.Tags,
						IsNew:          issRow.IsNew,
						Regressed:      isRegressed,
						EventCount:     agg.count,
						OccurredAt:     agg.lastSeen,
					}); aErr != nil {
						return fmt.Errorf("evaluate issue alerts batch: %w", aErr)
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	return results, nil
}

// ListIssues lists issues in a project with filters and cursor pagination.
func (s *Service) ListIssues(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, f ListIssuesFilter) ([]Issue, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := parseUUID(f.ProjectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	limit := f.Limit
	if limit <= 0 || limit > maxPageLimit {
		limit = defaultPageLimit
	}

	params := sqlcgen.ListProjectIssuesParams{
		OrganizationID: orgUUID,
		ProjectID:      projUUID,
		Status:         nullString(f.Status),
		Environment:    nullString(f.Environment),
		Release:        nullString(f.Release),
		Level:          nullString(f.Level),
		Search:         nullString(f.Search),
		PageLimit:      int32(limit), //nolint:gosec // bounded <= 100
	}
	if f.CursorLastSeen != nil && f.CursorID != "" {
		cid, cErr := parseUUID(f.CursorID)
		if cErr != nil {
			return nil, ErrInvalidInput
		}
		params.CursorLastSeen = pgtype.Timestamptz{Time: f.CursorLastSeen.UTC(), Valid: true}
		params.CursorID = cid
	}

	var rows []sqlcgen.Issue
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var qErr error
		rows, qErr = s.q.WithTx(tx).ListProjectIssues(ctx, params)
		return qErr
	})
	if err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(rows))
	for _, r := range rows {
		out = append(out, mapIssue(r))
	}
	return out, nil
}

// GetIssue returns a single issue by ID (404 cross-tenant).
func (s *Service) GetIssue(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID string) (Issue, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return Issue{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return Issue{}, ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return Issue{}, ErrInvalidInput
	}

	var row sqlcgen.Issue
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		var qErr error
		row, qErr = s.q.WithTx(tx).GetIssueByID(ctx, sqlcgen.GetIssueByIDParams{
			OrganizationID: orgUUID,
			ID:             issUUID,
		})
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return qErr
	})
	if err != nil {
		return Issue{}, err
	}
	return mapIssue(row), nil
}

// ListIssueEvents returns cursor-paginated events for an issue via EventStore.
func (s *Service) ListIssueEvents(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID string, cursorReceivedAt *time.Time, cursorID string, limit int) ([]IssueEvent, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	if limit <= 0 || limit > maxPageLimit {
		limit = defaultPageLimit
	}

	var curUUIDPtr *pgtype.UUID
	if cursorReceivedAt != nil && cursorID != "" {
		cid, cErr := parseUUID(cursorID)
		if cErr != nil {
			return nil, ErrInvalidInput
		}
		curUUIDPtr = &cid
	}

	var events []IssueEvent
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		// Verify issue exists in this tenant (returns 404 cross-tenant).
		if _, qErr := s.q.WithTx(tx).GetIssueByID(ctx, sqlcgen.GetIssueByIDParams{
			OrganizationID: orgUUID,
			ID:             issUUID,
		}); qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return qErr
		}
		var lErr error
		events, lErr = s.eventStore.ListByIssueTx(ctx, tx, ListEventsFilter{
			OrganizationID:   orgUUID,
			IssueID:          issUUID,
			CursorReceivedAt: cursorReceivedAt,
			CursorID:         curUUIDPtr,
			Limit:            int32(limit), //nolint:gosec // bounded <= 100
		})
		return lErr
	})
	return events, err
}

// OccurrenceBucket counts an issue's events in one time bucket.
type OccurrenceBucket struct {
	Start time.Time
	Count int64
}

// GetOccurrences counts an issue's events per hour over the last 24 hours
// (rng "24h") or per day over the last 14 days (rng "14d"), oldest first,
// with empty buckets filled with zero (CTO #74). Another tenant's issue is 404.
func (s *Service) GetOccurrences(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID, rng string) ([]OccurrenceBucket, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	var (
		width   time.Duration
		buckets int
	)
	switch rng {
	case "", "24h":
		width, buckets = time.Hour, 24
	case "14d":
		width, buckets = 24*time.Hour, 14
	default:
		return nil, fmt.Errorf("%w: range must be 24h or 14d", ErrInvalidInput)
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return nil, ErrInvalidInput
	}

	// Buckets align to UTC hours or UTC midnights, the same as time_bucket.
	now := s.clk.Now().UTC()
	last := now.Truncate(width)
	first := last.Add(-time.Duration(buckets-1) * width)

	counts := make(map[int64]int64, buckets)
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if _, gErr := qtx.GetIssueByID(ctx, sqlcgen.GetIssueByIDParams{OrganizationID: orgUUID, ID: issUUID}); gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return gErr
		}
		rows, qErr := qtx.CountIssueEventsByBucket(ctx, sqlcgen.CountIssueEventsByBucketParams{
			OrganizationID: orgUUID,
			IssueID:        issUUID,
			BucketWidth:    pgtype.Interval{Microseconds: width.Microseconds(), Valid: true},
			Since:          pgtype.Timestamptz{Time: first, Valid: true},
		})
		if qErr != nil {
			return qErr
		}
		for _, r := range rows {
			counts[r.Bucket.Time.UTC().Truncate(width).Unix()] += r.Events
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]OccurrenceBucket, 0, buckets)
	for i := 0; i < buckets; i++ {
		start := first.Add(time.Duration(i) * width)
		out = append(out, OccurrenceBucket{Start: start, Count: counts[start.Unix()]})
	}
	return out, nil
}

// UpdateStatus transitions an issue to resolved, ignored, or unresolved.
func (s *Service) UpdateStatus(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID, status string) (Issue, error) {
	return s.updateStatus(ctx, tenantID, actor, issueID, status, "")
}

// ResolveInRelease resolves an issue "in release X": it stays resolved for
// events from X and older releases and regresses only on an event from a
// release first seen after X (business-defaults.md §6.1, CTO #73). The release
// must already exist in the issue's project (422 otherwise).
func (s *Service) ResolveInRelease(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID, release string) (Issue, error) {
	release = strings.TrimSpace(release)
	if release == "" || len(release) > 200 {
		return Issue{}, fmt.Errorf("%w: invalid release", ErrInvalidInput)
	}
	return s.updateStatus(ctx, tenantID, actor, issueID, "resolved", release)
}

// ListReleases lists a project's releases, most recently seen first, with
// keyset pagination on (last_seen, version).
func (s *Service) ListReleases(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, projectID string, cursorLastSeen *time.Time, cursorVersion string, limit int) ([]Release, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectRead); err != nil {
		return nil, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := parseUUID(projectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	if limit <= 0 || limit > maxPageLimit {
		limit = defaultPageLimit
	}
	params := sqlcgen.ListProjectReleasesPageParams{
		OrganizationID: orgUUID,
		ProjectID:      projUUID,
		PageLimit:      int32(limit), //nolint:gosec // bounded <= 100
	}
	if cursorLastSeen != nil && cursorVersion != "" {
		params.CursorLastSeen = pgtype.Timestamptz{Time: cursorLastSeen.UTC(), Valid: true}
		params.CursorVersion = &cursorVersion
	}
	var out []Release
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if _, pErr := qtx.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{OrganizationID: orgUUID, ID: projUUID}); pErr != nil {
			if errors.Is(pErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return pErr
		}
		rows, qErr := qtx.ListProjectReleasesPage(ctx, params)
		if qErr != nil {
			return qErr
		}
		out = make([]Release, 0, len(rows))
		for _, r := range rows {
			out = append(out, Release{
				Version:    r.Version,
				FirstSeen:  r.FirstSeen.Time.UTC(),
				LastSeen:   r.LastSeen.Time.UTC(),
				EventCount: r.EventCount,
			})
		}
		return nil
	})
	return out, err
}

func (s *Service) updateStatus(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID, status, inRelease string) (Issue, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Issue{}, err
	}
	switch status {
	case "resolved", "ignored", "unresolved":
	default:
		return Issue{}, ErrInvalidInput
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return Issue{}, ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return Issue{}, ErrInvalidInput
	}

	now := s.clk.Now().UTC()
	var resolvedAt pgtype.Timestamptz
	if status == "resolved" {
		resolvedAt = pgtype.Timestamptz{Time: now, Valid: true}
	}

	var row sqlcgen.Issue
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		var releasePtr *string
		if inRelease != "" {
			projID, pErr := qtx.GetIssueProject(ctx, sqlcgen.GetIssueProjectParams{OrganizationID: orgUUID, ID: issUUID})
			if errors.Is(pErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if pErr != nil {
				return pErr
			}
			if _, rErr := qtx.GetProjectRelease(ctx, sqlcgen.GetProjectReleaseParams{
				OrganizationID: orgUUID, ProjectID: projID, Version: inRelease,
			}); rErr != nil {
				if errors.Is(rErr, pgx.ErrNoRows) {
					return fmt.Errorf("%w: unknown release for this project", ErrInvalidInput)
				}
				return rErr
			}
			releasePtr = &inRelease
		}
		var qErr error
		row, qErr = qtx.UpdateIssueStatus(ctx, sqlcgen.UpdateIssueStatusParams{
			OrganizationID:    orgUUID,
			ID:                issUUID,
			Status:            status,
			ResolvedAt:        resolvedAt,
			UpdatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
			ResolvedInRelease: releasePtr,
		})
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qErr != nil {
			return qErr
		}
		meta := map[string]any{"status": status}
		if releasePtr != nil {
			meta["in_release"] = *releasePtr
		}
		return insertIssueAuditLog(ctx, qtx, orgUUID, actor, "issue."+status, issueID, meta)
	})
	if err != nil {
		return Issue{}, err
	}
	return mapIssue(row), nil
}

// Assign assigns (or unassigns when assigneeUserID == "") an issue to a user.
func (s *Service) Assign(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID, assigneeUserID string) (Issue, error) {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectUpdate); err != nil {
		return Issue{}, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return Issue{}, ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return Issue{}, ErrInvalidInput
	}
	var assigneeUUID pgtype.UUID
	if strings.TrimSpace(assigneeUserID) != "" {
		assigneeUUID, err = parseUUID(assigneeUserID)
		if err != nil {
			return Issue{}, ErrInvalidInput
		}
	}

	now := s.clk.Now().UTC()
	var row sqlcgen.Issue
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		// Validate that the assignee is an active member of this organization (CTO #48).
		// Non-existent users and users from other organizations produce the exact same
		// ErrInvalidAssignee error to prevent user-ID enumeration.
		if assigneeUUID.Valid {
			if _, mErr := qtx.GetMembershipByUser(ctx, sqlcgen.GetMembershipByUserParams{
				OrganizationID: orgUUID,
				UserID:         assigneeUUID,
			}); mErr != nil {
				if errors.Is(mErr, pgx.ErrNoRows) {
					return ErrInvalidAssignee
				}
				return mErr
			}
		}
		var qErr error
		row, qErr = qtx.AssignIssue(ctx, sqlcgen.AssignIssueParams{
			OrganizationID: orgUUID,
			ID:             issUUID,
			AssignedTo:     assigneeUUID,
			UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qErr != nil {
			return qErr
		}
		var assignedVal any
		if assigneeUUID.Valid {
			assignedVal = assigneeUUID.String()
		}
		return insertIssueAuditLog(ctx, qtx, orgUUID, actor, "issue.assigned", issueID, map[string]any{
			"assigned_to": assignedVal,
		})
	})
	if err != nil {
		return Issue{}, err
	}
	return mapIssue(row), nil
}

// DeleteIssue immediately deletes an issue and all of its events via EventStore
// (data subject erasure / ADR-009 §3.5).
func (s *Service) DeleteIssue(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, issueID string) error {
	if err := s.authorize(ctx, tenantID, actor, organizations.PermProjectDelete); err != nil {
		return err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return ErrInvalidInput
	}
	issUUID, err := parseUUID(issueID)
	if err != nil {
		return ErrInvalidInput
	}

	return database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		deletedEvents, err := s.eventStore.DeleteByIssueTx(ctx, tx, orgUUID, issUUID)
		if err != nil {
			return err
		}
		if _, err := qtx.DeleteIssue(ctx, sqlcgen.DeleteIssueParams{
			OrganizationID: orgUUID,
			ID:             issUUID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return insertIssueAuditLog(ctx, qtx, orgUUID, actor, "issue.deleted", issueID, map[string]any{
			"deleted_events": deletedEvents,
		})
	})
}

// RunRetentionSweep executes ADR-009 §3.5 retention policies in bounded batches
// (<= 5,000 rows per transaction, looping while any table hits the batch limit,
// capped at 5 minutes wall time per sweep, CTO #47).
func (s *Service) RunRetentionSweep(ctx context.Context) (RetentionReport, error) {
	const (
		batchLimit  int32 = 5000
		maxDuration       = 5 * time.Minute
	)
	now := s.clk.Now().UTC()
	deadline := time.Now().Add(maxDuration)
	var rep RetentionReport

	dropped, err := s.eventStore.DropOldChunks(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		return rep, fmt.Errorf("drop old issue_event chunks: %w", err)
	}
	rep.DroppedEventChunks = dropped

	for ctx.Err() == nil && time.Now().Before(deadline) {
		batch, bErr := s.q.PurgeRetentionBatch(ctx, sqlcgen.PurgeRetentionBatchParams{
			RefNow:     pgtype.Timestamptz{Time: now, Valid: true},
			BatchLimit: batchLimit,
		})
		if bErr != nil {
			return rep, fmt.Errorf("purge retention batch: %w", bErr)
		}
		rep.DeletedEventIDs += batch.DeletedEventIds
		rep.DeletedIssues += batch.DeletedIssues
		rep.DeletedUsage += batch.DeletedUsage
		rep.DeletedSessions += batch.DeletedSessions
		rep.DeletedUserTokens += batch.DeletedUserTokens
		rep.DeletedAlertDispatches += batch.DeletedAlertDispatches
		rep.DeletedNotifications += batch.DeletedNotifications
		rep.DeletedLinkTokens += batch.DeletedLinkTokens
		rep.DeletedInvitations += batch.DeletedInvitations
		rep.DeletedSourcemaps += batch.DeletedSourcemaps
		rep.DeletedArtifactChunks += batch.DeletedArtifactChunks

		limit64 := int64(batchLimit)
		if batch.DeletedEventIds < limit64 &&
			batch.DeletedIssues < limit64 &&
			batch.DeletedUsage < limit64 &&
			batch.DeletedSessions < limit64 &&
			batch.DeletedUserTokens < limit64 &&
			batch.DeletedAlertDispatches < limit64 &&
			batch.DeletedNotifications < limit64 &&
			batch.DeletedLinkTokens < limit64 &&
			batch.DeletedInvitations < limit64 &&
			batch.DeletedSourcemaps < limit64 &&
			batch.DeletedArtifactChunks < limit64 {
			break
		}
	}

	for ctx.Err() == nil && time.Now().Before(deadline) {
		auditDel, aErr := s.q.PurgeAuditLogs(ctx, batchLimit)
		if aErr != nil {
			return rep, fmt.Errorf("purge audit logs: %w", aErr)
		}
		rep.DeletedAuditLogs += auditDel
		if auditDel < int64(batchLimit) {
			break
		}
	}
	return rep, nil
}

func (s *Service) authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if s.authz == nil {
		return ErrForbidden
	}
	_, err := s.authz.Authorize(ctx, tenantID, actor, perm)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, organizations.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, organizations.ErrMFASetupRequired):
		return ErrMFARequired
	case errors.Is(err, organizations.ErrForbidden):
		return ErrForbidden
	default:
		return err
	}
}

// maxReleaseLen matches the CHECK on releases.version and
// issues.resolved_in_release.
const maxReleaseLen = 200

// upsertReleaseTx records a release seen in error events. Longer versions are
// cut to the column limit: a CHECK violation would abort the whole tenant
// transaction and lose the events with it.
// clampRelease trims a release version and cuts it to maxReleaseLen bytes on
// a UTF-8 boundary, so issues, events and releases all store the same value.
func clampRelease(release string) string {
	return textutil.Truncate(strings.TrimSpace(release), maxReleaseLen)
}

func upsertReleaseTx(ctx context.Context, qtx *sqlcgen.Queries, orgUUID, projUUID pgtype.UUID, release string, seenAt time.Time, count int64) error {
	release = clampRelease(release)
	if release == "" {
		return nil
	}
	if _, err := qtx.UpsertRelease(ctx, sqlcgen.UpsertReleaseParams{
		OrganizationID: orgUUID,
		ProjectID:      projUUID,
		Btrim:          release,
		FirstSeen:      pgtype.Timestamptz{Time: seenAt, Valid: true},
		EventCount:     count,
	}); err != nil {
		return fmt.Errorf("upsert release: %w", err)
	}
	return nil
}

func mapIssue(r sqlcgen.Issue) Issue {
	out := Issue{
		ID:                    r.ID.String(),
		OrganizationID:        r.OrganizationID.String(),
		ProjectID:             r.ProjectID.String(),
		GroupingVersion:       r.GroupingVersion,
		Title:                 r.Title,
		Culprit:               r.Culprit,
		Level:                 r.Level,
		Status:                r.Status,
		FirstSeen:             r.FirstSeen.Time.UTC(),
		LastSeen:              r.LastSeen.Time.UTC(),
		EventCount:            r.EventCount,
		AffectedUsersEstimate: r.AffectedUsersEstimate,
		LastEnvironment:       r.LastEnvironment,
		LastRelease:           r.LastRelease,
		CreatedAt:             r.CreatedAt.Time.UTC(),
		UpdatedAt:             r.UpdatedAt.Time.UTC(),
	}
	if r.AssignedTo.Valid {
		s := r.AssignedTo.String()
		out.AssignedTo = &s
	}
	if r.ResolvedAt.Valid {
		t := r.ResolvedAt.Time.UTC()
		out.ResolvedAt = &t
	}
	out.ResolvedInRelease = r.ResolvedInRelease
	return out
}

func parseUUID(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(strings.TrimSpace(s)); err != nil {
		return pgtype.UUID{}, err
	}
	return u, nil
}

func newPgUUID() pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(uuid.NewString())
	return u
}

func insertIssueAuditLog(
	ctx context.Context,
	qtx *sqlcgen.Queries,
	orgUUID pgtype.UUID,
	actor organizations.Actor,
	action string,
	issueID string,
	changes map[string]any,
) error {
	actorUUID, err := parseUUID(actor.UserID)
	if err != nil {
		return ErrInvalidInput
	}
	resID := issueID
	changesJSON, _ := json.Marshal(changes)
	reqID := strings.TrimSpace(actor.RequestID)
	if reqID == "" {
		reqID = "internal"
	}
	return qtx.InsertTenantAuditLog(ctx, sqlcgen.InsertTenantAuditLogParams{
		ID:             newPgUUID(),
		OrganizationID: orgUUID,
		ActorType:      "user",
		ActorID:        actorUUID,
		Action:         action,
		ResourceType:   "issue",
		ResourceID:     &resID,
		Result:         "success",
		IpPrefix:       actor.IPPrefix,
		UserAgent:      actor.UserAgent,
		RequestID:      reqID,
		Changes:        changesJSON,
	})
}

func nullString(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}
