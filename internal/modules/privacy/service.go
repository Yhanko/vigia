package privacy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
)

// ExportTTL is how long a finished export can be downloaded.
const ExportTTL = 7 * 24 * time.Hour

const (
	maxSubjectLen   = 320 // longest valid e-mail address
	listLimit       = 50
	kindExport      = "export"
	kindErasure     = "erasure"
	statusDone      = "completed"
	statusFailed    = "failed"
	uniqueViolation = "23505"
	fkViolation     = "23503"
)

// Errors mapped to API responses by the handler.
var (
	ErrNotFound       = errors.New("privacy: not found")
	ErrReauthRequired = errors.New("privacy: recent authentication required")
	ErrExportActive   = errors.New("privacy: an export is already being prepared")
	ErrInvalidInput   = errors.New("privacy: invalid input")
)

// SubjectField names the event field that identifies a person.
type SubjectField string

// Fields an erasure can match on (ADR-009 §3.5).
const (
	SubjectUserID    SubjectField = "user.id"
	SubjectUserEmail SubjectField = "user.email"
)

// Authorizer checks membership and permissions.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Cipher encrypts export parts and the erasure subject (ADR-015).
type Cipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, envelope []byte) ([]byte, error)
}

// Store keeps export parts and can list objects for the orphan sweep.
type Store interface {
	objectstore.ObjectStore
	objectstore.Walker
}

// Enqueuer inserts the job in the same transaction as the request row.
type Enqueuer interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) error
}

// RiverEnqueuer adapts a River client to Enqueuer.
type RiverEnqueuer struct{ Client *river.Client[pgx.Tx] }

// InsertTx implements Enqueuer.
func (e RiverEnqueuer) InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) error {
	_, err := e.Client.InsertTx(ctx, tx, args, opts)
	return err
}

// Request is one export or erasure.
type Request struct {
	ID             string
	Kind           string
	Status         string
	ProjectID      string
	SubjectField   string
	AffectedEvents int64
	SizeBytes      int64
	CreatedAt      time.Time
	CompletedAt    *time.Time
	ExpiresAt      *time.Time
}

// ServiceConfig lists the dependencies. The API needs all of them; the worker
// does not need Authorizer nor Enqueuer.
type ServiceConfig struct {
	Pool       *pgxpool.Pool
	Store      Store
	Cipher     Cipher
	Authorizer Authorizer
	Enqueuer   Enqueuer
	Clock      clock.Clock
	Logger     *slog.Logger
}

// Service implements the privacy workflows.
type Service struct {
	pool   *pgxpool.Pool
	q      *sqlcgen.Queries
	store  Store
	cipher Cipher
	authz  Authorizer
	enq    Enqueuer
	clk    clock.Clock
	logger *slog.Logger
}

// NewService validates the dependencies and builds a Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil || cfg.Store == nil || cfg.Cipher == nil {
		return nil, errors.New("privacy: pool, store and cipher are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{
		pool: cfg.Pool, q: sqlcgen.New(cfg.Pool), store: cfg.Store, cipher: cfg.Cipher,
		authz: cfg.Authorizer, enq: cfg.Enqueuer, clk: cfg.Clock, logger: cfg.Logger,
	}, nil
}

// RequestExport queues an export of the whole organization.
func (s *Service) RequestExport(ctx context.Context, tenant database.TenantID, actor organizations.Actor) (Request, error) {
	if err := s.authorizeSensitive(ctx, tenant, actor, organizations.PermDataExport); err != nil {
		return Request{}, err
	}
	return s.create(ctx, tenant, actor, sqlcgen.InsertDataRequestParams{ID: newUUID(), Kind: kindExport},
		"privacy.export_requested", map[string]any{})
}

// RequestErasure queues the deletion of every event of one person in a project.
func (s *Service) RequestErasure(ctx context.Context, tenant database.TenantID, actor organizations.Actor, projectID string, field SubjectField, value string) (Request, error) {
	if err := s.authorizeSensitive(ctx, tenant, actor, organizations.PermDataErase); err != nil {
		return Request{}, err
	}
	proj, err := parseUUID(projectID)
	if err != nil {
		return Request{}, ErrInvalidInput
	}
	value = strings.TrimSpace(value)
	if (field != SubjectUserID && field != SubjectUserEmail) ||
		value == "" || len(value) > maxSubjectLen || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return Request{}, ErrInvalidInput
	}
	id := newUUID()
	enc, err := s.cipher.Encrypt(subjectScope(tenant, id), []byte(value))
	if err != nil {
		return Request{}, fmt.Errorf("encrypt subject: %w", err)
	}
	f := string(field)
	// The value is personal data: the audit log records only the field.
	return s.create(ctx, tenant, actor, sqlcgen.InsertDataRequestParams{
		ID: id, Kind: kindErasure, ProjectID: proj, SubjectField: &f, SubjectEncrypted: enc,
	}, "privacy.erasure_requested", map[string]any{"project_id": projectID, "field": f})
}

func (s *Service) create(ctx context.Context, tenant database.TenantID, actor organizations.Actor, p sqlcgen.InsertDataRequestParams, action string, changes map[string]any) (Request, error) {
	if s.enq == nil {
		return Request{}, errors.New("privacy: enqueuer is required to create requests")
	}
	org, err := parseUUID(tenant.String())
	if err != nil {
		return Request{}, ErrInvalidInput
	}
	user, err := parseUUID(actor.UserID)
	if err != nil {
		return Request{}, ErrInvalidInput
	}
	p.OrganizationID, p.RequestedBy = org, user
	p.CreatedAt = pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}

	var out Request
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		row, err := q.InsertDataRequest(ctx, p)
		if err != nil {
			return err
		}
		out = toRequest(row)
		if err := s.enq.InsertTx(ctx, tx, ProcessRequestArgs{OrganizationID: tenant.String(), RequestID: out.ID}, nil); err != nil {
			return fmt.Errorf("enqueue: %w", err)
		}
		return audit(ctx, q, org, &actor, action, out.ID, changes)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case pgErr.Code == uniqueViolation && p.Kind == kindExport:
			return Request{}, ErrExportActive
		case pgErr.Code == fkViolation && p.Kind == kindErasure:
			return Request{}, ErrNotFound
		}
	}
	return out, err
}

// List returns the most recent requests of the organization.
func (s *Service) List(ctx context.Context, tenant database.TenantID, actor organizations.Actor) ([]Request, error) {
	if err := s.authorize(ctx, tenant, actor, organizations.PermDataErase); err != nil {
		return nil, err
	}
	org, err := parseUUID(tenant.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	var out []Request
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		rows, err := s.q.WithTx(tx).ListDataRequests(ctx, sqlcgen.ListDataRequestsParams{OrganizationID: org, Limit: listLimit})
		for _, r := range rows {
			out = append(out, toRequest(r))
		}
		return err
	})
	return out, err
}

// Download is a finished export ready to be streamed.
type Download struct {
	svc    *Service
	tenant database.TenantID
	id     pgtype.UUID
	parts  int
}

// OpenExport authorizes and audits one download of a finished export.
func (s *Service) OpenExport(ctx context.Context, tenant database.TenantID, actor organizations.Actor, requestID string) (*Download, error) {
	if err := s.authorizeSensitive(ctx, tenant, actor, organizations.PermDataExport); err != nil {
		return nil, err
	}
	org, err := parseUUID(tenant.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	id, err := parseUUID(requestID)
	if err != nil {
		return nil, ErrNotFound
	}
	var parts int
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		row, err := q.GetDataRequest(ctx, sqlcgen.GetDataRequestParams{OrganizationID: org, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if row.Kind != kindExport || row.Status != statusDone || !row.ExpiresAt.Time.After(s.clk.Now()) {
			return ErrNotFound
		}
		parts = int(row.PartCount)
		return audit(ctx, q, org, &actor, "privacy.export_downloaded", requestID, map[string]any{})
	})
	if err != nil {
		return nil, err
	}
	return &Download{svc: s, tenant: tenant, id: id, parts: parts}, nil
}

// WriteTo decrypts the parts in order into w. Each part is a complete gzip
// member and a sequence of members is itself a valid gzip file.
func (d *Download) WriteTo(ctx context.Context, w io.Writer) error {
	for n := range d.parts {
		key, scope := ExportPart(d.tenant.String(), d.id.String(), n)
		enc, err := d.svc.store.Get(ctx, key)
		if err != nil {
			return fmt.Errorf("read export part: %w", err)
		}
		plain, err := d.svc.cipher.Decrypt(scope, enc)
		if err != nil {
			return fmt.Errorf("decrypt export part: %w", err)
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) authorize(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if s.authz == nil {
		return organizations.ErrForbidden
	}
	_, err := s.authz.Authorize(ctx, tenant, actor, perm)
	return err
}

func (s *Service) authorizeSensitive(ctx context.Context, tenant database.TenantID, actor organizations.Actor, perm organizations.Permission) error {
	if err := s.authorize(ctx, tenant, actor, perm); err != nil {
		return err
	}
	if actor.LastAuthAt.IsZero() || s.clk.Now().Sub(actor.LastAuthAt) > organizations.ReauthWindow {
		return ErrReauthRequired
	}
	return nil
}

// audit writes one entry; a nil actor means the platform itself.
func audit(ctx context.Context, q *sqlcgen.Queries, org pgtype.UUID, actor *organizations.Actor, action, requestID string, changes map[string]any) error {
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	p := sqlcgen.InsertTenantAuditLogParams{
		ID: newUUID(), OrganizationID: org, ActorType: "system", Action: action,
		ResourceType: "data_request", ResourceID: &requestID, Result: "success",
		RequestID: "job:" + requestID, Changes: raw,
	}
	if actor != nil {
		p.ActorType = "user"
		if p.ActorID, err = parseUUID(actor.UserID); err != nil {
			return ErrInvalidInput
		}
		p.IpPrefix, p.UserAgent = actor.IPPrefix, actor.UserAgent
		if actor.RequestID != "" {
			p.RequestID = actor.RequestID
		}
	}
	return q.InsertTenantAuditLog(ctx, p)
}

func toRequest(r sqlcgen.DataRequest) Request {
	out := Request{
		ID: r.ID.String(), Kind: r.Kind, Status: r.Status,
		AffectedEvents: r.AffectedEvents, SizeBytes: r.SizeBytes, CreatedAt: r.CreatedAt.Time.UTC(),
	}
	if r.ProjectID.Valid {
		out.ProjectID = r.ProjectID.String()
	}
	if r.SubjectField != nil {
		out.SubjectField = *r.SubjectField
	}
	if r.CompletedAt.Valid {
		t := r.CompletedAt.Time.UTC()
		out.CompletedAt = &t
	}
	if r.ExpiresAt.Valid {
		t := r.ExpiresAt.Time.UTC()
		out.ExpiresAt = &t
	}
	return out
}

func subjectScope(t database.TenantID, id pgtype.UUID) crypto.Scope {
	return crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: t.String(), Table: "data_requests", Column: "subject_encrypted", RecordID: id.String()}
}

// ExportPart is where a part of an export is stored and what its encryption is
// bound to. The part number is authenticated too, so parts cannot be swapped.
func ExportPart(orgID, requestID string, n int) (string, crypto.Scope) {
	return fmt.Sprintf("org/%s/exports/%s/%06d", orgID, requestID, n),
		crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: orgID, Table: "data_requests", Column: fmt.Sprintf("export_part_%d", n), RecordID: requestID}
}

func exportPrefix(t database.TenantID, id pgtype.UUID) string {
	return fmt.Sprintf("org/%s/exports/%s/", t.String(), id.String())
}

func parseUUID(s string) (pgtype.UUID, error) {
	u, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}, err
	}
	return pgtype.UUID{Bytes: u, Valid: true}, nil
}

func newUUID() pgtype.UUID { return pgtype.UUID{Bytes: uuid.New(), Valid: true} }
