package privacy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/ids"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
)

const (
	// eventWindow covers the 30-day retention of issue_events plus the lag of
	// the sweep and events that arrive slightly in the future.
	eventWindow = 33 * 24 * time.Hour
	purgeBatch  = 1000
	purgeOrgs   = 50
	// orphanGrace protects objects written just before their row commits.
	orphanGrace = 24 * time.Hour
)

// ProcessRequest runs one queued export or erasure. It is idempotent: a second
// run starts over and overwrites the same parts.
func (s *Service) ProcessRequest(ctx context.Context, orgID, requestID string) error {
	tenant, err := database.ParseTenantID(orgID)
	if err != nil {
		return ErrInvalidInput
	}
	org, err := parseUUID(orgID)
	if err != nil {
		return ErrInvalidInput
	}
	id, err := parseUUID(requestID)
	if err != nil {
		return ErrInvalidInput
	}
	var req sqlcgen.DataRequest
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		var err error
		req, err = s.q.WithTx(tx).StartDataRequest(ctx, sqlcgen.StartDataRequestParams{OrganizationID: org, ID: id})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // already finished, expired or purged with its organization
	}
	if err != nil {
		return fmt.Errorf("start request: %w", err)
	}

	done := sqlcgen.FinishDataRequestParams{OrganizationID: org, ID: id, Status: statusDone}
	action, changes := "", map[string]any{}
	switch req.Kind {
	case kindExport:
		parts, size, err := s.export(ctx, tenant, org, id)
		if err != nil {
			return err
		}
		done.PartCount, done.SizeBytes = int32(parts), size //nolint:gosec // G115: 8 MiB parts, far below 2^31
		done.ExpiresAt = pgtype.Timestamptz{Time: s.clk.Now().UTC().Add(ExportTTL), Valid: true}
		action, changes["size_bytes"] = "privacy.export_completed", size
	case kindErasure:
		n, err := s.erase(ctx, tenant, req)
		if err != nil {
			return err
		}
		done.AffectedEvents = n
		action, changes["deleted_events"] = "privacy.erasure_completed", n
	default:
		return fmt.Errorf("privacy: unknown request kind %q", req.Kind)
	}
	return s.finish(ctx, tenant, done, action, changes)
}

// FailRequest records that a request will not be retried.
func (s *Service) FailRequest(ctx context.Context, orgID, requestID string) error {
	tenant, err := database.ParseTenantID(orgID)
	if err != nil {
		return ErrInvalidInput
	}
	org, err := parseUUID(orgID)
	if err != nil {
		return ErrInvalidInput
	}
	id, err := parseUUID(requestID)
	if err != nil {
		return ErrInvalidInput
	}
	return s.finish(ctx, tenant, sqlcgen.FinishDataRequestParams{OrganizationID: org, ID: id, Status: statusFailed},
		"privacy.request_failed", map[string]any{})
}

func (s *Service) finish(ctx context.Context, tenant database.TenantID, p sqlcgen.FinishDataRequestParams, action string, changes map[string]any) error {
	p.CompletedAt = pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true}
	return database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		n, err := q.FinishDataRequest(ctx, p)
		if err != nil {
			return fmt.Errorf("finish request: %w", err)
		}
		if n == 0 {
			return nil
		}
		return audit(ctx, q, p.OrganizationID, nil, action, p.ID.String(), changes)
	})
}

// erase deletes the person's events, telemetry events, logs and spans day by day, and the issues left empty:
// their title came from those events. Other issues keep their counters.
func (s *Service) erase(ctx context.Context, tenant database.TenantID, req sqlcgen.DataRequest) (int64, error) {
	subject, err := s.cipher.Decrypt(subjectScope(tenant, req.ID), req.SubjectEncrypted)
	if err != nil {
		return 0, fmt.Errorf("decrypt subject: %w", err)
	}
	if req.SubjectField == nil {
		return 0, errors.New("privacy: erasure without a subject field")
	}
	_, key, _ := strings.Cut(*req.SubjectField, ".")
	end := s.clk.Now().UTC().Add(24 * time.Hour)
	var total int64
	for from := end.Add(-eventWindow); from.Before(end); from = from.Add(24 * time.Hour) {
		err := database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
			q := s.q.WithTx(tx)
			issues, err := q.EraseSubjectEvents(ctx, sqlcgen.EraseSubjectEventsParams{
				OrganizationID: req.OrganizationID, ProjectID: req.ProjectID,
				FromTime:   pgtype.Timestamptz{Time: from, Valid: true},
				ToTime:     pgtype.Timestamptz{Time: from.Add(24 * time.Hour), Valid: true},
				SubjectKey: key, SubjectValue: string(subject),
			})
			if err != nil {
				return err
			}
			others, err := q.EraseSubjectLogsAndSpans(ctx, sqlcgen.EraseSubjectLogsAndSpansParams{
				OrganizationID: req.OrganizationID, ProjectID: req.ProjectID,
				SubjectField: *req.SubjectField, SubjectValue: string(subject),
				FromTime: pgtype.Timestamptz{Time: from, Valid: true},
				ToTime:   pgtype.Timestamptz{Time: from.Add(24 * time.Hour), Valid: true},
			})
			if err != nil {
				return err
			}
			telemetry, err := q.EraseSubjectTelemetryEvents(ctx, sqlcgen.EraseSubjectTelemetryEventsParams{
				OrganizationID: req.OrganizationID, ProjectID: req.ProjectID,
				SubjectField: *req.SubjectField, SubjectValue: string(subject),
				FromTime: pgtype.Timestamptz{Time: from, Valid: true},
				ToTime:   pgtype.Timestamptz{Time: from.Add(24 * time.Hour), Valid: true},
			})
			if err != nil {
				return err
			}
			total += others + telemetry + int64(len(issues))
			if len(issues) == 0 {
				return nil
			}
			slices.SortFunc(issues, func(a, b pgtype.UUID) int { return slices.Compare(a.Bytes[:], b.Bytes[:]) })
			_, err = q.DeleteIssuesWithoutEvents(ctx, sqlcgen.DeleteIssuesWithoutEventsParams{
				OrganizationID: req.OrganizationID, ProjectID: req.ProjectID, IssueIds: slices.Compact(issues),
			})
			return err
		})
		if err != nil {
			return 0, fmt.Errorf("erase events: %w", err)
		}
	}
	return total, nil
}

// CleanupReport says what one Cleanup run removed.
type CleanupReport struct {
	PurgedOrganizations int
	PurgedProjects      int
	DeletedRows         int64
	OrphanObjects       int
}

// Cleanup purges what is past its grace period, ends old requests and removes
// orphan objects. One failing tenant does not stop the others; whatever is
// left continues in the next run.
func (s *Service) Cleanup(ctx context.Context) (CleanupReport, error) {
	var rep CleanupReport
	var errs []error
	due, err := s.q.ListDuePurges(ctx, purgeOrgs)
	if err != nil {
		errs = append(errs, fmt.Errorf("list due purges: %w", err))
	}
	for _, d := range due {
		rows, err := s.purge(ctx, d.OrganizationID, d.ProjectID)
		rep.DeletedRows += rows
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("purge organization %s: %w", d.OrganizationID, err))
		case d.ProjectID.Valid:
			rep.PurgedProjects++
		default:
			rep.PurgedOrganizations++
		}
	}
	if _, err := s.q.ExpireDataRequests(ctx); err != nil {
		errs = append(errs, fmt.Errorf("expire data requests: %w", err))
	}
	if rep.OrphanObjects, err = s.sweepOrphans(ctx); err != nil {
		errs = append(errs, err)
	}
	return rep, errors.Join(errs...)
}

func (s *Service) purge(ctx context.Context, org, project pgtype.UUID) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		b, err := s.q.PurgeTenantBatch(ctx, sqlcgen.PurgeTenantBatchParams{
			OrganizationID: org, ProjectID: project, BatchLimit: purgeBatch,
		})
		if err != nil {
			return total, err
		}
		total += b.DeletedRows
		if b.Done {
			return total, nil
		}
	}
}

// sweepOrphans deletes stored objects no row points to: source maps past their
// retention, expired exports and everything of purged tenants.
func (s *Service) sweepOrphans(ctx context.Context) (int, error) {
	type liveObjects struct {
		keys    map[string]struct{}
		exports []string
	}
	cutoff := s.clk.Now().Add(-orphanGrace)
	live := map[string]*liveObjects{}
	var orphans []string
	err := s.store.Walk(ctx, "org", func(key string, info objectstore.ObjectInfo) error {
		if info.ModTime.After(cutoff) {
			return nil
		}
		orgID, _, _ := strings.Cut(strings.TrimPrefix(key, "org/"), "/")
		l := live[orgID]
		if l == nil {
			if !ids.IsCanonicalUUID(orgID) {
				s.logger.WarnContext(ctx, "unexpected object in the artifact store", "key", key)
				return nil
			}
			org, err := parseUUID(orgID)
			if err != nil {
				return err
			}
			tenant, err := database.ParseTenantID(orgID)
			if err != nil {
				return err
			}
			l = &liveObjects{keys: map[string]struct{}{}}
			if err := database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) error {
				q := s.q.WithTx(tx)
				keys, err := q.ListLiveObjectKeys(ctx, org)
				if err != nil {
					return err
				}
				for _, k := range keys {
					l.keys[k] = struct{}{}
				}
				ids, err := q.ListLiveExportIDs(ctx, org)
				for _, id := range ids {
					l.exports = append(l.exports, exportPrefix(tenant, id))
				}
				return err
			}); err != nil {
				return fmt.Errorf("list live objects: %w", err)
			}
			live[orgID] = l
		}
		if _, ok := l.keys[key]; ok || slices.ContainsFunc(l.exports, func(p string) bool { return strings.HasPrefix(key, p) }) {
			return nil
		}
		orphans = append(orphans, key)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("sweep orphan objects: %w", err)
	}
	deleted := 0
	for _, key := range orphans {
		// The same content may have been uploaded again since the walk.
		if info, err := s.store.Stat(ctx, key); err != nil || info.ModTime.After(cutoff) {
			continue
		}
		if err := s.store.Delete(ctx, key); err != nil {
			return deleted, fmt.Errorf("delete orphan object: %w", err)
		}
		deleted++
	}
	return deleted, nil
}
