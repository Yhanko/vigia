package sso

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// RecheckInterval is how often due domains are looked for. Each one is checked
// every 24 hours (list_sso_domains_due_for_check).
const RecheckInterval = 15 * time.Minute

// RecheckDomainsArgs asks the fetcher, the only process with a way out, to look
// up again the DNS records of the verified domains (ADR-040 §3.2).
type RecheckDomainsArgs struct{}

// Kind implements river.JobArgs.
func (RecheckDomainsArgs) Kind() string { return "sso.recheck_domains" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (RecheckDomainsArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueChecks, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: RecheckInterval}}
}

// RecheckDomainsWorker works RecheckDomainsArgs.
type RecheckDomainsWorker struct {
	river.WorkerDefaults[RecheckDomainsArgs]
	Pool   *pgxpool.Pool
	DNS    TXTResolver
	Clock  clock.Clock
	Logger *slog.Logger
}

// Timeout implements river.Worker. What is left waits for the next job.
func (*RecheckDomainsWorker) Timeout(*river.Job[RecheckDomainsArgs]) time.Duration {
	return 10 * time.Minute
}

// Work checks each due domain. One that fails does not stop the others.
func (w *RecheckDomainsWorker) Work(ctx context.Context, _ *river.Job[RecheckDomainsArgs]) error {
	rows, err := w.Pool.Query(ctx, "SELECT organization_id, domain_id FROM list_sso_domains_due_for_check()")
	if err != nil {
		return fmt.Errorf("sso: list due domains: %w", err)
	}
	type due struct{ Org, ID pgtype.UUID }
	domains, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return fmt.Errorf("sso: list due domains: %w", err)
	}
	for _, d := range domains {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := w.recheck(ctx, d.Org, d.ID); err != nil {
			w.Logger.Warn("sso domain not rechecked", "organization_id", d.Org.String(), "domain_id", d.ID.String(), "error", err)
		}
	}
	return nil
}

func (w *RecheckDomainsWorker) recheck(ctx context.Context, org, id pgtype.UUID) error {
	tid, err := database.ParseTenantID(org.String())
	if err != nil {
		return err
	}
	tenant := func(fn func(q *sqlcgen.Queries) error) error {
		return database.WithTenantTx(ctx, w.Pool, tid, func(tx pgx.Tx) error { return fn(sqlcgen.New(tx)) })
	}
	var d sqlcgen.SsoDomain
	if err := tenant(func(q *sqlcgen.Queries) (err error) {
		d, err = q.GetSSODomain(ctx, sqlcgen.GetSSODomainParams{OrganizationID: org, ID: id})
		return err
	}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // removed in the meantime
		}
		return err
	}
	// If DNS does not answer nothing changes, and the domain is still due.
	found, err := checkDNS(ctx, w.DNS, d.Domain, d.VerificationToken)
	if err != nil {
		return err
	}
	now := w.Clock.Now().UTC()
	return tenant(func(q *sqlcgen.Queries) error {
		if found {
			_, err := q.MarkSSODomainVerified(ctx, sqlcgen.MarkSSODomainVerifiedParams{OrganizationID: org, ID: id, Now: ts(now)})
			return ignoreRemoved(err)
		}
		after, err := q.MarkSSODomainFailing(ctx, sqlcgen.MarkSSODomainFailingParams{OrganizationID: org, ID: id, Now: ts(now), RevokeBefore: ts(now.Add(-domainGrace))})
		if err != nil || after.VerifiedAt.Valid {
			return ignoreRemoved(err)
		}
		w.Logger.Warn("sso domain lost its verification", "organization_id", org.String(), "domain_id", id.String())
		return audit(ctx, q, org, "", auditMeta{}, auditEntry{"sso.domain_expired", "sso_domain", id.String(), map[string]any{"domain": d.Domain}})
	})
}

func ignoreRemoved(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}
