package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Writer stores the records of jobs. Storing a job twice changes nothing.
type Writer struct{ Pool *pgxpool.Pool }

// LogsWorker works ProcessLogsArgs.
type LogsWorker struct {
	river.WorkerDefaults[ProcessLogsArgs]
	Writer Writer
}

// Work implements river.Worker.
func (w *LogsWorker) Work(ctx context.Context, job *river.Job[ProcessLogsArgs]) error {
	return w.Writer.WriteLogs(ctx, job.Args)
}

// SpansWorker works ProcessSpansArgs.
type SpansWorker struct {
	river.WorkerDefaults[ProcessSpansArgs]
	Writer Writer
}

// Work implements river.Worker.
func (w *SpansWorker) Work(ctx context.Context, job *river.Job[ProcessSpansArgs]) error {
	return w.Writer.WriteSpans(ctx, job.Args)
}

// RetentionWorker drops the chunks past their 7 days.
type RetentionWorker struct {
	river.WorkerDefaults[TelemetryRetentionArgs]
	Pool *pgxpool.Pool
}

// Work implements river.Worker.
func (w *RetentionWorker) Work(ctx context.Context, _ *river.Job[TelemetryRetentionArgs]) error {
	if _, err := sqlcgen.New(w.Pool).DropOldLogAndSpanChunks(ctx); err != nil {
		return fmt.Errorf("drop old log and span chunks: %w", err)
	}
	return nil
}

type target struct {
	tenant                database.TenantID
	org, project, env     pgtype.UUID
	receivedAt            pgtype.Timestamptz
	resources             []byte
	services              []string // by resource
	droppedFromEachRecord []int32  // by resource
}

func (o Origin) target(resources []Resource) (t target, err error) {
	if t.tenant, err = database.ParseTenantID(o.OrganizationID); err != nil {
		return t, err
	}
	if t.org, t.project, err = parseTwo(o.OrganizationID, o.ProjectID); err != nil {
		return t, err
	}
	if o.EnvironmentID != "" {
		if err := t.env.Scan(o.EnvironmentID); err != nil {
			return t, err
		}
	}
	t.receivedAt = pgtype.Timestamptz{Time: o.ReceivedAt, Valid: true}
	attrs := make([]json.RawMessage, len(resources))
	for i, r := range resources {
		attrs[i] = r.Attributes
		t.services = append(t.services, r.Service)
		t.droppedFromEachRecord = append(t.droppedFromEachRecord, r.Dropped)
	}
	t.resources, err = json.Marshal(attrs)
	return t, err
}

// WriteLogs stores the logs of a job.
func (w Writer) WriteLogs(ctx context.Context, args ProcessLogsArgs) error {
	t, err := args.target(args.Resources)
	if err != nil {
		return river.JobCancel(fmt.Errorf("process logs: %w", err))
	}
	p := sqlcgen.InsertLogsParams{OrganizationID: t.org, ProjectID: t.project, EnvironmentID: t.env, ReceivedAt: t.receivedAt, Resources: t.resources}
	for _, r := range args.Records {
		var id pgtype.UUID
		if err := id.Scan(r.ID); err != nil || r.Resource < 0 || r.Resource >= len(t.services) {
			return river.JobCancel(fmt.Errorf("process logs: invalid record"))
		}
		p.Ids = append(p.Ids, id)
		p.Times = append(p.Times, pgtype.Timestamptz{Time: r.Time, Valid: true})
		p.Severities = append(p.Severities, r.Severity)
		p.Services = append(p.Services, t.services[r.Resource])
		p.Bodies = append(p.Bodies, r.Body)
		p.TraceIds = append(p.TraceIds, r.TraceID)
		p.SpanIds = append(p.SpanIds, r.SpanID)
		p.Attributes = append(p.Attributes, r.Attributes)
		p.ResourceIndexes = append(p.ResourceIndexes, int32(r.Resource)) //nolint:gosec // G115: below maxJobRecords
		p.Dropped = append(p.Dropped, r.Dropped+t.droppedFromEachRecord[r.Resource])
	}
	return w.inTenant(ctx, t.tenant, func(q *sqlcgen.Queries) error {
		if _, err := q.InsertLogs(ctx, p); err != nil {
			return fmt.Errorf("insert logs: %w", err)
		}
		return nil
	})
}

// WriteSpans stores the spans of a job.
func (w Writer) WriteSpans(ctx context.Context, args ProcessSpansArgs) error {
	t, err := args.target(args.Resources)
	if err != nil {
		return river.JobCancel(fmt.Errorf("process spans: %w", err))
	}
	p := sqlcgen.InsertSpansParams{OrganizationID: t.org, ProjectID: t.project, EnvironmentID: t.env, ReceivedAt: t.receivedAt, Resources: t.resources}
	for _, r := range args.Records {
		if r.Resource < 0 || r.Resource >= len(t.services) {
			return river.JobCancel(fmt.Errorf("process spans: invalid record"))
		}
		p.Times = append(p.Times, pgtype.Timestamptz{Time: r.Time, Valid: true})
		p.TraceIds = append(p.TraceIds, r.TraceID)
		p.SpanIds = append(p.SpanIds, r.SpanID)
		p.ParentSpanIds = append(p.ParentSpanIds, r.ParentSpanID)
		p.Services = append(p.Services, t.services[r.Resource])
		p.Names = append(p.Names, r.Name)
		p.Kinds = append(p.Kinds, r.Kind)
		p.Statuses = append(p.Statuses, r.Status)
		p.Durations = append(p.Durations, r.DurationUS)
		p.Attributes = append(p.Attributes, r.Attributes)
		p.Events = append(p.Events, r.Events)
		p.ResourceIndexes = append(p.ResourceIndexes, int32(r.Resource)) //nolint:gosec // G115: below maxJobRecords
		p.Dropped = append(p.Dropped, r.Dropped+t.droppedFromEachRecord[r.Resource])
	}
	return w.inTenant(ctx, t.tenant, func(q *sqlcgen.Queries) error {
		if _, err := q.InsertSpans(ctx, p); err != nil {
			return fmt.Errorf("insert spans: %w", err)
		}
		return nil
	})
}

// inTenant commits without waiting for the disk, which errors share. Nothing is
// lost: the commit that completes the job comes later in the same log and waits
// for everything before it, and a job not completed runs again.
func (w Writer) inTenant(ctx context.Context, tenant database.TenantID, fn func(*sqlcgen.Queries) error) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return database.WithTenantTx(ctx, w.Pool, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL synchronous_commit = off"); err != nil {
			return err
		}
		return fn(sqlcgen.New(tx))
	})
}

func parseTwo(a, b string) (x, y pgtype.UUID, err error) {
	if err = x.Scan(a); err != nil {
		return x, y, err
	}
	err = y.Scan(b)
	return x, y, err
}
