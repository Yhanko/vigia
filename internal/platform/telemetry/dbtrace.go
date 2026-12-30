package telemetry

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// QueryObserver receives the latency of each query by bounded operation name.
type QueryObserver func(operation string, d time.Duration, failed bool)

// QueryTracer implements pgx.QueryTracer. It records the operation only:
// never the SQL text nor the arguments, which hold customer data.
type QueryTracer struct {
	tracer  trace.Tracer
	observe QueryObserver
}

// NewQueryTracer builds a tracer for database.PoolOptions; observe may be nil.
func NewQueryTracer(t *Tracing, observe QueryObserver) *QueryTracer {
	return &QueryTracer{tracer: t.Tracer(), observe: observe}
}

type queryStateKey struct{}

type queryState struct {
	start     time.Time
	operation string
	span      trace.Span
}

// sqlcNameRe matches the comment sqlc writes before each generated query.
var sqlcNameRe = regexp.MustCompile(`^-- name: ([A-Za-z0-9_]{1,80}) :`)

// TraceQueryStart implements pgx.QueryTracer.
func (q *QueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	st := &queryState{start: time.Now(), operation: sqlOperation(data.SQL)}
	// Only children of a recorded request or job: background queries would
	// otherwise become thousands of single-span traces.
	if trace.SpanFromContext(ctx).IsRecording() {
		name := st.operation
		if m := sqlcNameRe.FindStringSubmatch(data.SQL); m != nil {
			name = m[1]
		}
		ctx, st.span = q.tracer.Start(ctx, "db "+name, trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(
				attribute.String("db.system.name", "postgresql"),
				attribute.String("db.operation.name", st.operation),
			))
	}
	return context.WithValue(ctx, queryStateKey{}, st)
}

// TraceQueryEnd implements pgx.QueryTracer.
func (q *QueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	st, ok := ctx.Value(queryStateKey{}).(*queryState)
	if !ok {
		return
	}
	failed := data.Err != nil && !errors.Is(data.Err, pgx.ErrNoRows)
	if q.observe != nil {
		q.observe(st.operation, time.Since(st.start), failed)
	}
	if st.span != nil {
		if failed {
			// Driver messages can quote row values: status without text.
			st.span.SetStatus(codes.Error, "")
		}
		st.span.End()
	}
}

// sqlOperation maps SQL to a fixed set of verbs, safe as a metric label.
func sqlOperation(sql string) string {
	for strings.HasPrefix(sql, "--") {
		_, rest, found := strings.Cut(sql, "\n")
		if !found {
			return "other"
		}
		sql = rest
	}
	verb, _, _ := strings.Cut(strings.TrimSpace(sql), " ")
	verb, _, _ = strings.Cut(verb, "\n")
	switch v := strings.ToLower(strings.TrimSpace(verb)); v {
	case "select", "insert", "update", "delete", "with", "begin", "commit", "rollback":
		return v
	default:
		return "other"
	}
}
