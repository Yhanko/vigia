package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Outcome is the bounded result label of one job attempt.
type Outcome string

// Job attempt outcomes.
const (
	OutcomeOK        Outcome = "ok"
	OutcomeError     Outcome = "error"
	OutcomeCancelled Outcome = "cancelled"
	OutcomeSnoozed   Outcome = "snoozed"
)

// AttemptObserver receives every job attempt (README §14.1 "Workers", "Fila").
type AttemptObserver interface {
	ObserveAttempt(kind, queue string, outcome Outcome, redelivery bool, wait, run time.Duration)
}

// tracePropagator carries the trace across the queue inside river_job.metadata.
var tracePropagator = propagation.TraceContext{}

// ObservabilityMiddleware returns River middleware that propagates the trace
// from the producer to the worker and reports each attempt. obs may be nil.
func ObservabilityMiddleware(tracer trace.Tracer, obs AttemptObserver) []rivertype.Middleware {
	return []rivertype.Middleware{
		river.JobInsertMiddlewareFunc(injectTrace),
		workerObserver{tracer: tracer, obs: obs}.middleware(),
	}
}

func injectTrace(ctx context.Context, many []*rivertype.JobInsertParams, doInner func(context.Context) ([]*rivertype.JobInsertResult, error)) ([]*rivertype.JobInsertResult, error) {
	carrier := propagation.MapCarrier{}
	if trace.SpanFromContext(ctx).IsRecording() {
		tracePropagator.Inject(ctx, carrier)
	}
	if len(carrier) > 0 {
		for _, p := range many {
			p.Metadata = withTraceparent(p.Metadata, carrier["traceparent"])
		}
	}
	return doInner(ctx)
}

// withTraceparent adds the key to the metadata object. Losing a trace link is
// harmless, so malformed metadata is returned untouched.
func withTraceparent(metadata []byte, traceparent string) []byte {
	m := map[string]json.RawMessage{}
	if len(metadata) > 0 {
		if err := json.Unmarshal(metadata, &m); err != nil || m == nil {
			return metadata
		}
	}
	quoted, err := json.Marshal(traceparent)
	if err != nil {
		return metadata
	}
	m["traceparent"] = quoted
	out, err := json.Marshal(m)
	if err != nil {
		return metadata
	}
	return out
}

type workerObserver struct {
	tracer trace.Tracer
	obs    AttemptObserver
}

func (o workerObserver) middleware() rivertype.Middleware {
	return river.WorkerMiddlewareFunc(func(ctx context.Context, job *rivertype.JobRow, doInner func(context.Context) error) error {
		var meta struct {
			Traceparent string `json:"traceparent"`
		}
		// Unreadable metadata only loses the link to the producer.
		if err := json.Unmarshal(job.Metadata, &meta); err == nil && meta.Traceparent != "" {
			ctx = tracePropagator.Extract(ctx, propagation.MapCarrier{"traceparent": meta.Traceparent})
		}
		ctx, span := o.tracer.Start(ctx, "job "+job.Kind, trace.WithSpanKind(trace.SpanKindConsumer),
			trace.WithAttributes(attribute.String("messaging.destination.name", job.Queue), attribute.Int("vigia.job.attempt", job.Attempt)))
		defer span.End()

		start := time.Now()
		outcome := OutcomeError // a panic unwinds past doInner and is a failure
		defer func() {
			if outcome == OutcomeError {
				span.SetStatus(codes.Error, "")
			}
			if o.obs != nil {
				o.obs.ObserveAttempt(job.Kind, job.Queue, outcome, job.Attempt > 1, max(0, start.Sub(job.ScheduledAt)), time.Since(start))
			}
		}()
		err := doInner(ctx)
		outcome = classify(err)
		return err
	})
}

func classify(err error) Outcome {
	var cancelled *rivertype.JobCancelError
	var snoozed *rivertype.JobSnoozeError
	switch {
	case err == nil:
		return OutcomeOK
	case errors.As(err, &cancelled):
		return OutcomeCancelled
	case errors.As(err, &snoozed):
		return OutcomeSnoozed
	default:
		return OutcomeError
	}
}
