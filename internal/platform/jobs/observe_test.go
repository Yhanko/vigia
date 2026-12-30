package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type attempt struct {
	kind, queue string
	outcome     Outcome
	redelivery  bool
	wait        time.Duration
}

type fakeObserver struct{ got []attempt }

func (f *fakeObserver) ObserveAttempt(kind, queue string, o Outcome, re bool, wait, _ time.Duration) {
	f.got = append(f.got, attempt{kind, queue, o, re, wait})
}

func TestObservabilityMiddlewareLinksProducerAndWorker(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tracer := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)).Tracer("t")
	obs := &fakeObserver{}
	mws := ObservabilityMiddleware(tracer, obs)

	params := []*rivertype.JobInsertParams{{Metadata: []byte(`{"keep":1}`)}, {}, {Metadata: []byte(`broken`)}}
	ctx, producer := tracer.Start(context.Background(), "producer")
	_, err := mws[0].(rivertype.JobInsertMiddleware).InsertMany(ctx, params, func(context.Context) ([]*rivertype.JobInsertResult, error) { return nil, nil })
	producer.End()
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(params[0].Metadata, &meta); err != nil || meta["keep"] != float64(1) || meta["traceparent"] == nil {
		t.Fatalf("metadata = %s (%v)", params[0].Metadata, err)
	}
	if string(params[2].Metadata) != "broken" {
		t.Error("malformed metadata must be left untouched")
	}

	worker := mws[1].(rivertype.WorkerMiddleware)
	job := &rivertype.JobRow{Kind: "k", Queue: "ingest", Attempt: 2, Metadata: params[0].Metadata, ScheduledAt: time.Now().Add(-time.Minute)}
	for _, tc := range []struct {
		err  error
		want Outcome
	}{
		{nil, OutcomeOK}, {errors.New("x"), OutcomeError}, {river.JobCancel(errors.New("x")), OutcomeCancelled}, {river.JobSnooze(time.Second), OutcomeSnoozed},
	} {
		if err := worker.Work(context.Background(), job, func(context.Context) error { return tc.err }); !errors.Is(err, tc.err) {
			t.Errorf("error changed: %v", err)
		}
		last := obs.got[len(obs.got)-1]
		if last.outcome != tc.want || !last.redelivery || last.wait < time.Minute {
			t.Errorf("attempt = %+v, want outcome %s", last, tc.want)
		}
	}
	spans := rec.Ended()
	if got := spans[len(spans)-1]; got.SpanContext().TraceID() != producer.SpanContext().TraceID() || got.Name() != "job k" {
		t.Error("worker span is not part of the producer trace")
	}

	func() {
		defer func() { _ = recover() }()
		_ = worker.Work(context.Background(), job, func(context.Context) error { panic("boom") })
	}()
	if last := obs.got[len(obs.got)-1]; last.outcome != OutcomeError || len(obs.got) != 5 {
		t.Errorf("a panicking job must count as an error: %+v", last)
	}
}

func TestInsertWithoutTraceKeepsMetadata(t *testing.T) {
	p := &rivertype.JobInsertParams{Metadata: []byte(`{}`)}
	_, _ = injectTrace(context.Background(), []*rivertype.JobInsertParams{p}, func(context.Context) ([]*rivertype.JobInsertResult, error) { return nil, nil })
	if string(p.Metadata) != "{}" {
		t.Errorf("metadata = %s", p.Metadata)
	}
}
