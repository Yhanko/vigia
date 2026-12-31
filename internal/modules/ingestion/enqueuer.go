package ingestion

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
)

const (
	enqueueBatchMaxSize  = 64
	enqueueBatchMaxBytes = 4 << 20
	enqueueBatchWindow   = 10 * time.Millisecond
	// River notifies the workers in the transaction, and PostgreSQL commits
	// transactions that notify one at a time. More batches at once would only
	// wait for each other, holding the connections that the rest of the API needs.
	enqueueMaxBatches = 2
)

type enqueueItem struct {
	args ProcessErrorEventArgs
	done chan error
}

// BatchingRiverEnqueuer saves the events that arrive together in one River
// InsertMany transaction. While a batch is being saved the next one fills up, so
// batches grow with the load and with the time the disk takes (ADR-003 §6.2,
// CTO #53).
//
// Durability is strictly preserved: EnqueueErrorEvent blocks until InsertMany
// has committed to PostgreSQL before the HTTP handler returns 200 OK.
//
// Beta trade-off (CTO #56): if a caller's request context is canceled while an
// InsertMany batch is already in flight, the HTTP handler releases the Redis
// dedup key and refunds the quota, even though the in-flight batch may still
// commit in PostgreSQL (durable deduplication in issue_event_ids prevents
// duplicate storage on SDK retry). Every such cancellation increments
// ingest_enqueue_ctx_cancelled_total for observability.
type BatchingRiverEnqueuer struct {
	insert func(context.Context, []river.InsertManyParams) error
	mu     sync.Mutex
	queue  []enqueueItem
	savers int // goroutines running save

	// ingest_enqueue_ctx_cancelled_total (CTO #56).
	ctxCancelled atomic.Int64
}

// NewBatchingRiverEnqueuer constructs a BatchingRiverEnqueuer wrapping client.
func NewBatchingRiverEnqueuer(client *river.Client[pgx.Tx]) *BatchingRiverEnqueuer {
	return &BatchingRiverEnqueuer{insert: func(ctx context.Context, params []river.InsertManyParams) error {
		_, err := client.InsertMany(ctx, params)
		return err
	}}
}

// CtxCancelledTotal returns ingest_enqueue_ctx_cancelled_total (CTO #56).
func (e *BatchingRiverEnqueuer) CtxCancelledTotal() int64 {
	return e.ctxCancelled.Load()
}

// EnqueueErrorEvent submits args into the micro-batcher and waits for the
// PostgreSQL InsertMany commit.
func (e *BatchingRiverEnqueuer) EnqueueErrorEvent(ctx context.Context, args ProcessErrorEventArgs) error {
	ch := make(chan error, 1)

	e.mu.Lock()
	e.queue = append(e.queue, enqueueItem{args: args, done: ch})
	start := e.savers < enqueueMaxBatches
	if start {
		e.savers++
	}
	e.mu.Unlock()
	if start {
		go e.save() //nolint:gosec // G118: a batch serves many callers; one that disconnects must not cancel it
	}

	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		e.ctxCancelled.Add(1)
		return ctx.Err()
	}
}

// save saves batches until no events are waiting.
func (e *BatchingRiverEnqueuer) save() {
	time.Sleep(enqueueBatchWindow)
	for {
		items := e.take()
		if len(items) == 0 {
			return
		}
		e.flush(items)
	}
}

// take removes the next batch from the queue. When there is none, the caller
// stops being a saver.
func (e *BatchingRiverEnqueuer) take() []enqueueItem {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, size := 0, 0
	for n < len(e.queue) && n < enqueueBatchMaxSize {
		size += len(e.queue[n].args.Payload)
		if n > 0 && size > enqueueBatchMaxBytes {
			break
		}
		n++
	}
	items := e.queue[:n:n]
	e.queue = e.queue[n:]
	if len(e.queue) == 0 {
		e.queue = nil // free the array
	}
	if n == 0 {
		e.savers--
	}
	return items
}

func (e *BatchingRiverEnqueuer) flush(items []enqueueItem) {
	params := make([]river.InsertManyParams, len(items))
	for i, it := range items {
		params[i] = river.InsertManyParams{Args: it.args}
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := e.insert(flushCtx, params)
	for _, it := range items {
		it.done <- err
	}
}
