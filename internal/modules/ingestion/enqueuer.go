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
	enqueueBatchMaxSize = 32
	enqueueBatchWindow  = 10 * time.Millisecond
)

type enqueueItem struct {
	args ProcessErrorEventArgs
	done chan error
}

// BatchingRiverEnqueuer coalesces concurrent EnqueueErrorEvent calls into a
// single River InsertMany transaction (<= 32 events or <= 10ms) to avoid
// per-request pg_notify / WAL commit contention under high ingestion load
// (ADR-003 §6.2, CTO #53).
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
	client *river.Client[pgx.Tx]
	mu     sync.Mutex
	queue  []enqueueItem
	timer  *time.Timer

	// ingest_enqueue_ctx_cancelled_total (CTO #56).
	ctxCancelled atomic.Int64
}

// NewBatchingRiverEnqueuer constructs a BatchingRiverEnqueuer wrapping client.
func NewBatchingRiverEnqueuer(client *river.Client[pgx.Tx]) *BatchingRiverEnqueuer {
	return &BatchingRiverEnqueuer{client: client}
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
	if len(e.queue) >= enqueueBatchMaxSize {
		items := e.takeLocked()
		e.mu.Unlock()
		go e.flush(items) //nolint:gosec // G118: batch serves multiple callers; must not cancel on single-caller disconnect
	} else {
		if e.timer == nil {
			e.timer = time.AfterFunc(enqueueBatchWindow, func() {
				e.mu.Lock()
				items := e.takeLocked()
				e.mu.Unlock()
				if len(items) > 0 {
					e.flush(items)
				}
			})
		}
		e.mu.Unlock()
	}

	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		e.ctxCancelled.Add(1)
		return ctx.Err()
	}
}

func (e *BatchingRiverEnqueuer) takeLocked() []enqueueItem {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	items := e.queue
	e.queue = nil
	return items
}

func (e *BatchingRiverEnqueuer) flush(items []enqueueItem) {
	params := make([]river.InsertManyParams, len(items))
	for i, it := range items {
		params[i] = river.InsertManyParams{Args: it.args}
	}
	flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := e.client.InsertMany(flushCtx, params)
	for _, it := range items {
		it.done <- err
	}
}
