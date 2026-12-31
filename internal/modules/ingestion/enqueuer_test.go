package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/riverqueue/river"
)

// A slow disk must make the batches bigger, not more numerous: each batch at the
// same time holds a connection of the API.
func TestBatchesGrowWhileTheDiskIsSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const events, commit = 1000, 100 * time.Millisecond
		var running, most, saved, batches int
		mu := make(chan struct{}, 1)
		e := &BatchingRiverEnqueuer{insert: func(_ context.Context, p []river.InsertManyParams) error {
			mu <- struct{}{}
			running++
			batches++
			saved += len(p)
			most = max(most, running)
			if len(p) > enqueueBatchMaxSize {
				t.Errorf("a batch of %d", len(p))
			}
			<-mu
			time.Sleep(commit)
			mu <- struct{}{}
			running--
			<-mu
			return nil
		}}
		results := make(chan error, events)
		var worst time.Duration
		for i := range events { // 250 a second
			go func() {
				start := time.Now()
				err := e.EnqueueErrorEvent(t.Context(), ProcessErrorEventArgs{EventID: strconv.Itoa(i)})
				mu <- struct{}{}
				worst = max(worst, time.Since(start))
				<-mu
				results <- err
			}()
			time.Sleep(4 * time.Millisecond)
		}
		for range events {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if saved != events || most > enqueueMaxBatches || worst > 3*commit || e.savers != 0 || e.queue != nil {
			t.Errorf("%d saved in %d batches, %d at once, worst wait %s, %d savers left", saved, batches, most, worst, e.savers)
		}
	})
}

func TestBatchLimitsAndErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		full := errors.New("disk full")
		var batches atomic.Int32
		e := &BatchingRiverEnqueuer{insert: func(context.Context, []river.InsertManyParams) error {
			batches.Add(1)
			return full
		}}
		big := json.RawMessage(make([]byte, enqueueBatchMaxBytes/2+1))
		results := make(chan error, 3)
		for range 3 {
			go func() { results <- e.EnqueueErrorEvent(t.Context(), ProcessErrorEventArgs{Payload: big}) }()
		}
		for range 3 {
			if err := <-results; !errors.Is(err, full) {
				t.Errorf("got %v, want the error of the batch", err)
			}
		}
		if n := batches.Load(); n != 3 {
			t.Errorf("3 events of 2 MiB went in %d batches, want one each", n)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := e.EnqueueErrorEvent(ctx, ProcessErrorEventArgs{}); !errors.Is(err, context.Canceled) || e.CtxCancelledTotal() != 1 {
			t.Errorf("canceled request: %v", err)
		}
		time.Sleep(time.Second) // the batch is saved all the same
		if batches.Load() != 4 {
			t.Errorf("the event of a canceled request was lost")
		}
	})
}
