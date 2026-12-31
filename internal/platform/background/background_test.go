package background

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRunner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRunner(slog.New(slog.DiscardHandler))
		var done atomic.Int32
		slow := func(ctx context.Context) {
			time.Sleep(time.Second)
			if ctx.Err() == nil {
				done.Add(1)
			}
		}
		request, cancel := context.WithCancel(t.Context())
		start := time.Now()
		for range maxRunning {
			r.Go(request, slow)
		}
		cancel() // the response was sent
		if time.Since(start) != 0 {
			t.Error("Go waited for the work")
		}
		r.Go(request, slow) // no place left
		if time.Since(start) != time.Second {
			t.Error("Go did not run the work itself")
		}
		r.Go(request, func(context.Context) { panic("bug") })
		r.Close(t.Context())
		if got := done.Load(); got != maxRunning+1 {
			t.Errorf("%d of %d finished", got, maxRunning+1)
		}

		r.Go(t.Context(), func(ctx context.Context) { <-ctx.Done() })
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		start = time.Now()
		r.Close(short)
		if time.Since(start) != time.Second {
			t.Error("Close waited longer than its context")
		}
		r.Close(t.Context()) // the work itself has a limit
	})
}
