// Package background runs short work after the HTTP response, such as sending an
// account email. The caller must not need the result.
package background

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	maxRunning = 32
	timeout    = 30 * time.Second
)

// Runner limits how many functions run at once and waits for them at shutdown.
type Runner struct {
	slots  chan struct{}
	wg     sync.WaitGroup
	logger *slog.Logger
}

// NewRunner builds a Runner.
func NewRunner(logger *slog.Logger) *Runner {
	return &Runner{slots: make(chan struct{}, maxRunning), logger: logger}
}

// Go runs fn without waiting for it and without the cancellation of ctx. When
// too many are running it waits for fn instead, because losing it is worse.
func (r *Runner) Go(ctx context.Context, fn func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	run := func() {
		defer cancel()
		defer func() {
			if p := recover(); p != nil {
				r.logger.ErrorContext(ctx, "background work panicked", "panic", p)
			}
		}()
		fn(ctx)
	}
	select {
	case r.slots <- struct{}{}:
		r.wg.Go(func() {
			defer func() { <-r.slots }()
			run()
		})
	default:
		run()
	}
}

// Close waits for what is running, until ctx ends. Call it when nothing can call
// Go anymore.
func (r *Runner) Close(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		r.logger.Warn("shutdown did not wait for all background work")
	}
}
