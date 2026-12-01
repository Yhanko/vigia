package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ShutdownPlan describes the graceful shutdown of a process's listeners
// (README §22 "graceful shutdown").
type ShutdownPlan struct {
	// Drain is flipped first, so /health/ready answers 503 and the reverse
	// proxy stops routing new requests to this instance.
	Drain *Drain
	// DrainDelay is how long to keep serving after the flip, so the proxy's
	// next health check sees it. Zero skips the wait (tests, development).
	DrainDelay time.Duration
	// Timeout bounds how long in-flight requests may take to finish once the
	// public listeners stop accepting. It must fit inside the container's
	// stop_grace_period together with DrainDelay, or SIGKILL cuts requests.
	Timeout time.Duration
	// Public servers stop first; Admin stops last so health and metrics stay
	// observable for the whole drain.
	Public []*http.Server
	Admin  *http.Server
}

// Run executes the plan. ctx cancels the drain wait early (a second signal).
func (p ShutdownPlan) Run(ctx context.Context) error {
	if p.Drain != nil {
		p.Drain.Start()
	}
	if p.DrainDelay > 0 {
		t := time.NewTimer(p.DrainDelay)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.Timeout)
	defer cancel()

	var errs []error
	for _, srv := range p.Public {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown %s: %w", srv.Addr, err))
		}
	}
	if p.Admin != nil {
		if err := p.Admin.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown admin %s: %w", p.Admin.Addr, err))
		}
	}
	return errors.Join(errs...)
}
