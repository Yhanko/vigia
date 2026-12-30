package main

import (
	"context"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/monitors"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// addRescueOnlyWorkers registers in the worker every job kind that the
// dispatcher or the fetcher works. TestLeaderKnowsEveryJobKind fails when a new
// kind is missing.
func addRescueOnlyWorkers(workers *river.Workers) {
	jobs.AddRescueOnly[alerts.AlertNotificationArgs](workers)
	jobs.AddRescueOnly[fetcherNoopArgs](workers)
	jobs.AddRescueOnly[monitors.CheckArgs](workers)
}

// probeProviders runs probe now and then at every interval until ctx ends.
func probeProviders(ctx context.Context, probe func(context.Context), every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		probe(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
