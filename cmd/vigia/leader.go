package main

import (
	"context"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/collectors"
	"github.com/Yhanko/vigia/internal/modules/monitors"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// addRescueOnlyWorkers registers in the worker every job kind that the
// dispatcher or the fetcher works. TestLeaderKnowsEveryJobKind fails when a new
// kind is missing.
func addRescueOnlyWorkers(workers *river.Workers) {
	jobs.AddRescueOnly[alerts.AlertNotificationArgs](workers)
	jobs.AddRescueOnly[fetcherNoopArgs](workers)
	jobs.AddRescueOnly[monitors.CheckArgs](workers)
	jobs.AddRescueOnly[collectors.RunCollectorArgs](workers)
	jobs.AddRescueOnly[collectors.ScheduleDueCollectorsArgs](workers)
	jobs.AddRescueOnly[sso.RecheckDomainsArgs](workers)
}

// collectorSchedule enqueues, from the worker, the job that the fetcher works to
// find due collectors: only the leader may have periodic jobs.
func collectorSchedule() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(30*time.Second),
		func() (river.JobArgs, *river.InsertOpts) { return collectors.ScheduleDueCollectorsArgs{}, nil }, nil)
}

// ssoDomainSchedule enqueues, from the worker, the DNS checks that the fetcher
// makes.
func ssoDomainSchedule() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(sso.RecheckInterval),
		func() (river.JobArgs, *river.InsertOpts) { return sso.RecheckDomainsArgs{}, nil }, nil)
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
