package main

import (
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/oncall"
	"github.com/Yhanko/vigia/internal/platform/clock"
)

// addEscalationWorker registers, in the worker, the job that tells the next
// level of the incidents that nobody acknowledged (ADR-044 §3.3).
func addEscalationWorker(workers *river.Workers, pool *pgxpool.Pool, client *river.Client[pgx.Tx], publisher oncall.Publisher, logger *slog.Logger) (*river.PeriodicJob, error) {
	inc, err := incidents.NewService(incidents.ServiceConfig{Pool: pool, Logger: logger})
	if err != nil {
		return nil, err
	}
	notifier, err := alerts.NewIncidentNotifier(inc, alerts.RiverTxEnqueuer{Client: client}, logger)
	if err != nil {
		return nil, err
	}
	river.AddWorker(workers, &oncall.EscalateWorker{Engine: oncall.NewEngine(pool, notifier, publisher, clock.System{}, logger)})
	return river.NewPeriodicJob(river.PeriodicInterval(oncall.Interval),
		func() (river.JobArgs, *river.InsertOpts) { return oncall.EscalateArgs{}, nil }, nil), nil
}
