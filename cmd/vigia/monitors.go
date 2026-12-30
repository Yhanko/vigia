package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/dashboards"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/monitors"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/modules/stream"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/features"
)

// monitorIncidents gives monitors the incidents, silences, maintenance windows
// and notifications of the alerts module.
type monitorIncidents struct{ *alerts.SourceIncidents }

func newMonitorIncidents(pool *pgxpool.Pool, enqueuer alerts.TxEnqueuer, publisher alerts.MetricStreamPublisher, clk clock.Clock, logger *slog.Logger) (monitors.Incidents, error) {
	inc, err := incidents.NewService(incidents.ServiceConfig{Pool: pool, Clock: clk, Logger: logger})
	if err != nil {
		return nil, err
	}
	src, err := alerts.NewSourceIncidents(alerts.TriggerMonitor, inc, enqueuer, publisher, logger)
	if err != nil {
		return nil, err
	}
	return monitorIncidents{src}, nil
}

func (m monitorIncidents) after(events []alerts.MetricAlertStreamEvent, err error) (monitors.Publish, error) {
	if err != nil || len(events) == 0 {
		return nil, err
	}
	return func(ctx context.Context) { m.Publish(ctx, events) }, nil
}

func (m monitorIncidents) Open(ctx context.Context, tx pgx.Tx, in monitors.OpenInput) (monitors.Publish, error) {
	return m.after(m.OpenTx(ctx, tx, incidents.OpenInput{
		OrganizationID: in.OrganizationID, ProjectID: in.ProjectID, EnvironmentID: in.EnvironmentID,
		SourceType: in.SourceType, SourceID: in.SourceID, DedupKey: in.DedupKey,
		Title: in.Title, Severity: in.Severity, OccurredAt: in.OccurredAt,
	}))
}

func (m monitorIncidents) StillDown(ctx context.Context, tx pgx.Tx, org uuid.UUID, key string, at time.Time) (monitors.Publish, error) {
	return m.after(m.RemindTx(ctx, tx, org, key, at))
}

func (m monitorIncidents) Recover(ctx context.Context, tx pgx.Tx, org uuid.UUID, key string, at time.Time) (monitors.Publish, error) {
	return m.after(m.RecoverTx(ctx, tx, org, key, at))
}

func (monitorIncidents) Close(ctx context.Context, tx pgx.Tx, org, monitor uuid.UUID, reason string, at time.Time) error {
	_, err := incidents.ResolveBySourceTx(ctx, tx, org, monitor, reason, at)
	return err
}

func (monitorIncidents) InMaintenance(ctx context.Context, tx pgx.Tx, s monitors.Scope, at time.Time) (bool, error) {
	return incidents.InMaintenanceTx(ctx, tx, incidents.Scope(s), at)
}

func newMonitorsHandler(pool *pgxpool.Pool, orgs *organizations.Service, limits *quotas.Service, client *river.Client[pgx.Tx],
	clk clock.Clock, proxies []netip.Prefix, logger *slog.Logger,
) (*monitors.Handler, error) {
	inc, err := newMonitorIncidents(pool, nil, nil, clk, logger) // the API only closes incidents
	if err != nil {
		return nil, err
	}
	svc, err := monitors.NewService(monitors.ServiceConfig{
		Pool: pool, Authorizer: orgs, Limiter: limits, Enqueuer: monitors.RiverEnqueuer{Client: client},
		Incidents: inc, Clock: clk,
	})
	if err != nil {
		return nil, err
	}
	return monitors.NewHandler(svc, proxies, logger), nil
}

// addMonitorWorkers registers, in the worker, the job that schedules checks
// and the one that drops old results.
func addMonitorWorkers(on features.Set, workers *river.Workers, pool *pgxpool.Pool, client *river.Client[pgx.Tx]) []*river.PeriodicJob {
	river.AddWorker(workers, &monitors.ScheduleWorker{Scheduler: monitors.Scheduler{
		Pool: pool, Enqueuer: monitors.RiverEnqueuer{Client: client}, Clock: clock.System{},
	}})
	river.AddWorker(workers, &monitors.RetentionWorker{Pool: pool})
	periodic := []*river.PeriodicJob{
		river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
			func() (river.JobArgs, *river.InsertOpts) { return monitors.MonitorRetentionArgs{}, nil }, nil),
	}
	if on.Enabled(features.Monitors) {
		periodic = append(periodic, river.NewPeriodicJob(river.PeriodicInterval(monitors.ScheduleInterval),
			func() (river.JobArgs, *river.InsertOpts) { return monitors.ScheduleArgs{}, nil }, nil))
	}
	return periodic
}

// addCheckWorker registers, in the fetcher, the job that makes the requests.
func addCheckWorker(d fetcherDeps, workers *river.Workers) error {
	prober, err := monitors.NewProber()
	if err != nil {
		return err
	}
	var enqueuer alerts.TxEnqueuer
	if d.insertClient != nil {
		enqueuer = alerts.RiverTxEnqueuer{Client: d.insertClient}
	}
	// The broker only publishes here: it has nothing to shut down.
	live := alertStreamAdapter{broker: stream.NewBroker(d.rdb, clock.System{}, d.logger), logger: d.logger}
	var inc monitors.Incidents
	if d.pool != nil {
		if inc, err = newMonitorIncidents(d.pool, enqueuer, live, clock.System{}, d.logger); err != nil {
			return err
		}
	}
	river.AddWorker(workers, &monitors.CheckWorker{
		Checker: monitors.NewChecker(d.pool, prober, inc, clock.System{}, d.logger),
	})
	return nil
}

// phase7API groups the handlers whose methods compositeAPIServer only forwards.
type phase7API struct {
	monitors   *monitors.Handler
	dashboards *dashboards.Handler
}

func (s compositeAPIServer) ListProjectMonitors(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.ListProjectMonitors(w, r, orgId, projectId)
}

func (s compositeAPIServer) CreateProjectMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, p api.CreateProjectMonitorParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.CreateProjectMonitor(w, r, orgId, projectId, p)
}

func (s compositeAPIServer) GetMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.GetMonitor(w, r, orgId, monitorId)
}

func (s compositeAPIServer) UpdateMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.UpdateMonitorParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.UpdateMonitor(w, r, orgId, monitorId, p)
}

func (s compositeAPIServer) DeleteMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.DeleteMonitorParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.DeleteMonitor(w, r, orgId, monitorId, p)
}

func (s compositeAPIServer) TestMonitor(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.TestMonitorParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.TestMonitor(w, r, orgId, monitorId, p)
}

func (s compositeAPIServer) ListMonitorResults(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.ListMonitorResultsParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.ListMonitorResults(w, r, orgId, monitorId, p)
}

func (s compositeAPIServer) GetMonitorUptime(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, monitorId api.MonitorIDPath, p api.GetMonitorUptimeParams) {
	if s.phase7.monitors == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.monitors.GetMonitorUptime(w, r, orgId, monitorId, p)
}

func (s compositeAPIServer) ListDashboards(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.phase7.dashboards == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.dashboards.ListDashboards(w, r, orgId)
}

func (s compositeAPIServer) CreateDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, p api.CreateDashboardParams) {
	if s.phase7.dashboards == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.dashboards.CreateDashboard(w, r, orgId, p)
}

func (s compositeAPIServer) GetDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath) {
	if s.phase7.dashboards == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.dashboards.GetDashboard(w, r, orgId, dashboardId)
}

func (s compositeAPIServer) UpdateDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath, p api.UpdateDashboardParams) {
	if s.phase7.dashboards == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.dashboards.UpdateDashboard(w, r, orgId, dashboardId, p)
}

func (s compositeAPIServer) DeleteDashboard(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, dashboardId api.DashboardIDPath, p api.DeleteDashboardParams) {
	if s.phase7.dashboards == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.phase7.dashboards.DeleteDashboard(w, r, orgId, dashboardId, p)
}
