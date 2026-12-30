package main

import (
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/dashboards"
	"github.com/Yhanko/vigia/internal/modules/monitors"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/features"
)

// monitorIncidents is how monitors open incidents. It is nil until incident
// management exists (Phase 4): monitors then only keep their own state.
var monitorIncidents monitors.Incidents

func newMonitorsHandler(pool *pgxpool.Pool, orgs *organizations.Service, limits *quotas.Service, client *river.Client[pgx.Tx],
	clk clock.Clock, proxies []netip.Prefix, logger *slog.Logger,
) (*monitors.Handler, error) {
	svc, err := monitors.NewService(monitors.ServiceConfig{
		Pool: pool, Authorizer: orgs, Limiter: limits, Enqueuer: monitors.RiverEnqueuer{Client: client},
		Incidents: monitorIncidents, Clock: clk,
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
	river.AddWorker(workers, &monitors.CheckWorker{
		Checker: monitors.NewChecker(d.pool, prober, monitorIncidents, clock.System{}, d.logger),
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
