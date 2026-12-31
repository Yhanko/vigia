//go:build integration

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/monitors"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

type scriptedProbe struct{ up bool }

func (p *scriptedProbe) Check(context.Context, monitors.Target) (monitors.Outcome, error) {
	if p.up {
		return monitors.Outcome{Up: true, HTTPStatus: 200, Latency: time.Millisecond, Attempts: 1}, nil
	}
	return monitors.Outcome{ErrorCode: ssrf.CodeTimeout, Attempts: 1}, nil
}

type sentNotifications struct {
	args []alerts.AlertNotificationArgs
}

func (s *sentNotifications) InsertNotificationTx(_ context.Context, _ pgx.Tx, args alerts.AlertNotificationArgs) error {
	s.args = append(s.args, args)
	return nil
}

func (s *sentNotifications) take() (triggers []string) {
	for _, a := range s.args {
		triggers = append(triggers, a.TriggerType)
	}
	s.args = nil
	return triggers
}

type noLimit struct{ monitors.Limiter }

type recordedStream struct{ types []string }

func (r *recordedStream) PublishStreamEvent(_ context.Context, ev alerts.MetricAlertStreamEvent) {
	r.types = append(r.types, ev.Type)
}

// TestMonitorOpensIncidents covers CTO #116 with the real incidents service,
// silences and maintenance windows.
func TestMonitorOpensIncidents(t *testing.T) {
	db := dbtest.Start(t)
	org, other := db.SeedOrg(t, "mon-a"), db.SeedOrg(t, "mon-b")
	ctx := context.Background()
	clk := clock.NewFake(time.Now().UTC().Truncate(time.Second))
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sent, live, probe := &sentNotifications{}, &recordedStream{}, &scriptedProbe{}
	inc, err := newMonitorIncidents(db.App, sent, live, clk, logger)
	if err != nil {
		t.Fatal(err)
	}
	checker := monitors.NewChecker(db.App, probe, inc, clk, logger)
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: db.App, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := monitors.NewService(monitors.ServiceConfig{Pool: db.App, Authorizer: orgs, Limiter: noLimit{}, Enqueuer: monitors.RiverEnqueuer{}, Incidents: inc, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}

	newMonitor := func(t *testing.T) string {
		t.Helper()
		id := uuid.NewString()
		db.Exec(t, `INSERT INTO monitors (id, organization_id, project_id, environment_id, name, url, method, interval_seconds, timeout_ms, retries, failure_threshold, recovery_threshold, severity)
			VALUES ($1, $2, $3, $4, 'Shop', 'https://shop.example', 'GET', 60, 1000, 0, 2, 1, 'critical')`, id, org.ID, org.Project, org.Environment)
		sent.take()
		live.types = nil
		return id
	}
	check := func(t *testing.T, id string, up bool) {
		t.Helper()
		clk.Advance(time.Minute)
		probe.up = up
		if err := checker.Run(ctx, monitors.CheckArgs{OrganizationID: org.ID.String(), MonitorID: id, ScheduledAt: clk.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	incidents := func(t *testing.T, id, status string) int {
		t.Helper()
		var n int
		if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE organization_id = $1 AND source_type = 'monitor' AND source_id = $2 AND status = $3`, org.ID, id, status).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	want := func(t *testing.T, what string, got []string, trigger string, some bool) {
		t.Helper()
		if (len(got) > 0) != some {
			t.Errorf("%s: %d notifications", what, len(got))
		}
		for _, g := range got {
			if g != trigger {
				t.Errorf("%s: notification %q, want %q", what, g, trigger)
			}
		}
	}
	silence := func(t *testing.T, org dbtest.Org, d time.Duration) {
		t.Helper()
		db.Exec(t, `INSERT INTO silences (id, organization_id, environment_id, reason, starts_at, ends_at) VALUES ($1, $2, $3, 'x', $4, $5)`,
			uuid.New(), org.ID, org.Environment, clk.Now().Add(-time.Hour), clk.Now().Add(d))
	}

	t.Run("opens once, recovers and tells people", func(t *testing.T) {
		id := newMonitor(t)
		check(t, id, false)
		want(t, "first failure", sent.take(), "", false)
		check(t, id, false)
		want(t, "down", sent.take(), alerts.TriggerMonitor, true)
		check(t, id, false)
		want(t, "still down", sent.take(), "", false)
		if n := incidents(t, id, "open"); n != 1 {
			t.Fatalf("%d open incidents, want 1", n)
		}
		check(t, id, true)
		want(t, "recovered", sent.take(), alerts.TriggerRecovered, true)
		if n := incidents(t, id, "resolved"); n != 1 {
			t.Errorf("%d resolved incidents, want 1", n)
		}
		seen := map[string]bool{}
		for _, k := range live.types {
			seen[k] = true
		}
		for _, k := range []string{"incident.created", "incident.updated", "notification.created"} {
			if !seen[k] {
				t.Errorf("no real-time event %s", k)
			}
		}
	})
	t.Run("silence", func(t *testing.T) {
		id := newMonitor(t)
		silence(t, other, 24*time.Hour) // of another organization: no effect
		silence(t, org, 150*time.Second)
		check(t, id, false)
		check(t, id, false)
		want(t, "silenced", sent.take(), "", false)
		if n := incidents(t, id, "open"); n != 1 {
			t.Fatalf("%d open incidents, want 1", n)
		}
		check(t, id, false)
		want(t, "after the silence", sent.take(), alerts.TriggerMonitor, true)
		check(t, id, false)
		want(t, "told only once", sent.take(), "", false)
		check(t, id, true)
		want(t, "recovered", sent.take(), alerts.TriggerRecovered, true)
	})
	t.Run("nobody hears of a recovery without the failure", func(t *testing.T) {
		id := newMonitor(t)
		silence(t, org, 150*time.Second)
		check(t, id, false)
		check(t, id, false)
		check(t, id, true)
		want(t, "recovered", sent.take(), "", false)
	})
	t.Run("maintenance", func(t *testing.T) {
		id := newMonitor(t)
		db.Exec(t, `INSERT INTO maintenance_windows (id, organization_id, project_id, title, starts_at, ends_at) VALUES ($1, $2, $3, 'x', $4, $5)`,
			uuid.New(), org.ID, org.Project, clk.Now().Add(-time.Hour), clk.Now().Add(150*time.Second))
		check(t, id, false)
		check(t, id, false)
		if n := incidents(t, id, "open"); n != 0 {
			t.Fatalf("%d incidents during maintenance", n)
		}
		check(t, id, false)
		check(t, id, false)
		want(t, "still down afterwards", sent.take(), alerts.TriggerMonitor, true)
	})
	t.Run("somebody disables or deletes the monitor", func(t *testing.T) {
		actor := organizations.Actor{UserID: org.Owner.String(), MFAEnabled: true}
		for name, stop := range map[string]func(id string) error{
			"disable": func(id string) error {
				_, err := svc.Update(ctx, org.Tenant(), actor, id, func(s *monitors.Settings) { s.Enabled = false })
				return err
			},
			"delete": func(id string) error { return svc.Delete(ctx, org.Tenant(), actor, id) },
		} {
			id := newMonitor(t)
			check(t, id, false)
			check(t, id, false)
			sent.take()
			if err := stop(id); err != nil {
				t.Fatal(err)
			}
			if n := incidents(t, id, "open"); n != 0 {
				t.Errorf("%s: incident still open", name)
			}
			want(t, name+": the site did not recover", sent.take(), "", false)
		}
	})
}
