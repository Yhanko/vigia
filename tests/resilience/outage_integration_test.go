//go:build integration

// Package resilience_test takes PostgreSQL and Redis away from a running
// installation (README §15.3).
package resilience_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Yhanko/vigia/tests/internal/apptest"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// traffic sends one event after another and remembers which were accepted.
type traffic struct {
	url, key string
	client   http.Client

	mu       sync.Mutex
	accepted []string
	statuses map[int]int // since the last reset; 0 is no answer
}

func (tr *traffic) run(ctx context.Context) {
	for n := 0; ctx.Err() == nil; n++ {
		id := fmt.Sprintf("drill-%d", n)
		body, _ := json.Marshal(map[string]any{"events": []any{map[string]any{
			"event_id": id, "event_type": "drill", "title": "Drill", "severity": "info",
		}}})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, tr.url+"/api/v1/ingest/events", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tr.key)
		req.Header.Set("Content-Type", "application/json")
		status := 0
		if resp, err := tr.client.Do(req); err == nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		tr.mu.Lock()
		tr.statuses[status]++
		if status/100 == 2 {
			tr.accepted = append(tr.accepted, id)
		}
		tr.mu.Unlock()
		time.Sleep(100 * time.Millisecond)
	}
}

func (tr *traffic) since() map[int]int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := tr.statuses
	tr.statuses = map[int]int{}
	return out
}

// TestOutages cuts each database under constant traffic. Vigia must refuse
// what it cannot keep, stay alive, come back by itself, and hold every event
// that it accepted exactly once.
func TestOutages(t *testing.T) {
	app := apptest.Start(t)
	api, worker := app.Run(t, "api"), app.Run(t, "worker")
	org := app.NewOrg(t, "drill")
	owner := app.NewUser(t, org, "owner")
	create := func(path string, body map[string]any) (id, secret string) {
		t.Helper()
		status, raw := owner.Do(t, "POST", "/organizations/"+org+path, body)
		var res struct{ ID, Secret string }
		if err := json.Unmarshal(raw, &res); err != nil || status/100 != 2 {
			t.Fatalf("%s: %d %s", path, status, raw)
		}
		return res.ID, res.Secret
	}
	project, _ := create("/projects", map[string]any{"name": "Drill", "slug": "drill"})
	_, key := create("/projects/"+project+"/credentials", map[string]any{"kind": "ingest", "name": "drill"})

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	tr := &traffic{url: app.URL, key: key, client: http.Client{Timeout: 10 * time.Second}, statuses: map[int]int{}}
	finished := make(chan struct{})
	go func() { tr.run(ctx); close(finished) }()
	healthy := func(when string) {
		t.Helper()
		start := time.Now()
		platformtest.Eventually(t, 30*time.Second, when, func() bool {
			return apptest.Status(api.Admin+"/health/ready") == 200 && apptest.Status(worker.Admin+"/health/ready") == 200 &&
				tr.since()[202]+tr.since()[200] > 0
		})
		t.Logf("%s after %s", when, time.Since(start).Round(100*time.Millisecond))
	}
	alive := func() {
		t.Helper()
		for name, p := range map[string]*apptest.Process{"api": api, "worker": worker} {
			if !p.Running() || apptest.Status(p.Admin+"/health/live") != 200 {
				t.Fatalf("%s did not survive", name)
			}
		}
	}
	healthy("traffic flows")

	const outage = 8 * time.Second
	for _, c := range []struct {
		name string
		link *apptest.Link
	}{{"PostgreSQL", app.Postgres}, {"Redis", app.Redis}} {
		c.link.Cut()
		time.Sleep(time.Second) // requests that were already inside
		tr.since()
		time.Sleep(outage)
		during := tr.since()
		t.Logf("%s down: answers %v", c.name, during)
		if during[500] > 0 || during[0] > 0 {
			t.Errorf("%s down: want clear refusals or acceptance, got %v", c.name, during)
		}
		if total := during[503] + during[202] + during[200]; total < 10 {
			t.Errorf("%s down: only %d answers in %s, each request hangs", c.name, total, outage)
		}
		alive()
		if ready := apptest.Status(api.Admin + "/health/ready"); c.link == app.Postgres && ready != 503 {
			t.Errorf("%s down: the API says it is ready (%d)", c.name, ready)
		}
		c.link.Restore(t)
		healthy(c.name + " back")
	}

	worker.Stop()
	time.Sleep(2 * time.Second)
	if during := tr.since(); during[200]+during[202] == 0 {
		t.Errorf("without a worker nothing is accepted: %v", during)
	}
	worker = app.Run(t, "worker")

	stop()
	<-finished
	stored := func() (rows, distinct int) {
		if err := app.Admin.QueryRow(context.Background(), `SELECT count(*), count(DISTINCT event_id) FROM telemetry_events
			WHERE organization_id = $1 AND event_id = ANY($2)`, org, tr.accepted).Scan(&rows, &distinct); err != nil {
			t.Fatal(err)
		}
		return rows, distinct
	}
	platformtest.Eventually(t, 60*time.Second, "every accepted event stored", func() bool {
		_, distinct := stored()
		return distinct == len(tr.accepted)
	})
	if rows, _ := stored(); rows != len(tr.accepted) {
		t.Errorf("%d rows for %d accepted events", rows, len(tr.accepted))
	}
	t.Logf("%d events accepted and stored once", len(tr.accepted))
}
