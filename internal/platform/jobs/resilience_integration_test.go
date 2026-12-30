//go:build integration

package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

type foreignArgs struct{}

func (foreignArgs) Kind() string { return "test_foreign_job" }

// cuttableDialer simulates a database that goes away and comes back.
type cuttableDialer struct {
	mu    sync.Mutex
	down  bool
	conns map[net.Conn]struct{}
}

func (d *cuttableDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return nil, errors.New("simulated outage")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err == nil {
		d.conns[c] = struct{}{}
	}
	return c, err
}

func (d *cuttableDialer) set(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
	if down {
		for c := range d.conns {
			_ = c.Close()
		}
		clear(d.conns)
	}
}

// TestJobResilience covers README §15.3 for the queue: killed process, clients
// that must not lead, and a database outage while jobs run.
func TestJobResilience(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	pool := startJobsPG(t)

	start := func(t *testing.T, p *pgxpool.Pool, role jobs.Role, workers *river.Workers) {
		t.Helper()
		c, err := jobs.NewClient(jobs.ClientOptions{Pool: p, Role: role, Workers: workers})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			stopCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			_ = c.StopAndCancel(stopCtx)
		})
	}
	eventually := func(t *testing.T, limit time.Duration, what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for: %s", what)
	}
	state := func(kind string) (s string) {
		_ = pool.QueryRow(ctx, `SELECT state FROM river_job WHERE kind = $1 ORDER BY id DESC LIMIT 1`, kind).Scan(&s)
		return s
	}
	// What SIGKILL leaves behind: a row in 'running' that nobody is working.
	orphan := func(t *testing.T, kind, args, queue string, age time.Duration) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO river_job (kind, args, queue, state, attempt, max_attempts, attempted_at, attempted_by, priority, scheduled_at)
			VALUES ($1, $2, $3, 'running', 1, 5, now() - make_interval(secs => $4), '{dead}', 1, now())`, kind, args, queue, age.Seconds()); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("only the worker leads", func(t *testing.T) {
		for role, workers := range map[jobs.Role]*river.Workers{jobs.RoleDispatcher: river.NewWorkers(), jobs.RoleFetcher: river.NewWorkers()} {
			river.AddWorker(workers, &testJobWorker{seen: map[string]int{}})
			start(t, pool, role, workers)
		}
		time.Sleep(6 * time.Second)
		var leaders int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM river_leader`).Scan(&leaders); err != nil || leaders != 0 {
			t.Fatalf("a dispatcher or fetcher became leader (n=%d, err=%v)", leaders, err)
		}
		_, err := jobs.NewClient(jobs.ClientOptions{
			Pool: pool, Role: jobs.RoleFetcher, Workers: river.NewWorkers(),
			PeriodicJobs: []*river.PeriodicJob{river.NewPeriodicJob(river.PeriodicInterval(time.Hour), func() (river.JobArgs, *river.InsertOpts) { return foreignArgs{}, nil }, nil)},
		})
		if err == nil {
			t.Fatal("periodic jobs outside the worker were accepted; they would never run")
		}
	})

	dialer := &cuttableDialer{conns: map[net.Conn]struct{}{}}
	cfg, err := pgxpool.ParseConfig(pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.DialFunc = dialer.dial
	flaky, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(flaky.Close)

	orphan(t, "test_job", `{"key":"killed"}`, jobs.QueueIngest, jobs.RescueAfter+time.Minute)
	orphan(t, "test_foreign_job", `{}`, jobs.QueueNotifications, jobs.RescueAfter+time.Minute)

	w := &testJobWorker{seen: map[string]int{}}
	workers := river.NewWorkers()
	river.AddWorker(workers, w)
	jobs.AddRescueOnly[foreignArgs](workers)
	start(t, flaky, jobs.RoleWorker, workers)
	runs := func(key string) int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.seen[key]
	}

	t.Run("jobs of a killed process run again", func(t *testing.T) {
		eventually(t, time.Minute, "the orphan job to run", func() bool { return runs("killed") == 1 })
		if s := state("test_foreign_job"); s != "retryable" && s != "available" {
			t.Fatalf("orphan job of another process is %q, want it back in its queue", s)
		}
	})

	t.Run("a database outage loses no jobs", func(t *testing.T) {
		insert, err := jobs.NewClient(jobs.ClientOptions{Pool: pool, Role: jobs.RoleInsertOnly})
		if err != nil {
			t.Fatal(err)
		}
		const n = 40
		for i := range n {
			if _, err := insert.Insert(ctx, testJobArgs{Key: fmt.Sprintf("outage-%d", i), DelayMS: 100}, &river.InsertOpts{Queue: jobs.QueueIngest}); err != nil {
				t.Fatal(err)
			}
		}
		dialer.set(true)
		time.Sleep(3 * time.Second)
		dialer.set(false)
		// Jobs whose result could not be saved stay 'running': age them so that
		// the rescuer takes them now instead of in RescueAfter.
		time.Sleep(2 * time.Second)
		if _, err := pool.Exec(ctx, `UPDATE river_job SET attempted_at = attempted_at - interval '10 minutes' WHERE state = 'running' AND kind = 'test_job'`); err != nil {
			t.Fatal(err)
		}
		eventually(t, 90*time.Second, "every job to complete after the outage", func() bool {
			var left int
			err := pool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = 'test_job' AND state <> 'completed'`).Scan(&left)
			return err == nil && left == 0
		})
		for i := range n {
			if runs(fmt.Sprintf("outage-%d", i)) == 0 {
				t.Fatalf("job %d never ran", i)
			}
		}
	})
}
