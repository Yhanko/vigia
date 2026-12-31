package metrics

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func wantLines(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(out, l) {
			t.Errorf("scrape missing %q", l)
		}
	}
}

func TestJobAndQueryMetrics(t *testing.T) {
	reg := NewRegistry("worker", "test")
	m := reg.NewJobMetrics()
	m.Observe("process", "ingest", "ok", false, true, 12*time.Second, time.Second)
	m.Observe("process", "ingest", "error", true, false, 0, time.Second)
	q := reg.QueryObserver()
	q("select", time.Millisecond, false)
	q("insert", time.Millisecond, true)
	out := scrape(t, reg)
	wantLines(t, out,
		`vigia_job_attempts_total{kind="process",outcome="error"} 1`,
		`vigia_job_redeliveries_total{queue="ingest"} 1`,
		`vigia_job_queue_wait_seconds_bucket{queue="ingest",le="10"} 1`,
		`vigia_job_queue_wait_seconds_bucket{queue="ingest",le="15"} 2`,
		`vigia_job_last_success_timestamp_seconds{kind="process"}`,
		`vigia_db_query_errors_total{operation="insert"} 1`,
	)
	if strings.Contains(out, `vigia_db_query_errors_total{operation="select"}`) {
		t.Error("a successful query counted as an error")
	}
}

type fakeStorage struct {
	calls int
	st    StorageStats
	err   error
}

func (f *fakeStorage) StorageStats(context.Context) (StorageStats, error) {
	f.calls++
	return f.st, f.err
}

func TestStorageCollectorCachesAndReportsFailure(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	src := &fakeStorage{st: StorageStats{
		DatabaseBytes: 1000, Connections: 7, MaxConnections: 100,
		OldestChunk: map[string]time.Time{"issue_events": now.Add(-time.Hour)},
		Heartbeats:  map[string]time.Time{"backup": now.Add(-2 * time.Hour)},
	}}
	c := &storageCollector{src: src, now: func() time.Time { return now }}
	reg := NewRegistry("api", "test")
	reg.MustRegister(c)
	scrape(t, reg)
	wantLines(t, scrape(t, reg),
		"vigia_storage_snapshot_up 1", "vigia_db_size_bytes 1000", "vigia_db_server_connections 7",
		`vigia_storage_oldest_chunk_age_seconds{table="issue_events"} 3600`,
		`vigia_heartbeat_age_seconds{name="backup"} 7200`)
	if src.calls != 1 {
		t.Errorf("queried %d times within the cache window", src.calls)
	}
	now, src.err = now.Add(2*storageCacheTTL), errors.New("down")
	out := scrape(t, reg)
	wantLines(t, out, "vigia_storage_snapshot_up 0")
	if strings.Contains(out, "vigia_db_size_bytes") {
		t.Error("stale values exported after a failure")
	}
}

type fakeInfo struct {
	out string
	err error
}

func (f fakeInfo) Info(ctx context.Context, _ ...string) *redis.StringCmd {
	return redis.NewStringResult(f.out, f.err)
}

func TestRedisCollector(t *testing.T) {
	reg := NewRegistry("api", "test")
	reg.MustRegister(RedisCollector(fakeInfo{out: "# Memory\r\nused_memory:1024\r\nused_memory_human:1K\r\nmaxmemory:4096\r\n"}))
	wantLines(t, scrape(t, reg), "vigia_redis_up 1", "vigia_redis_memory_used_bytes 1024", "vigia_redis_memory_max_bytes 4096")
	down := NewRegistry("api", "test")
	down.MustRegister(RedisCollector(fakeInfo{err: errors.New("down")}))
	wantLines(t, scrape(t, down), "vigia_redis_up 0")
}
