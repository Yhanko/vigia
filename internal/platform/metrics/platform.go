package metrics

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

// JobMetrics records job attempts by kind (README §14.1 "Workers", "Fila").
// Kinds and queues are constants in the code, so the labels are bounded.
type JobMetrics struct {
	attempts    *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	wait        *prometheus.HistogramVec
	redelivered *prometheus.CounterVec
	lastSuccess *prometheus.GaugeVec
}

// NewJobMetrics builds and registers the job metrics.
func (r *Registry) NewJobMetrics() *JobMetrics {
	m := &JobMetrics{
		attempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "job_attempts_total", Help: "Job attempts by kind and outcome (ok, error, cancelled, snoozed).",
		}, []string{"kind", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace, Name: "job_duration_seconds", Help: "Run time of one job attempt.",
			Buckets: []float64{.005, .025, .1, .5, 1, 5, 15, 60, 300},
		}, []string{"kind"}),
		wait: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace, Name: "job_queue_wait_seconds", Help: "Time between a job being due and the attempt starting.",
			// The processing SLOs sit at 10, 15, 30 and 45 s (slos-capacity.md).
			Buckets: []float64{.1, .5, 1, 5, 10, 15, 30, 45, 60, 300, 900},
		}, []string{"queue"}),
		redelivered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "job_redeliveries_total", Help: "Attempts beyond the first one.",
		}, []string{"queue"}),
		lastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "job_last_success_timestamp_seconds", Help: "Unix time of the last successful attempt in this process.",
		}, []string{"kind"}),
	}
	r.reg.MustRegister(m.attempts, m.duration, m.wait, m.redelivered, m.lastSuccess)
	return m
}

// Observe records one attempt.
func (m *JobMetrics) Observe(kind, queue, outcome string, redelivery, ok bool, wait, run time.Duration) {
	m.attempts.WithLabelValues(kind, outcome).Inc()
	m.duration.WithLabelValues(kind).Observe(run.Seconds())
	m.wait.WithLabelValues(queue).Observe(wait.Seconds())
	if redelivery {
		m.redelivered.WithLabelValues(queue).Inc()
	}
	if ok {
		m.lastSuccess.WithLabelValues(kind).SetToCurrentTime()
	}
}

// QueryObserver records query latency by operation; it matches
// telemetry.QueryObserver.
func (r *Registry) QueryObserver() func(operation string, d time.Duration, failed bool) {
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: "db", Name: "query_duration_seconds", Help: "Query latency by SQL operation.",
		Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 3, 10},
	}, []string{"operation"})
	errs := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: "db", Name: "query_errors_total", Help: "Failed queries by SQL operation (no rows is not a failure).",
	}, []string{"operation"})
	r.reg.MustRegister(duration, errs)
	return func(op string, d time.Duration, failed bool) {
		duration.WithLabelValues(op).Observe(d.Seconds())
		if failed {
			errs.WithLabelValues(op).Inc()
		}
	}
}

// StorageStats is a snapshot of the database storage (README §14.1 "Storage").
type StorageStats struct {
	DatabaseBytes  int64
	Connections    int64
	MaxConnections int64
	// OldestChunk is the start of the oldest chunk per hypertable: when it is
	// older than the retention, the retention job is not running.
	OldestChunk map[string]time.Time
	// Heartbeats is the last success of jobs outside the Go processes (backup).
	Heartbeats map[string]time.Time
}

// StorageStatsSource reads StorageStats.
type StorageStatsSource interface {
	StorageStats(ctx context.Context) (StorageStats, error)
}

const (
	storageCacheTTL       = time.Minute
	storageQueryTimeout   = 3 * time.Second
	redisCollectorTimeout = 2 * time.Second
)

// StorageCollector exports StorageStats, cached for a minute because the
// database size is not free to compute.
func StorageCollector(src StorageStatsSource) prometheus.Collector {
	return &storageCollector{src: src, now: time.Now}
}

type storageCollector struct {
	src StorageStatsSource
	now func() time.Time

	mu     sync.Mutex
	at     time.Time
	cached StorageStats
	ok     bool
}

var (
	storageUpDesc        = prometheus.NewDesc(namespace+"_storage_snapshot_up", "1 if the last storage snapshot succeeded.", nil, nil)
	storageBytesDesc     = prometheus.NewDesc(namespace+"_db_size_bytes", "Size of the database on disk.", nil, nil)
	storageConnsDesc     = prometheus.NewDesc(namespace+"_db_server_connections", "Server connections to this database, all clients.", nil, nil)
	storageMaxConnsDesc  = prometheus.NewDesc(namespace+"_db_server_max_connections", "PostgreSQL max_connections.", nil, nil)
	storageChunkDesc     = prometheus.NewDesc(namespace+"_storage_oldest_chunk_age_seconds", "Age of the oldest chunk per hypertable (retention freshness).", []string{"table"}, nil)
	storageHeartbeatDesc = prometheus.NewDesc(namespace+"_heartbeat_age_seconds", "Time since the last success reported by an external job.", []string{"name"}, nil)
)

func (c *storageCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{storageUpDesc, storageBytesDesc, storageConnsDesc, storageMaxConnsDesc, storageChunkDesc, storageHeartbeatDesc} {
		ch <- d
	}
}

func (c *storageCollector) snapshot() (StorageStats, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && c.now().Sub(c.at) < storageCacheTTL {
		return c.cached, c.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), storageQueryTimeout)
	defer cancel()
	st, err := c.src.StorageStats(ctx)
	c.at, c.cached, c.ok = c.now(), st, err == nil
	return c.cached, c.ok
}

func (c *storageCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	st, ok := c.snapshot()
	if !ok {
		gauge(storageUpDesc, 0)
		return
	}
	gauge(storageUpDesc, 1)
	gauge(storageBytesDesc, float64(st.DatabaseBytes))
	gauge(storageConnsDesc, float64(st.Connections))
	gauge(storageMaxConnsDesc, float64(st.MaxConnections))
	for table, t := range st.OldestChunk {
		gauge(storageChunkDesc, c.now().Sub(t).Seconds(), table)
	}
	for name, t := range st.Heartbeats {
		gauge(storageHeartbeatDesc, c.now().Sub(t).Seconds(), name)
	}
}

// RedisInfoClient is the part of the Redis client the collector uses.
type RedisInfoClient interface {
	Info(ctx context.Context, section ...string) *redis.StringCmd
}

// RedisCollector exports Redis availability and memory. With noeviction, a
// full Redis refuses writes and ingestion fails closed (ADR-009).
func RedisCollector(c RedisInfoClient) prometheus.Collector { return redisCollector{c} }

type redisCollector struct{ c RedisInfoClient }

var (
	redisUpDesc     = prometheus.NewDesc(namespace+"_redis_up", "1 if Redis answered.", nil, nil)
	redisUsedDesc   = prometheus.NewDesc(namespace+"_redis_memory_used_bytes", "Redis used_memory.", nil, nil)
	redisMaxDesc    = prometheus.NewDesc(namespace+"_redis_memory_max_bytes", "Redis maxmemory (0 means unlimited).", nil, nil)
	redisInfoFields = map[string]*prometheus.Desc{"used_memory": redisUsedDesc, "maxmemory": redisMaxDesc}
)

func (redisCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- redisUpDesc
	ch <- redisUsedDesc
	ch <- redisMaxDesc
}

func (r redisCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), redisCollectorTimeout)
	defer cancel()
	info, err := r.c.Info(ctx, "memory").Result()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(redisUpDesc, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(redisUpDesc, prometheus.GaugeValue, 1)
	for line := range strings.Lines(info) {
		key, val, found := strings.Cut(strings.TrimSpace(line), ":")
		desc, wanted := redisInfoFields[key]
		if !found || !wanted {
			continue
		}
		if n, err := strconv.ParseFloat(val, 64); err == nil {
			ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, n)
		}
	}
}
