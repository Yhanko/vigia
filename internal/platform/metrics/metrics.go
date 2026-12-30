// Package metrics exposes the platform's own Prometheus metrics (README §14.1).
//
// Every process (api, worker, dispatcher) owns one Registry and serves it on
// the internal admin listener only (ADMIN_PORT, never the public router; see
// threat model "/metrics só na rede interna"). Labels are always bounded
// (route templates, queue names, channels, outcome enums): never tenant IDs,
// raw URLs or user input, so a hostile client cannot explode cardinality.
package metrics

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "vigia"

// unmatchedRoute labels requests that matched no route, so scanners hitting
// random paths cannot create one series per path.
const unmatchedRoute = "unmatched"

// Registry is a process-wide Prometheus registry with the Go runtime and
// process collectors already registered.
type Registry struct {
	reg *prometheus.Registry
}

// NewRegistry builds a Registry for the named service (api, worker, dispatcher).
func NewRegistry(service, version string) *Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace:   namespace,
			Name:        "build_info",
			Help:        "Always 1; labels carry the running service and version.",
			ConstLabels: prometheus.Labels{"service": service, "version": version},
		}, func() float64 { return 1 }),
	)
	return &Registry{reg: reg}
}

// MustRegister registers extra collectors; it panics on duplicate names, which
// is a programming error caught at start-up.
func (r *Registry) MustRegister(cs ...prometheus.Collector) { r.reg.MustRegister(cs...) }

// Gatherer exposes the underlying registry (tests and custom exporters).
func (r *Registry) Gatherer() prometheus.Gatherer { return r.reg }

// Handler serves the registry in the Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return promhttp.HandlerFor(r.reg, promhttp.HandlerOpts{
		// A broken collector must not hide the others.
		ErrorHandling:      promhttp.ContinueOnError,
		Timeout:            5 * time.Second,
		DisableCompression: false,
	})
}

// HTTPMiddleware records request count and latency per route template.
// It must be installed on the router whose routes are being measured, so the
// chi route pattern is known once the handler returns.
func (r *Registry) HTTPMiddleware() func(http.Handler) http.Handler {
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: "http",
		Name:      "requests_total",
		Help:      "HTTP requests by method, route template and status code.",
	}, []string{"method", "route", "code"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: "http",
		Name:      "request_duration_seconds",
		Help:      "HTTP request latency by method and route template.",
		// Ingestion SLO is P95 <= 100 ms (slos-capacity.md); buckets resolve it.
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
	}, []string{"method", "route"})
	size := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Subsystem: "http",
		Name:      "request_size_bytes",
		Help:      "Declared request body size by route template (requests without Content-Length are skipped).",
		Buckets:   prometheus.ExponentialBuckets(256, 4, 8), // 256 B to 4 MiB
	}, []string{"route"})
	inFlight := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: "http",
		Name:      "requests_in_flight",
		Help:      "Requests being served now (saturation).",
	})
	r.reg.MustRegister(requests, duration, size, inFlight)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			start := time.Now()
			inFlight.Inc()
			defer inFlight.Dec()
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, req)

			route := unmatchedRoute
			if rc := chi.RouteContext(req.Context()); rc != nil {
				if p := rc.RoutePattern(); p != "" {
					route = p
				}
			}
			method := boundedMethod(req.Method)
			requests.WithLabelValues(method, route, strconv.Itoa(sw.status)).Inc()
			duration.WithLabelValues(method, route).Observe(time.Since(start).Seconds())
			if req.ContentLength > 0 {
				size.WithLabelValues(route).Observe(float64(req.ContentLength))
			}
		})
	}
}

// boundedMethod maps arbitrary request methods to a fixed set of labels.
func boundedMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		return "OTHER"
	}
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// PoolCollector exports pgxpool statistics (README §14.1 "pool de BD").
func PoolCollector(pool *pgxpool.Pool) prometheus.Collector {
	return &poolCollector{pool: pool}
}

type poolCollector struct{ pool *pgxpool.Pool }

var (
	poolTotalDesc    = prometheus.NewDesc(namespace+"_db_pool_connections", "Connections in the pool by state.", []string{"state"}, nil)
	poolMaxDesc      = prometheus.NewDesc(namespace+"_db_pool_max_connections", "Configured maximum pool size.", nil, nil)
	poolWaitDesc     = prometheus.NewDesc(namespace+"_db_pool_acquire_wait_total", "Acquires that had to wait for a free connection.", nil, nil)
	poolWaitTimeDesc = prometheus.NewDesc(namespace+"_db_pool_acquire_wait_seconds_total", "Total time spent waiting to acquire a connection.", nil, nil)
)

func (c *poolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- poolTotalDesc
	ch <- poolMaxDesc
	ch <- poolWaitDesc
	ch <- poolWaitTimeDesc
}

func (c *poolCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(poolTotalDesc, prometheus.GaugeValue, float64(s.AcquiredConns()), "acquired")
	ch <- prometheus.MustNewConstMetric(poolTotalDesc, prometheus.GaugeValue, float64(s.IdleConns()), "idle")
	ch <- prometheus.MustNewConstMetric(poolTotalDesc, prometheus.GaugeValue, float64(s.ConstructingConns()), "constructing")
	ch <- prometheus.MustNewConstMetric(poolMaxDesc, prometheus.GaugeValue, float64(s.MaxConns()))
	ch <- prometheus.MustNewConstMetric(poolWaitDesc, prometheus.CounterValue, float64(s.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(poolWaitTimeDesc, prometheus.CounterValue, s.AcquireDuration().Seconds())
}

// QueueStatsSource reads River queue depth per (queue, state) and the age of
// the oldest available job per queue.
type QueueStatsSource interface {
	QueueSnapshot(ctx context.Context) ([]QueueSample, error)
}

// QueueSample is one row of a queue snapshot.
type QueueSample struct {
	Queue     string
	State     string
	Count     int64
	OldestAge time.Duration // only meaningful for state "available"
}

// QueueCollector exports River queue depth and lag (README §14.1 "Fila").
// The snapshot runs at scrape time with a short timeout so a slow database
// never stalls the scrape.
func QueueCollector(src QueueStatsSource) prometheus.Collector {
	return &queueCollector{src: src}
}

type queueCollector struct{ src QueueStatsSource }

var (
	queueJobsDesc = prometheus.NewDesc(namespace+"_queue_jobs", "River jobs by queue and state.", []string{"queue", "state"}, nil)
	queueLagDesc  = prometheus.NewDesc(namespace+"_queue_oldest_available_seconds", "Age of the oldest available job per queue (consumer lag).", []string{"queue"}, nil)
	queueUpDesc   = prometheus.NewDesc(namespace+"_queue_snapshot_up", "1 if the last queue snapshot succeeded.", nil, nil)
)

const queueSnapshotTimeout = 2 * time.Second

func (c *queueCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- queueJobsDesc
	ch <- queueLagDesc
	ch <- queueUpDesc
}

func (c *queueCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), queueSnapshotTimeout)
	defer cancel()
	samples, err := c.src.QueueSnapshot(ctx)
	if err != nil {
		ch <- prometheus.MustNewConstMetric(queueUpDesc, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(queueUpDesc, prometheus.GaugeValue, 1)
	for _, s := range samples {
		ch <- prometheus.MustNewConstMetric(queueJobsDesc, prometheus.GaugeValue, float64(s.Count), s.Queue, s.State)
		if s.State == "available" {
			ch <- prometheus.MustNewConstMetric(queueLagDesc, prometheus.GaugeValue, s.OldestAge.Seconds(), s.Queue)
		}
	}
}
