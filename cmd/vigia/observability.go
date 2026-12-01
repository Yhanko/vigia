package main

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

// The modules keep plain atomic counters so they stay free of Prometheus;
// these collectors translate them at scrape time (README §14.1).

var (
	ingestEventsDesc = prometheus.NewDesc("vigia_ingest_events_total",
		"Sentry events by ingestion outcome (accepted, deduplicated, filtered).", []string{"outcome"}, nil)
	ingestRateLimitedDesc = prometheus.NewDesc("vigia_ingest_rate_limited_total",
		"Ingestion requests answered 429 by reason (backpressure, rate_limited, quota_exceeded).", []string{"reason"}, nil)
	ingestDroppedDesc = prometheus.NewDesc("vigia_ingest_items_dropped_total",
		"Envelope items accepted and discarded because the MVP does not support them.", []string{"type"}, nil)
	ingestCtxCancelledDesc = prometheus.NewDesc("vigia_ingest_enqueue_ctx_cancelled_total",
		"Enqueues whose request context ended while the batch was in flight (CTO #56).", nil, nil)
)

type ingestionCollector struct {
	m        *ingestion.Metrics
	enqueuer *ingestion.BatchingRiverEnqueuer
}

func (c ingestionCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- ingestEventsDesc
	ch <- ingestRateLimitedDesc
	ch <- ingestDroppedDesc
	ch <- ingestCtxCancelledDesc
}

func (c ingestionCollector) Collect(ch chan<- prometheus.Metric) {
	counter := prometheus.CounterValue
	ch <- prometheus.MustNewConstMetric(ingestEventsDesc, counter, float64(c.m.EventsAccepted.Load()), "accepted")
	ch <- prometheus.MustNewConstMetric(ingestEventsDesc, counter, float64(c.m.EventsDeduped.Load()), "deduplicated")
	ch <- prometheus.MustNewConstMetric(ingestEventsDesc, counter, float64(c.m.EventsFiltered.Load()), "filtered")
	c.m.RangeRateLimited(func(reason string, n int64) {
		ch <- prometheus.MustNewConstMetric(ingestRateLimitedDesc, counter, float64(n), reason)
	})
	c.m.RangeDropped(func(itemType string, n int64) {
		ch <- prometheus.MustNewConstMetric(ingestDroppedDesc, counter, float64(n), itemType)
	})
	if c.enqueuer != nil {
		ch <- prometheus.MustNewConstMetric(ingestCtxCancelledDesc, counter, float64(c.enqueuer.CtxCancelledTotal()))
	}
}

var (
	jobsEventsDesc = prometheus.NewDesc("vigia_jobs_total",
		"River jobs finished by this process, by outcome.", []string{"role", "outcome"}, nil)
	jobsDurationDesc = prometheus.NewDesc("vigia_jobs_duration_seconds_total",
		"Total run time of the jobs finished by this process.", []string{"role"}, nil)
)

type jobsCollector struct {
	role string
	m    *jobs.Metrics
}

func (c jobsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- jobsEventsDesc
	ch <- jobsDurationDesc
}

func (c jobsCollector) Collect(ch chan<- prometheus.Metric) {
	counter := prometheus.CounterValue
	ch <- prometheus.MustNewConstMetric(jobsEventsDesc, counter, float64(c.m.Completed.Load()), c.role, "completed")
	ch <- prometheus.MustNewConstMetric(jobsEventsDesc, counter, float64(c.m.Failed.Load()), c.role, "failed")
	ch <- prometheus.MustNewConstMetric(jobsEventsDesc, counter, float64(c.m.Discarded.Load()), c.role, "discarded")
	ch <- prometheus.MustNewConstMetric(jobsDurationDesc, counter, time.Duration(c.m.TotalDurationNS.Load()).Seconds(), c.role)
}

// deliveryMetrics implements notifications.DeliveryObserver.
type deliveryMetrics struct {
	deliveries *prometheus.CounterVec
	latency    *prometheus.HistogramVec
}

func newDeliveryMetrics() *deliveryMetrics {
	return &deliveryMetrics{
		deliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vigia_notification_deliveries_total",
			Help: "Notification delivery attempts by channel and outcome (sent, retry, failed, suppressed).",
		}, []string{"channel", "outcome"}),
		latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "vigia_notification_provider_latency_seconds",
			Help:    "Provider call latency of successful sends, by channel.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10},
		}, []string{"channel"}),
	}
}

func (d *deliveryMetrics) collectors() []prometheus.Collector {
	return []prometheus.Collector{d.deliveries, d.latency}
}

// ObserveDelivery records one attempt; the labels are bounded enums.
func (d *deliveryMetrics) ObserveDelivery(channel port.Channel, outcome notifications.DeliveryOutcome, latency time.Duration) {
	d.deliveries.WithLabelValues(string(channel), string(outcome)).Inc()
	if outcome == notifications.OutcomeSent {
		d.latency.WithLabelValues(string(channel)).Observe(latency.Seconds())
	}
}
