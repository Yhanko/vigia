// Package metrics implements Phase 3 metric and generic telemetry event
// ingestion, transactional 1-minute roll-up, cardinality protection, anti-DoS
// query enforcement, and the ClickHouse-ready TelemetryStore abstraction
// (ADR-007, ADR-016, README §7.1, §8.3–8.5, §9.2).
package metrics

import (
	"errors"
	"fmt"
	"time"
)

const (
	TypeGauge   = "gauge"
	TypeCounter = "counter"

	SourcePush  = "push"
	SourcePull  = "pull"
	SourceCheck = "check"
	SourceOTel  = "otel"

	// Ingestion limits (ADR-007 §3.2, ADR-016 §3.2, README §7.1).
	MaxCompressedBodyBytes   int64 = 1 << 20  // 1 MiB
	MaxDecompressedBodyBytes int64 = 10 << 20 // 10 MiB
	MaxJSONDepth                   = 16
	MaxMetricBatchItems            = 500
	MaxEventBatchItems             = 200
	MaxLabelsPerMetric             = 10
	MaxLabelKeyLen                 = 64
	MaxLabelValueLen               = 128
	MaxMetricNameLen               = 128
	MaxEventAttributesBytes        = 32 << 10 // 32 KiB
	MaxFutureSkew                  = 5 * time.Minute
	MaxMetricPastWindow            = 24 * time.Hour
	MaxEventPastWindow             = 7 * 24 * time.Hour

	// Query anti-DoS limits (ADR-007 §3.4, CTO #86).
	MaxQueryRange        = 31 * 24 * time.Hour
	MaxHistoryRange      = 24 * time.Hour
	MaxQuerySeries       = 50
	MaxQueryPoints       = 1500
	QueryStatementCutoff = 3 * time.Second
	DefaultQueryCacheTTL = 20 * time.Second
	MaxConcurrentQueries = 5

	// Beta plan defaults (ADR-007 §3.3, ADR-016 §3.3).
	DefaultMaxActiveSeries         = 5000
	DefaultMetricsOrgRatePerMin    = 10000
	DefaultMetricsKeyRatePerMin    = 5000
	DefaultMetricsIPRatePerMin     = 10000
	DefaultEventsOrgRatePerMin     = 1000
	DefaultEventsKeyRatePerMin     = 600
	DefaultEventsIPRatePerMin      = 1000
	DefaultTelemetryEventsPerDay   = 20000
	DefaultTelemetryEventsPerMonth = 100000
	DefaultActiveSeriesWindow      = 24 * time.Hour
	DefaultDedupTTL                = 24 * time.Hour
)

var (
	ErrInvalidInput             = errors.New("metrics: invalid input")
	ErrDuplicateBatch           = errors.New("metrics: a batch with this idempotency key is already stored")
	ErrForbidden                = errors.New("metrics: forbidden")
	ErrNotFound                 = errors.New("metrics: not found")
	ErrPayloadTooLarge          = errors.New("metrics: payload too large")
	ErrQuotaExceeded            = errors.New("metrics: quota exceeded")
	ErrRateLimited              = errors.New("metrics: rate limited")
	ErrOverloaded               = errors.New("metrics: ingest queue overloaded")
	ErrTooManyConcurrentQueries = errors.New("metrics: too many concurrent queries")
	ErrServiceUnavailable       = errors.New("metrics: service unavailable")
)

// ValidationError describes a client-facing validation rejection (400 VALIDATION_FAILED).
type ValidationError struct {
	Reason string
	Label  string
}

func (e *ValidationError) Error() string {
	if e.Label != "" {
		return fmt.Sprintf("metrics validation error (%s): label %q is forbidden", e.Reason, e.Label)
	}
	return fmt.Sprintf("metrics validation error: %s", e.Reason)
}

func (e *ValidationError) Unwrap() error { return ErrInvalidInput }

// RetryableLimitError carries a Retry-After duration for 429/503 responses.
type RetryableLimitError struct {
	Err        error
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *RetryableLimitError) Error() string { return e.Message }
func (e *RetryableLimitError) Unwrap() error { return e.Err }

// NormalizedMetricPoint is a validated, redacted metric point ready for
// enqueuing and persistence in `metrics` + `metrics_1m`.
type NormalizedMetricPoint struct {
	EventID    string            `json:"event_id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Value      float64           `json:"value"`
	Unit       string            `json:"unit,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	SeriesHash []byte            `json:"series_hash"`
	OccurredAt time.Time         `json:"occurred_at"`
	ReceivedAt time.Time         `json:"received_at"`
}

// NormalizedTelemetryEvent is a validated, redacted generic event ready for
// enqueuing and persistence in `telemetry_events` (ADR-016).
type NormalizedTelemetryEvent struct {
	EventID       string         `json:"event_id"`
	SchemaVersion int16          `json:"schema_version"`
	Source        string         `json:"source"`
	EventType     string         `json:"event_type"`
	Severity      string         `json:"severity"`
	Title         string         `json:"title"`
	ServiceName   string         `json:"service_name,omitempty"`
	HostName      string         `json:"host_name,omitempty"`
	TraceID       string         `json:"trace_id,omitempty"`
	SpanID        string         `json:"span_id,omitempty"`
	OccurredAt    time.Time      `json:"occurred_at"`
	ReceivedAt    time.Time      `json:"received_at"`
	Attributes    map[string]any `json:"attributes,omitempty"`
}

// QueryRequest defines parameters for GET /api/v1/metrics/query.
type QueryRequest struct {
	ProjectID     string
	EnvironmentID string
	Name          string
	From          time.Time
	To            time.Time
	Step          time.Duration
	Aggregation   string // avg | sum | min | max | count
	Labels        map[string]string
}

// DataPoint is one time-bucketed sample in a metric series response.
type DataPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
	Count     int64     `json:"count"`
}

// SeriesResult represents one time series returned by QueryMetrics.
type SeriesResult struct {
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Labels map[string]string `json:"labels"`
	Points []DataPoint       `json:"points"`
}

// QueryResponse is the response payload of GET /api/v1/metrics/query.
type QueryResponse struct {
	Name        string         `json:"name"`
	Aggregation string         `json:"aggregation"`
	StepSeconds int64          `json:"step_seconds"`
	From        time.Time      `json:"from"`
	To          time.Time      `json:"to"`
	Series      []SeriesResult `json:"series"`
}

// HistoryRequest defines parameters for GET /api/v1/metrics/history.
type HistoryRequest struct {
	ProjectID     string
	EnvironmentID string
	Name          string
	From          time.Time
	To            time.Time
	Labels        map[string]string
	Limit         int
}

// HistoryPoint is one raw point returned by GET /api/v1/metrics/history.
type HistoryPoint struct {
	Time   time.Time         `json:"time"`
	Value  float64           `json:"value"`
	Type   string            `json:"type"`
	Unit   string            `json:"unit,omitempty"`
	Labels map[string]string `json:"labels"`
}

// MetricNameSummary describes a discovered metric name.
type MetricNameSummary struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// ListEventsRequest defines parameters for GET /api/v1/events.
type ListEventsRequest struct {
	ProjectID     string
	EnvironmentID string
	EventType     string
	Severity      string
	ServiceName   string
	From          time.Time
	To            time.Time
	Limit         int
	CursorTime    *time.Time
	CursorID      string
}

// TelemetryEventRecord is one persisted generic telemetry event returned by ListEvents.
type TelemetryEventRecord struct {
	ID            string         `json:"id"`
	ProjectID     string         `json:"project_id"`
	EnvironmentID string         `json:"environment_id,omitempty"`
	EventID       string         `json:"event_id"`
	SchemaVersion int16          `json:"schema_version"`
	Source        string         `json:"source"`
	EventType     string         `json:"event_type"`
	Severity      string         `json:"severity"`
	Title         string         `json:"title"`
	ServiceName   string         `json:"service_name,omitempty"`
	HostName      string         `json:"host_name,omitempty"`
	TraceID       string         `json:"trace_id,omitempty"`
	SpanID        string         `json:"span_id,omitempty"`
	OccurredAt    time.Time      `json:"occurred_at"`
	ReceivedAt    time.Time      `json:"received_at"`
	Attributes    map[string]any `json:"attributes"`
}
