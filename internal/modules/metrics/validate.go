package metrics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/platform/redaction"
)

var (
	metricNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$`)
	labelKeyRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	eventTypeRe  = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	uuidValueRe  = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexValueRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)

	// Forbidden high-cardinality and sensitive label keys (ADR-007 §3.3, CTO #86).
	// Points carrying any of these keys are REJECTED outright (never silently dropped).
	forbiddenLabelKeys = map[string]struct{}{
		"user_id":       {},
		"userid":        {},
		"email":         {},
		"e_mail":        {},
		"request_id":    {},
		"req_id":        {},
		"trace_id":      {},
		"span_id":       {},
		"session_id":    {},
		"ip":            {},
		"client_ip":     {},
		"remote_addr":   {},
		"authorization": {},
		"token":         {},
		"password":      {},
		"secret":        {},
		"cookie":        {},
	}

	validEventSeverities = map[string]struct{}{
		"debug": {}, "info": {}, "warning": {}, "error": {}, "critical": {},
	}
	validSources = map[string]struct{}{
		SourcePush: {}, SourcePull: {}, SourceCheck: {}, SourceOTel: {},
	}
	validAggregations = map[string]struct{}{
		"avg": {}, "sum": {}, "min": {}, "max": {}, "count": {},
	}
)

type rawMetricBatch struct {
	SchemaVersion int              `json:"schema_version"`
	Source        string           `json:"source"`
	Metrics       []rawMetricPoint `json:"metrics"`
}

type rawMetricPoint struct {
	EventID    string            `json:"event_id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Value      *float64          `json:"value"`
	Unit       string            `json:"unit"`
	Labels     map[string]string `json:"labels"`
	OccurredAt *time.Time        `json:"occurred_at"`
	Timestamp  *time.Time        `json:"timestamp"` // alias for occurred_at
}

type rawEventBatch struct {
	SchemaVersion int             `json:"schema_version"`
	Source        string          `json:"source"`
	Events        []rawEventEntry `json:"events"`
}

type rawEventEntry struct {
	EventID     string         `json:"event_id"`
	EventType   string         `json:"event_type"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	ServiceName string         `json:"service_name"`
	HostName    string         `json:"host_name"`
	TraceID     string         `json:"trace_id"`
	SpanID      string         `json:"span_id"`
	OccurredAt  *time.Time     `json:"occurred_at"`
	Attributes  map[string]any `json:"attributes"`
}

// ValidMetricName reports whether name can be stored as a metric name.
func ValidMetricName(name string) bool { return metricNameRe.MatchString(name) }

// ValidEventType reports whether t can be stored as an event type.
func ValidEventType(t string) bool { return eventTypeRe.MatchString(t) }

// CheckJSONDepth verifies that raw JSON does not exceed maxDepth nested objects
// or arrays before json.Unmarshal runs (anti-DoS, README §7.1, ADR-007 §3.2).
func CheckJSONDepth(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return &ValidationError{Reason: "malformed JSON payload"}
		}
		d, ok := tok.(json.Delim)
		if !ok {
			continue
		}
		switch d {
		case '{', '[':
			depth++
			if depth > maxDepth {
				return &ValidationError{Reason: fmt.Sprintf("JSON nesting depth exceeds maximum of %d", maxDepth)}
			}
		case '}', ']':
			depth--
		}
	}
}

// ParseAndValidateMetricBatch strictly validates, redacts, and normalizes a
// batch of metric points per ADR-007 §3.2–3.3 and CTO #86.
func ParseAndValidateMetricBatch(raw []byte, now time.Time, allowlistedLabels map[string]struct{}) ([]NormalizedMetricPoint, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &ValidationError{Reason: "request body is empty"}
	}
	if err := CheckJSONDepth(raw, MaxJSONDepth); err != nil {
		return nil, err
	}

	var batch rawMetricBatch
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil {
		return nil, &ValidationError{Reason: "invalid metric batch payload"}
	}
	if dec.More() {
		return nil, &ValidationError{Reason: "unexpected trailing JSON data"}
	}

	if batch.SchemaVersion == 0 {
		batch.SchemaVersion = 1
	}
	if batch.SchemaVersion != 1 {
		return nil, &ValidationError{Reason: "unsupported schema_version (only 1 is supported)"}
	}
	if batch.Source == "" {
		batch.Source = SourcePush
	}
	if _, ok := validSources[batch.Source]; !ok {
		return nil, &ValidationError{Reason: "invalid source"}
	}
	if len(batch.Metrics) == 0 {
		return nil, &ValidationError{Reason: "metrics array must contain at least 1 item"}
	}
	if len(batch.Metrics) > MaxMetricBatchItems {
		return nil, &ValidationError{Reason: fmt.Sprintf("metrics batch exceeds maximum of %d items", MaxMetricBatchItems)}
	}

	receivedAt := now.UTC()
	out := make([]NormalizedMetricPoint, 0, len(batch.Metrics))
	for i, item := range batch.Metrics {
		pt, err := NormalizeMetricPoint(item, receivedAt, allowlistedLabels)
		if err != nil {
			var ve *ValidationError
			if errorsAs(err, &ve) {
				return nil, ve
			}
			return nil, &ValidationError{Reason: fmt.Sprintf("metrics[%d]: %s", i, err.Error())}
		}
		out = append(out, pt)
	}
	return out, nil
}

// NormalizeMetricPoint validates, checks cardinality rules (rejecting any
// forbidden label with a clear error — CTO #86), redacts, and hashes one point.
func NormalizeMetricPoint(item rawMetricPoint, now time.Time, allowlistedLabels map[string]struct{}) (NormalizedMetricPoint, error) {
	if !metricNameRe.MatchString(item.Name) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "invalid metric name"}
	}
	if item.Type != TypeGauge && item.Type != TypeCounter {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "unsupported metric type (only gauge and counter are allowed)"}
	}
	if item.Value == nil {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "metric value is required"}
	}
	val := *item.Value
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "metric value must be finite"}
	}
	if item.Type == TypeCounter && val < 0 {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "counter delta value must be non-negative"}
	}

	occPtr := item.OccurredAt
	if occPtr == nil {
		occPtr = item.Timestamp
	}
	var occurredAt time.Time
	if occPtr == nil {
		occurredAt = now.UTC()
	} else {
		occurredAt = occPtr.UTC()
	}
	if occurredAt.After(now.Add(MaxFutureSkew)) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "occurred_at is too far in the future (> 5m)"}
	}
	if occurredAt.Before(now.Add(-MaxMetricPastWindow)) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "occurred_at is outside the 24h ingestion window"}
	}

	unit := strings.TrimSpace(item.Unit)
	if len(unit) > 32 || hasControlChar(unit) || !utf8.ValidString(unit) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "invalid unit"}
	}
	unit = redaction.ScrubString(unit)

	cleanLabels, err := ValidateAndScrubLabels(item.Labels, allowlistedLabels)
	if err != nil {
		return NormalizedMetricPoint{}, err
	}

	eventID := strings.TrimSpace(item.EventID)
	if eventID == "" {
		u, uErr := uuid.NewV7()
		if uErr != nil {
			return NormalizedMetricPoint{}, fmt.Errorf("generate event id: %w", uErr)
		}
		eventID = u.String()
	} else if len(eventID) > 128 || hasControlChar(eventID) {
		return NormalizedMetricPoint{}, &ValidationError{Reason: "invalid event_id"}
	}

	return NormalizedMetricPoint{
		EventID:    eventID,
		Name:       item.Name,
		Type:       item.Type,
		Value:      val,
		Unit:       unit,
		Labels:     cleanLabels,
		SeriesHash: ComputeSeriesHash(item.Name, item.Type, cleanLabels),
		OccurredAt: occurredAt,
		ReceivedAt: now.UTC(),
	}, nil
}

// ValidateAndScrubLabels enforces ADR-007 §3.3 & CTO #86:
//   - max 10 labels;
//   - key matches ^[a-z_][a-z0-9_]{0,63}$;
//   - value <= 128 valid UTF-8 chars without control characters;
//   - ANY forbidden label key or high-cardinality value pattern (UUID, email,
//     hex >= 32 chars) REJECTS the point with a ValidationError naming the label.
func ValidateAndScrubLabels(labels map[string]string, allowlisted map[string]struct{}) (map[string]string, error) {
	if len(labels) == 0 {
		return map[string]string{}, nil
	}
	if len(labels) > MaxLabelsPerMetric {
		return nil, &ValidationError{Reason: fmt.Sprintf("too many labels (max %d)", MaxLabelsPerMetric)}
	}
	clean := make(map[string]string, len(labels))
	for k, v := range labels {
		if !labelKeyRe.MatchString(k) {
			return nil, &ValidationError{Reason: fmt.Sprintf("invalid label key %q", k)}
		}
		if _, banned := forbiddenLabelKeys[k]; banned {
			return nil, &ValidationError{Reason: "forbidden_label", Label: k}
		}
		if len(v) > MaxLabelValueLen || !utf8.ValidString(v) || hasControlChar(v) {
			return nil, &ValidationError{Reason: fmt.Sprintf("invalid label value for %q", k)}
		}
		if _, ok := allowlisted[k]; !ok {
			if isHighCardinalityValue(v) {
				return nil, &ValidationError{Reason: "high_cardinality_label_value", Label: k}
			}
		}
		clean[k] = redaction.ScrubString(v)
	}
	return clean, nil
}

func isHighCardinalityValue(v string) bool {
	if strings.Contains(v, "@") {
		return true
	}
	if uuidValueRe.MatchString(v) {
		return true
	}
	if hexValueRe.MatchString(v) {
		return true
	}
	return false
}

// ComputeSeriesHash computes the canonical 32-byte SHA-256 identity of a
// metric series (name + type + sorted label pairs, ADR-007 §3.1).
func ComputeSeriesHash(name, metricType string, labels map[string]string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(name))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(metricType))
	_, _ = h.Write([]byte{0})
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = h.Write([]byte(k))
			_, _ = h.Write([]byte{'='})
			_, _ = h.Write([]byte(labels[k]))
			_, _ = h.Write([]byte{0})
		}
	}
	return h.Sum(nil)
}

// SeriesHashHex returns the lowercase hex string of a 32-byte series hash.
func SeriesHashHex(hash []byte) string {
	return hex.EncodeToString(hash)
}

// ParseAndValidateEventBatch strictly validates, redacts, and normalizes a
// batch of generic telemetry events per ADR-016 §3.2.
func ParseAndValidateEventBatch(raw []byte, now time.Time) ([]NormalizedTelemetryEvent, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &ValidationError{Reason: "request body is empty"}
	}
	if err := CheckJSONDepth(raw, MaxJSONDepth); err != nil {
		return nil, err
	}

	var batch rawEventBatch
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&batch); err != nil {
		return nil, &ValidationError{Reason: "invalid telemetry event batch payload"}
	}
	if dec.More() {
		return nil, &ValidationError{Reason: "unexpected trailing JSON data"}
	}

	if batch.SchemaVersion == 0 {
		batch.SchemaVersion = 1
	}
	if batch.SchemaVersion != 1 {
		return nil, &ValidationError{Reason: "unsupported schema_version (only 1 is supported)"}
	}
	if batch.Source == "" {
		batch.Source = SourcePush
	}
	if _, ok := validSources[batch.Source]; !ok {
		return nil, &ValidationError{Reason: "invalid source"}
	}
	if len(batch.Events) == 0 {
		return nil, &ValidationError{Reason: "events array must contain at least 1 item"}
	}
	if len(batch.Events) > MaxEventBatchItems {
		return nil, &ValidationError{Reason: fmt.Sprintf("events batch exceeds maximum of %d items", MaxEventBatchItems)}
	}

	receivedAt := now.UTC()
	out := make([]NormalizedTelemetryEvent, 0, len(batch.Events))
	for i, item := range batch.Events {
		ev, err := NormalizeTelemetryEvent(item, int16(batch.SchemaVersion), batch.Source, receivedAt)
		if err != nil {
			var ve *ValidationError
			if errorsAs(err, &ve) {
				return nil, ve
			}
			return nil, &ValidationError{Reason: fmt.Sprintf("events[%d]: %s", i, err.Error())}
		}
		out = append(out, ev)
	}
	return out, nil
}

// NormalizeTelemetryEvent validates and scrubs one generic event (ADR-016 §3.1–3.2).
func NormalizeTelemetryEvent(item rawEventEntry, schemaVersion int16, source string, now time.Time) (NormalizedTelemetryEvent, error) {
	if !eventTypeRe.MatchString(item.EventType) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid event_type"}
	}
	sev := strings.ToLower(strings.TrimSpace(item.Severity))
	if sev == "" {
		sev = "info"
	}
	if _, ok := validEventSeverities[sev]; !ok {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid severity"}
	}

	title := strings.TrimSpace(item.Title)
	if title == "" || len(title) > 256 || !utf8.ValidString(title) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "title is required and must be <= 256 bytes"}
	}
	title = redaction.ScrubString(title)

	if len(item.ServiceName) > 128 || hasControlChar(item.ServiceName) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid service_name"}
	}
	if len(item.HostName) > 128 || hasControlChar(item.HostName) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid host_name"}
	}
	if len(item.TraceID) > 64 || hasControlChar(item.TraceID) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid trace_id"}
	}
	if len(item.SpanID) > 64 || hasControlChar(item.SpanID) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid span_id"}
	}

	var occurredAt time.Time
	if item.OccurredAt == nil {
		occurredAt = now.UTC()
	} else {
		occurredAt = item.OccurredAt.UTC()
	}
	if occurredAt.After(now.Add(MaxFutureSkew)) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "occurred_at is too far in the future (> 5m)"}
	}
	if occurredAt.Before(now.Add(-MaxEventPastWindow)) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "occurred_at is outside the 7d event window"}
	}

	eventID := strings.TrimSpace(item.EventID)
	if eventID == "" {
		u, uErr := uuid.NewV7()
		if uErr != nil {
			return NormalizedTelemetryEvent{}, fmt.Errorf("generate event id: %w", uErr)
		}
		eventID = u.String()
	} else if len(eventID) > 128 || hasControlChar(eventID) {
		return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid event_id"}
	}

	var scrubbedAttrs map[string]any
	if len(item.Attributes) > 0 {
		if m, ok := redaction.ScrubValue(item.Attributes, 0).(map[string]any); ok {
			scrubbedAttrs = m
		}
		encoded, err := json.Marshal(scrubbedAttrs)
		if err != nil {
			return NormalizedTelemetryEvent{}, &ValidationError{Reason: "invalid attributes"}
		}
		if len(encoded) > MaxEventAttributesBytes {
			return NormalizedTelemetryEvent{}, &ValidationError{Reason: "attributes exceed 32 KiB limit"}
		}
	} else {
		scrubbedAttrs = map[string]any{}
	}

	return NormalizedTelemetryEvent{
		EventID:       eventID,
		SchemaVersion: schemaVersion,
		Source:        source,
		EventType:     item.EventType,
		Severity:      sev,
		Title:         title,
		ServiceName:   redaction.ScrubString(strings.TrimSpace(item.ServiceName)),
		HostName:      redaction.ScrubString(strings.TrimSpace(item.HostName)),
		TraceID:       strings.TrimSpace(item.TraceID),
		SpanID:        strings.TrimSpace(item.SpanID),
		OccurredAt:    occurredAt,
		ReceivedAt:    now.UTC(),
		Attributes:    scrubbedAttrs,
	}, nil
}

// MinStepForRange returns the mandatory minimum query bucket step for range d
// per ADR-007 §3.4 and CTO #86 so every valid interval produces <= 1500 points:
//   - <= 24h:  1m  (max 1440 points)
//   - <= 7d:   10m (max 1008 points)
//   - <= 31d:  1h  (max 744 points)
func MinStepForRange(d time.Duration) time.Duration {
	switch {
	case d <= 24*time.Hour:
		return time.Minute
	case d <= 7*24*time.Hour:
		return 10 * time.Minute
	default:
		return time.Hour
	}
}

// ValidateQueryRequest enforces all anti-DoS query constraints (ADR-007 §3.4).
func ValidateQueryRequest(req QueryRequest) (time.Duration, string, error) {
	if !metricNameRe.MatchString(req.Name) {
		return 0, "", &ValidationError{Reason: "invalid metric name"}
	}
	if req.From.IsZero() || req.To.IsZero() || !req.To.After(req.From) {
		return 0, "", &ValidationError{Reason: "from and to timestamps are required with to > from"}
	}
	span := req.To.Sub(req.From)
	if span > MaxQueryRange {
		return 0, "", &ValidationError{Reason: "query range exceeds maximum of 31 days"}
	}

	minStep := MinStepForRange(span)
	step := req.Step
	if step <= 0 {
		step = minStep
	}
	if step < minStep {
		return 0, "", &ValidationError{Reason: fmt.Sprintf("step %s is below minimum %s for this time range", step, minStep)}
	}
	// Ceil(span / step) must not exceed MaxQueryPoints (1500).
	points := (span + step - 1) / step
	if points > MaxQueryPoints {
		return 0, "", &ValidationError{Reason: fmt.Sprintf("query would produce %d points (max %d)", points, MaxQueryPoints)}
	}

	agg := strings.ToLower(strings.TrimSpace(req.Aggregation))
	if agg == "" {
		agg = "avg"
	}
	if _, ok := validAggregations[agg]; !ok {
		return 0, "", &ValidationError{Reason: "invalid aggregation (allowed: avg, sum, min, max, count)"}
	}

	if len(req.Labels) > MaxLabelsPerMetric {
		return 0, "", &ValidationError{Reason: fmt.Sprintf("too many label filters (max %d)", MaxLabelsPerMetric)}
	}
	for k, v := range req.Labels {
		if !labelKeyRe.MatchString(k) || len(v) > MaxLabelValueLen || hasControlChar(v) {
			return 0, "", &ValidationError{Reason: fmt.Sprintf("invalid label filter %q", k)}
		}
	}

	return step, agg, nil
}

// ValidateHistoryRequest enforces anti-DoS bounds on raw metric history reads (<= 24h, <= 1500 points).
func ValidateHistoryRequest(req HistoryRequest) error {
	if !metricNameRe.MatchString(req.Name) {
		return &ValidationError{Reason: "invalid metric name"}
	}
	if req.From.IsZero() || req.To.IsZero() || !req.To.After(req.From) {
		return &ValidationError{Reason: "from and to timestamps are required with to > from"}
	}
	if req.To.Sub(req.From) > MaxHistoryRange {
		return &ValidationError{Reason: "history range exceeds maximum of 24 hours"}
	}
	if req.Limit < 0 || req.Limit > MaxQueryPoints {
		return &ValidationError{Reason: fmt.Sprintf("limit must be between 1 and %d", MaxQueryPoints)}
	}
	if len(req.Labels) > MaxLabelsPerMetric {
		return &ValidationError{Reason: fmt.Sprintf("too many label filters (max %d)", MaxLabelsPerMetric)}
	}
	for k, v := range req.Labels {
		if !labelKeyRe.MatchString(k) || len(v) > MaxLabelValueLen || hasControlChar(v) {
			return &ValidationError{Reason: fmt.Sprintf("invalid label filter %q", k)}
		}
	}
	return nil
}

// ValidateListEventsRequest enforces bounds on generic telemetry event listing (<= 31d, <= 200 items).
func ValidateListEventsRequest(req ListEventsRequest) error {
	if req.From.IsZero() || req.To.IsZero() || !req.To.After(req.From) {
		return &ValidationError{Reason: "from and to timestamps are required with to > from"}
	}
	if req.To.Sub(req.From) > MaxQueryRange {
		return &ValidationError{Reason: "event query range exceeds maximum of 31 days"}
	}
	if req.Limit < 0 || req.Limit > MaxEventBatchItems {
		return &ValidationError{Reason: fmt.Sprintf("limit must be between 1 and %d", MaxEventBatchItems)}
	}
	if req.EventType != "" && !eventTypeRe.MatchString(req.EventType) {
		return &ValidationError{Reason: "invalid event_type filter"}
	}
	if req.Severity != "" {
		if _, ok := validEventSeverities[req.Severity]; !ok {
			return &ValidationError{Reason: "invalid severity filter"}
		}
	}
	if len(req.ServiceName) > 128 || hasControlChar(req.ServiceName) {
		return &ValidationError{Reason: "invalid service_name filter"}
	}
	return nil
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func errorsAs(err error, target **ValidationError) bool {
	return errors.As(err, target)
}
