package telemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	maxAge    = 24 * time.Hour
	maxAhead  = 5 * time.Minute
	unknownSv = "unknown_service"

	reasonTime = "timestamp outside the accepted period (24 hours back to 5 minutes ahead)"
	reasonIDs  = "missing or invalid trace_id or span_id"

	severityInfo = 9
)

var (
	errMalformed = errors.New("telemetry: malformed request body")
	errTooMany   = errors.New("telemetry: too many records or attributes in one request")
)

// builder turns decoded records, whatever their format, into a batch.
type builder struct {
	now time.Time
	max int // records per request
	batch
}

type rawLog struct {
	at              time.Time // zero means now
	severity        int
	severityText    string
	body            any
	traceID, spanID []byte
	attributes      map[string]any
	dropped         uint32
}

type rawEvent struct {
	at         time.Time
	name       string
	attributes map[string]any
	dropped    uint32
}

type rawSpan struct {
	start, end                 time.Time
	traceID, spanID, parent    []byte
	name, statusMessage        string
	kind, status               int32
	attributes                 map[string]any
	events                     []rawEvent
	dropped, droppedEventCount uint32
}

func (b *builder) count(n int) error {
	if b.size()+b.rejected+n > b.max {
		return errTooMany
	}
	return nil
}

func (b *builder) addResource(attrs map[string]any, dropped uint32) error {
	c := cleaner{left: maxResourceBytes, dropped: clampCount(dropped)}
	service, _ := attrs["service.name"].(string)
	if service, _ = cleanText(strings.TrimSpace(service), maxServiceName); service == "" {
		service = unknownSv
	}
	slots := maxAttributes
	raw, err := marshal(c.attributes(attrs, &slots))
	if err != nil {
		return errMalformed
	}
	b.resources = append(b.resources, Resource{Service: service, Attributes: raw, Dropped: c.dropped})
	return nil
}

func (b *builder) inPeriod(t time.Time) bool {
	return !t.Before(b.now.Add(-maxAge)) && !t.After(b.now.Add(maxAhead))
}

// addLog adds a log of the last resource.
func (b *builder) addLog(in rawLog) error {
	if err := b.count(1); err != nil {
		return err
	}
	if in.at.IsZero() {
		in.at = b.now
	}
	if !b.inPeriod(in.at) {
		b.reject(reasonTime)
		return nil
	}
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("telemetry: new id: %w", err)
	}
	c := cleaner{left: maxRecordBytes, dropped: clampCount(in.dropped)}
	rec := LogRecord{
		ID: id.String(), Time: in.at.UTC(), Severity: severity(in.severity, in.severityText),
		Resource: len(b.resources) - 1,
	}
	if rec.Body, err = c.body(in.body); err != nil {
		return errMalformed
	}
	if validID(in.traceID, 16) {
		rec.TraceID = in.traceID
		if validID(in.spanID, 8) {
			rec.SpanID = in.spanID
		}
	}
	slots := maxAttributes
	if rec.Attributes, err = marshal(c.attributes(in.attributes, &slots)); err != nil {
		return errMalformed
	}
	rec.Dropped = c.dropped
	b.logs = append(b.logs, rec)
	return nil
}

func (c *cleaner) body(v any) (string, error) {
	switch v.(type) {
	case nil:
		return "", nil
	case string, []byte, bool, int64, float64, json.Number:
	default:
		left := maxBodyBytes
		clean, _ := c.value(v, 0, &left)
		raw, err := marshal(clean)
		return trimTo(string(raw), maxBodyBytes), err
	}
	left := maxBodyBytes
	clean, _ := c.value(v, 0, &left)
	if s, ok := clean.(string); ok {
		return s, nil
	}
	return fmt.Sprint(clean), nil
}

// addSpan adds a span of the last resource.
func (b *builder) addSpan(in rawSpan) error {
	if err := b.count(1); err != nil {
		return err
	}
	switch {
	case !validID(in.traceID, 16) || !validID(in.spanID, 8):
		b.reject(reasonIDs)
		return nil
	case !b.inPeriod(in.start):
		b.reject(reasonTime)
		return nil
	}
	c := cleaner{left: maxRecordBytes, dropped: clampCount(in.dropped)}
	rec := SpanRecord{
		Time: in.start.UTC(), TraceID: in.traceID, SpanID: in.spanID,
		DurationUS: max(in.end.Sub(in.start).Microseconds(), 0), Resource: len(b.resources) - 1,
	}
	if validID(in.parent, 8) {
		rec.ParentSpanID = in.parent
	}
	if in.kind >= 0 && in.kind <= 5 {
		rec.Kind = int16(in.kind)
	}
	if in.status == 1 || in.status == 2 {
		rec.Status = int16(in.status)
	}
	var cut bool
	if rec.Name, cut = cleanText(in.name, maxNameBytes); cut {
		c.dropped++
	}
	if in.statusMessage != "" {
		// The name OpenTelemetry gives it in formats without a status message.
		if in.attributes == nil {
			in.attributes = map[string]any{}
		}
		in.attributes["otel.status_description"] = in.statusMessage
	}
	slots := maxAttributes
	attrs, err := marshal(c.attributes(in.attributes, &slots))
	if err != nil {
		return errMalformed
	}
	type event struct {
		Name       string         `json:"name"`
		Time       time.Time      `json:"time"`
		Attributes map[string]any `json:"attributes"`
	}
	events := make([]event, 0, min(len(in.events), maxSpanEvents))
	c.dropped += clampCount(in.droppedEventCount)
	for _, e := range in.events {
		if len(events) == maxSpanEvents {
			c.dropped++
			continue
		}
		name, _ := cleanText(e.name, maxNameBytes)
		c.dropped += clampCount(e.dropped)
		at := e.at
		if at.Year() < 1970 || at.Year() > 9999 {
			at = in.start
		}
		events = append(events, event{name, at.UTC(), c.attributes(e.attributes, &slots)})
	}
	if rec.Events, err = marshal(events); err != nil {
		return errMalformed
	}
	rec.Attributes, rec.Dropped = attrs, c.dropped
	b.spans = append(b.spans, rec)
	return nil
}

// clampCount limits a count sent by the client, so sums of them never overflow.
func clampCount(n uint32) int32 { return int32(min(n, 100_000)) } //nolint:gosec // G115: bounded here

func validID(id []byte, size int) bool {
	if len(id) != size {
		return false
	}
	for _, b := range id {
		if b != 0 {
			return true
		}
	}
	return false
}

func unixNano(n uint64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(min(n, math.MaxInt64))) //nolint:gosec // G115: bounded here
}

var severityNames = []struct {
	name string
	from int16
}{{"trace", 1}, {"debug", 5}, {"info", 9}, {"warn", 13}, {"error", 17}, {"fatal", 21}}

// severity returns the OTLP number, from the text when there is no number.
func severity(number int, text string) int16 {
	if number >= 1 && number <= 24 {
		return int16(number)
	}
	text = strings.ToLower(strings.TrimSpace(text))
	switch text {
	case "critical", "panic", "emergency", "alert":
		return 21
	case "err":
		return 17
	}
	for _, s := range severityNames {
		if strings.HasPrefix(text, s.name) { // also "warning" and "error2"
			return s.from
		}
	}
	return severityInfo
}

func levelOf(severity int16) string {
	return severityNames[min(max(int(severity)-1, 0)/4, len(severityNames)-1)].name
}
