package telemetry

import (
	"encoding/json"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

const (
	maxJobRecords = 500
	// maxJobBytes keeps a job's arguments near 512 KiB, with room for JSON escapes.
	maxJobBytes = 448 << 10
)

// Resource is the service that sent a record. Records of a job share it.
type Resource struct {
	Service    string          `json:"service"`
	Attributes json.RawMessage `json:"attributes"`
	Dropped    int32           `json:"dropped,omitempty"`
}

// LogRecord is a log ready to be stored: checked, cut and redacted.
type LogRecord struct {
	ID         string          `json:"id"`
	Time       time.Time       `json:"time"`
	Severity   int16           `json:"severity"`
	Body       string          `json:"body"`
	TraceID    []byte          `json:"trace_id,omitempty"`
	SpanID     []byte          `json:"span_id,omitempty"`
	Attributes json.RawMessage `json:"attributes"`
	Resource   int             `json:"resource"`
	Dropped    int32           `json:"dropped,omitempty"`
}

// SpanRecord is a span ready to be stored.
type SpanRecord struct {
	Time         time.Time       `json:"time"`
	TraceID      []byte          `json:"trace_id"`
	SpanID       []byte          `json:"span_id"`
	ParentSpanID []byte          `json:"parent_span_id,omitempty"`
	Name         string          `json:"name"`
	Kind         int16           `json:"kind"`
	Status       int16           `json:"status"`
	DurationUS   int64           `json:"duration_us"`
	Attributes   json.RawMessage `json:"attributes"`
	Events       json.RawMessage `json:"events"`
	Resource     int             `json:"resource"`
	Dropped      int32           `json:"dropped,omitempty"`
}

// batch is a decoded request.
type batch struct {
	resources []Resource
	logs      []LogRecord
	spans     []SpanRecord
	rejected  int
	reason    string // why records were rejected; never client content
}

func (b *batch) reject(reason string) {
	b.rejected++
	b.reason = reason
}

func (b *batch) size() int { return len(b.logs) + len(b.spans) }

// Origin is where the records of a job belong. It comes from the credential.
type Origin struct {
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	EnvironmentID  string    `json:"environment_id,omitempty"`
	ReceivedAt     time.Time `json:"received_at"`
}

// ProcessLogsArgs stores a group of logs.
type ProcessLogsArgs struct {
	Origin
	Resources []Resource  `json:"resources"`
	Records   []LogRecord `json:"records"`
}

// Kind implements river.JobArgs.
func (ProcessLogsArgs) Kind() string { return "telemetry.process_logs" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (ProcessLogsArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueTelemetry, MaxAttempts: jobs.MaxAttemptsTelemetry}
}

// ProcessSpansArgs stores a group of spans.
type ProcessSpansArgs struct {
	Origin
	Resources []Resource   `json:"resources"`
	Records   []SpanRecord `json:"records"`
}

// Kind implements river.JobArgs.
func (ProcessSpansArgs) Kind() string { return "telemetry.process_spans" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (ProcessSpansArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueTelemetry, MaxAttempts: jobs.MaxAttemptsTelemetry}
}

// TelemetryRetentionArgs drops chunks past their 7 days.
type TelemetryRetentionArgs struct{}

// Kind implements river.JobArgs.
func (TelemetryRetentionArgs) Kind() string { return "telemetry.retention" }

// InsertOpts implements river.JobArgsWithInsertOpts.
func (TelemetryRetentionArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: jobs.QueueMaintenance, MaxAttempts: jobs.MaxAttemptsMaintenance}
}

// split divides the batch into jobs.
func (b *batch) split(o Origin) []river.JobArgs {
	var out []river.JobArgs
	group(b.resources, b.logs,
		func(r *LogRecord) *int { return &r.Resource },
		func(r *LogRecord) int { return len(r.Body) + len(r.Attributes) },
		func(res []Resource, recs []LogRecord) { out = append(out, ProcessLogsArgs{o, res, recs}) })
	group(b.resources, b.spans,
		func(r *SpanRecord) *int { return &r.Resource },
		func(r *SpanRecord) int { return len(r.Name) + len(r.Attributes) + len(r.Events) },
		func(res []Resource, recs []SpanRecord) { out = append(out, ProcessSpansArgs{o, res, recs}) })
	return out
}

// group cuts records into jobs within the limits. Each job carries only the
// resources its records use, renumbered.
func group[T any](resources []Resource, records []T, index func(*T) *int, size func(*T) int, emit func([]Resource, []T)) {
	const fixedBytes = 300 // ids, times and field names of a record
	var (
		recs  []T
		res   []Resource
		seen  = map[int]int{}
		bytes int
	)
	for _, r := range records {
		i := index(&r)
		n := size(&r) + fixedBytes
		if _, ok := seen[*i]; !ok {
			n += len(resources[*i].Attributes)
		}
		if len(recs) > 0 && (len(recs) == maxJobRecords || bytes+n > maxJobBytes) {
			emit(res, recs)
			recs, res, bytes = nil, nil, 0
			clear(seen)
		}
		at, ok := seen[*i]
		if !ok {
			at = len(res)
			seen[*i] = at
			res = append(res, resources[*i])
		}
		*i = at
		recs = append(recs, r)
		bytes += n
	}
	if len(recs) > 0 {
		emit(res, recs)
	}
}
