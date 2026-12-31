package telemetry

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var (
	testNow   = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	testTrace = bytes.Repeat([]byte{0xab}, 16)
	testSpan  = bytes.Repeat([]byte{0xcd}, 8)
)

func str(s string) *common.AnyValue {
	return &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: s}}
}
func kv(k string, v *common.AnyValue) *common.KeyValue { return &common.KeyValue{Key: k, Value: v} }

func list(items ...*common.AnyValue) *common.AnyValue {
	return &common.AnyValue{Value: &common.AnyValue_ArrayValue{ArrayValue: &common.ArrayValue{Values: items}}}
}

func object2(items ...*common.KeyValue) *common.AnyValue {
	return &common.AnyValue{Value: &common.AnyValue_KvlistValue{KvlistValue: &common.KeyValueList{Values: items}}}
}

func logsRequest(records ...*logs.LogRecord) *collogs.ExportLogsServiceRequest {
	return &collogs.ExportLogsServiceRequest{ResourceLogs: []*logs.ResourceLogs{{
		Resource:  &resource.Resource{Attributes: []*common.KeyValue{kv("service.name", str("checkout"))}},
		ScopeLogs: []*logs.ScopeLogs{{LogRecords: records}},
	}}}
}

func spansRequest(spans ...*trace.Span) *coltrace.ExportTraceServiceRequest {
	return &coltrace.ExportTraceServiceRequest{ResourceSpans: []*trace.ResourceSpans{{
		Resource:   &resource.Resource{Attributes: []*common.KeyValue{kv("service.name", str("checkout"))}},
		ScopeSpans: []*trace.ScopeSpans{{Spans: spans}},
	}}}
}

func nanos(t time.Time) uint64 { return uint64(t.UnixNano()) } //nolint:gosec // test times are positive

func newBuilder() *builder { return &builder{now: testNow, max: DefaultMaxBatchItems} }

func mustProto(t testing.TB, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeLogs(t *testing.T) {
	req := logsRequest(
		&logs.LogRecord{
			TimeUnixNano: nanos(testNow), SeverityNumber: 17, Body: str("payment failed"), TraceId: testTrace, SpanId: testSpan,
			Attributes: []*common.KeyValue{kv("order", object2(kv("id", str("o-1")))), kv("retry", list(str("a"), str("b")))},
		},
		&logs.LogRecord{ObservedTimeUnixNano: nanos(testNow.Add(-time.Hour)), SeverityText: "WARNING", Body: object2(kv("n", str("x")))},
		&logs.LogRecord{TraceId: []byte{1, 2}, SpanId: testSpan},
		&logs.LogRecord{TimeUnixNano: nanos(testNow.Add(-25 * time.Hour))},
		&logs.LogRecord{TimeUnixNano: nanos(testNow.Add(6 * time.Minute))},
		&logs.LogRecord{TimeUnixNano: math.MaxUint64},
	)
	b := newBuilder()
	if err := decodeOTLPLogs(b, mustProto(t, req), false); err != nil {
		t.Fatal(err)
	}
	if len(b.logs) != 3 || b.rejected != 3 || b.reason != reasonTime || b.resources[0].Service != "checkout" {
		t.Fatalf("batch = %+v", b.batch)
	}
	first := b.logs[0]
	if first.Body != "payment failed" || first.Severity != 17 || !bytes.Equal(first.TraceID, testTrace) || !bytes.Equal(first.SpanID, testSpan) ||
		string(first.Attributes) != `{"order":{"id":"o-1"},"retry":["a","b"]}` {
		t.Errorf("first = %+v %s", first, first.Attributes)
	}
	if s := b.logs[1]; s.Severity != 13 || s.Body != `{"n":"x"}` || !s.Time.Equal(testNow.Add(-time.Hour)) {
		t.Errorf("second = %+v", s)
	}
	if s := b.logs[2]; s.TraceID != nil || s.SpanID != nil || s.Severity != severityInfo || !s.Time.Equal(testNow) {
		t.Errorf("third = %+v", s)
	}
}

func TestDecodeSpans(t *testing.T) {
	span := func(edit func(*trace.Span)) *trace.Span {
		s := &trace.Span{
			TraceId: testTrace, SpanId: testSpan, Name: "GET /", Kind: 2,
			StartTimeUnixNano: nanos(testNow), EndTimeUnixNano: nanos(testNow.Add(1500 * time.Microsecond)),
		}
		edit(s)
		return s
	}
	b := newBuilder()
	err := decodeOTLPSpans(b, mustProto(t, spansRequest(
		span(func(s *trace.Span) {
			s.Status = &trace.Status{Code: 2, Message: "boom"}
			for range 40 {
				s.Events = append(s.Events, &trace.Span_Event{Name: "e", TimeUnixNano: nanos(testNow)})
			}
		}),
		span(func(s *trace.Span) { s.EndTimeUnixNano = 1; s.Kind = 77; s.ParentSpanId = make([]byte, 8) }),
		span(func(s *trace.Span) { s.TraceId = make([]byte, 16) }),
		span(func(s *trace.Span) { s.SpanId = nil }),
		span(func(s *trace.Span) { s.StartTimeUnixNano = 0 }),
	)), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.spans) != 2 || b.rejected != 3 {
		t.Fatalf("spans = %d, rejected = %d", len(b.spans), b.rejected)
	}
	s := b.spans[0]
	var events []map[string]any
	if err := json.Unmarshal(s.Events, &events); err != nil || len(events) != maxSpanEvents {
		t.Errorf("events = %d, %v", len(events), err)
	}
	if s.DurationUS != 1500 || s.Status != 2 || s.Kind != 2 || s.Dropped != 8 || !strings.Contains(string(s.Attributes), "boom") {
		t.Errorf("span = %+v %s", s, s.Attributes)
	}
	if s := b.spans[1]; s.DurationUS != 0 || s.Kind != 0 || s.ParentSpanID != nil {
		t.Errorf("span with bad fields = %+v", s)
	}
}

// OTLP/JSON writes ids in hexadecimal and enums as numbers.
func TestDecodeJSON(t *testing.T) {
	body := fmt.Sprintf(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"web"}}]},"scopeSpans":[{"spans":[
		{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"EEE19B7EC3C1B174","parentSpanId":"eee19b7ec3c1b173","name":"I","kind":2,
		 "startTimeUnixNano":"%d","endTimeUnixNano":"%d","status":{"code":2},"unknownField":[1],
		 "attributes":[{"key":"n","value":{"intValue":"42"}},{"key":"raw","value":{"bytesValue":"aGk="}}]},
		{"traceId":"5b8e","spanId":"eee19b7ec3c1b174","startTimeUnixNano":"%d"}]}]}]}`, nanos(testNow), nanos(testNow.Add(time.Second)), nanos(testNow))
	b := newBuilder()
	if err := decodeOTLPSpans(b, []byte(body), true); err != nil {
		t.Fatal(err)
	}
	if len(b.spans) != 1 || b.rejected != 1 {
		t.Fatalf("batch = %+v", b.batch)
	}
	s := b.spans[0]
	if hex.EncodeToString(s.TraceID) != "5b8efff798038103d269b633813fc60c" || hex.EncodeToString(s.SpanID) != "eee19b7ec3c1b174" ||
		hex.EncodeToString(s.ParentSpanID) != "eee19b7ec3c1b173" || string(s.Attributes) != `{"n":42,"raw":"aGk="}` {
		t.Errorf("span = %+v %s", s, s.Attributes)
	}
}

func TestRecordLimits(t *testing.T) {
	deep := str("bottom")
	for range 10 {
		deep = object2(kv("k", deep))
	}
	attrs := []*common.KeyValue{kv("deep", deep), kv("long", str(strings.Repeat("é", maxValueBytes))), kv(strings.Repeat("k", 300), str("v"))}
	for i := range 100 {
		attrs = append(attrs, kv(fmt.Sprintf("a%03d", i), str("v")))
	}
	b := newBuilder()
	if err := decodeOTLPLogs(b, mustProto(t, logsRequest(&logs.LogRecord{Attributes: attrs, Body: str(strings.Repeat("x", 1<<20))})), false); err != nil {
		t.Fatal(err)
	}
	rec := b.logs[0]
	var got map[string]any
	if err := json.Unmarshal(rec.Attributes, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != maxAttributes || len(rec.Body) != maxBodyBytes || rec.Dropped < 39 {
		t.Errorf("attributes = %d, body = %d, dropped = %d", len(got), len(rec.Body), rec.Dropped)
	}
	for k, v := range got {
		if len(k) > maxKeyBytes {
			t.Errorf("key of %d bytes", len(k))
		}
		if raw, _ := json.Marshal(v); len(raw) > maxValueBytes+2 {
			t.Errorf("%s: value of %d bytes", k, len(raw))
		}
	}

	// Together, attributes never pass the limit of a record.
	attrs = nil
	for i := range 64 {
		attrs = append(attrs, kv(fmt.Sprintf("a%d", i), str(strings.Repeat("x ", maxValueBytes))))
	}
	b = newBuilder()
	req := logsRequest(&logs.LogRecord{Attributes: attrs})
	req.ResourceLogs[0].Resource.Attributes = attrs
	if err := decodeOTLPLogs(b, mustProto(t, req), false); err != nil {
		t.Fatal(err)
	}
	if n := len(b.logs[0].Attributes); n > maxRecordBytes+4096 {
		t.Errorf("record of %d bytes", n)
	}
	if n := len(b.resources[0].Attributes); n > maxResourceBytes+1024 {
		t.Errorf("resource of %d bytes", n)
	}
}

func TestRequestLimits(t *testing.T) {
	var many []*logs.LogRecord
	for range DefaultMaxBatchItems + 1 {
		many = append(many, &logs.LogRecord{})
	}
	if err := decodeOTLPLogs(newBuilder(), mustProto(t, logsRequest(many...)), false); !errors.Is(err, errTooMany) {
		t.Errorf("one record too many: %v", err)
	}
	if err := decodeOTLPLogs(newBuilder(), mustProto(t, logsRequest(many[1:]...)), false); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// 2 bytes each: decoding them all would need hundreds of MB.
	bomb := bytes.Repeat([]byte{0x0a, 0x00}, 5<<20)
	if err := decodeOTLPSpans(newBuilder(), bomb, false); !errors.Is(err, errTooMany) {
		t.Errorf("protobuf bomb: %v", err)
	}
	bomb = []byte(`{"resourceLogs":[` + strings.Repeat(`{},`, 3<<20) + `{}]}`)
	if err := decodeOTLPLogs(newBuilder(), bomb, true); !errors.Is(err, errTooMany) {
		t.Errorf("JSON bomb: %v", err)
	}
	nested := str("x")
	for range 1000 {
		nested = list(nested)
	}
	if err := decodeOTLPLogs(newBuilder(), mustProto(t, logsRequest(&logs.LogRecord{Body: nested})), false); !errors.Is(err, errMalformed) {
		t.Errorf("nesting: %v", err)
	}
	for _, body := range []string{"\xff\xff", "nonsense", "\x0a\x05x"} {
		if err := decodeOTLPLogs(newBuilder(), []byte(body), false); !errors.Is(err, errMalformed) {
			t.Errorf("%q: %v", body, err)
		}
	}
	if err := decodeOTLPLogs(newBuilder(), []byte(`{"resourceLogs":`), true); !errors.Is(err, errMalformed) {
		t.Errorf("cut JSON: %v", err)
	}
}

const (
	hex16      = "0123456789abcdef" // no literal key in the source
	secretKey  = "vg_ing_" + "0123456789ab" + "_" + hex16 + hex16 + hex16 + hex16
	secretCard = "4111 1111 1111 1111"
)

// Secrets planted in every text field must not survive (ADR-006 §6).
func TestRedactionInEveryField(t *testing.T) {
	plant := func(where string) *common.AnyValue {
		return str(where + " " + secretKey + " card " + secretCard + " password=hunter2 password: hunter2")
	}
	attrs := []*common.KeyValue{
		kv("note", plant("attr")), kv("password", str("hunter2")), kv("http.request.header.authorization", str("Bearer hunter2")),
		kv("nested", object2(kv("api_key", str("hunter2")), kv("list", list(plant("list"))))),
		kv(secretKey, str("in a key")), kv("json", str(`{"a":{"password":"hunter2","n":1}}`)),
		kv("client.address", str("203.0.113.77")),
	}
	at := nanos(testNow)
	lr := logsRequest(
		&logs.LogRecord{Body: plant("body"), Attributes: attrs, EventName: secretKey},
		&logs.LogRecord{Body: str(`{"user":"ana","password":"hunter2"}`)},
		&logs.LogRecord{Body: str(`request {"password":"hunter2","x":1} failed`)},
		&logs.LogRecord{Body: str(`escaped {\"password\":\"hunter2\"} failed`)},
		&logs.LogRecord{Body: str("Cookie: a=hunter2; b=hunter2")},
		&logs.LogRecord{Body: object2(kv("password", str("hunter2")), kv("m", plant("body")))},
	)
	lr.ResourceLogs[0].Resource.Attributes = append(attrs, kv("service.name", str("svc "+secretKey)))
	sr := spansRequest(&trace.Span{
		TraceId: testTrace, SpanId: testSpan, StartTimeUnixNano: at, Name: "GET " + secretKey, Attributes: attrs,
		Status: &trace.Status{Code: 2, Message: "failed " + secretKey},
		Events: []*trace.Span_Event{{Name: "exception " + secretKey, TimeUnixNano: at, Attributes: attrs}},
	})
	b := newBuilder()
	if err := errors.Join(decodeOTLPLogs(b, mustProto(t, lr), false), decodeOTLPSpans(b, mustProto(t, sr), false)); err != nil {
		t.Fatal(err)
	}
	args := plainJobs(t, b.split(Origin{}))
	for _, secret := range []string{"hunter2", "0123456789abcdef0123456789abcdef", "4111", "203.0.113.77"} {
		if i := bytes.Index(args, []byte(secret)); i >= 0 {
			t.Errorf("%q survived: …%s…", secret, args[max(0, i-120):min(len(args), i+60)])
		}
	}
	for _, kept := range []string{"203.0.113.0/24", `\"user\":\"ana\"`} {
		if !bytes.Contains(args, []byte(kept)) {
			t.Errorf("%q is missing", kept)
		}
	}
}

// A secret on the edge of the limit must not leave its first half behind.
func TestRedactionAtTheCut(t *testing.T) {
	for _, before := range []int{limitForTest - 20, limitForTest - 1, limitForTest + 1000, limitForTest + 1023} {
		s, cut := cleanText(strings.Repeat("a ", before/2)+secretKey+strings.Repeat(" b", 5000), limitForTest)
		if !cut || len(s) > limitForTest || strings.Contains(s, "vg_ing_") {
			t.Errorf("before = %d: cut = %v, len = %d, leaked = %v", before, cut, len(s), strings.Contains(s, "vg_ing_"))
		}
	}
	// Redaction shortens the text, which brings its end inside the limit.
	s, _ := cleanText(strings.Repeat("password="+strings.Repeat("p", 90)+" ", 50), limitForTest)
	if strings.Contains(s, "ppp") {
		t.Errorf("half a secret at the end: %q", s[max(0, len(s)-200):])
	}
	if s, _ := cleanText("a\x00b\x1b[31m\xff", 100); s != "ab[31m\uFFFD" {
		t.Errorf("control characters: %q", s)
	}
}

const limitForTest = 2000

func TestSimpleLogs(t *testing.T) {
	b := newBuilder()
	err := decodeSimpleLogs(b, fmt.Appendf(nil, `{"service":"api","logs":[
		{"message":"a","level":"error","timestamp":%q,"traceId":"5b8efff798038103d269b633813fc60c","attributes":{"n":1,"big":1e999999}},
		{"message":"b","service":"jobs"},
		{"message":"old","timestamp":"2020-01-01T00:00:00Z"}]}`, testNow.Format(time.RFC3339)))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.logs) != 2 || b.rejected != 1 || b.logs[0].Severity != 17 || len(b.logs[0].TraceID) != 16 ||
		string(b.logs[0].Attributes) != `{"big":"1e999999","n":1}` {
		t.Fatalf("batch = %+v", b.batch)
	}
	if b.resources[b.logs[0].Resource].Service != "api" || b.resources[b.logs[1].Resource].Service != "jobs" {
		t.Errorf("services = %+v", b.resources)
	}
	for body, want := range map[string]error{
		`{}`: errMalformed, `{"logs":[]}`: errMalformed, `[]`: errMalformed, `{"logs":[{"message":"a"}]} x`: errMalformed,
		`{"logs":[{"message":"a","organizationId":"other"}]}`:          errMalformed,
		`{"logs":[` + strings.Repeat(`{"message":"a"},`, 500) + `{}]}`: errTooMany,
	} {
		if err := decodeSimpleLogs(newBuilder(), []byte(body)); !errors.Is(err, want) {
			t.Errorf("%.40s: %v", body, err)
		}
	}
}

func TestSplit(t *testing.T) {
	b := batch{resources: []Resource{{Service: "a", Attributes: json.RawMessage(`{}`)}, {Service: "b", Attributes: json.RawMessage(`{}`)}}}
	for i := range 1200 {
		b.logs = append(b.logs, LogRecord{ID: fmt.Sprint(i), Resource: i / 1100, Attributes: json.RawMessage(`{}`)})
	}
	for range 3 {
		b.spans = append(b.spans, SpanRecord{Resource: 1, Attributes: json.RawMessage(`"` + strings.Repeat("x", 200<<10) + `"`)})
	}
	jobs := b.split(Origin{ProjectID: "p"})
	var sizes []int
	next := 0
	for _, j := range jobs {
		switch a := j.(type) {
		case ProcessLogsArgs:
			sizes = append(sizes, len(a.Records))
			for _, r := range a.Records {
				want := "a"
				if next >= 1100 {
					want = "b"
				}
				if r.ID != fmt.Sprint(next) || a.Resources[r.Resource].Service != want || a.ProjectID != "p" {
					t.Fatalf("record %d: %+v of %+v", next, r, a.Resources)
				}
				next++
			}
		case ProcessSpansArgs:
			sizes = append(sizes, len(a.Records))
			if len(a.Resources) != 1 || a.Resources[0].Service != "b" {
				t.Errorf("resources = %+v", a.Resources)
			}
			if raw := plainJobs(t, []river.JobArgs{a}); len(raw) > 512<<10 {
				t.Errorf("job of %d bytes", len(raw))
			}
		}
	}
	if fmt.Sprint(sizes) != "[500 500 200 2 1]" {
		t.Errorf("sizes = %v", sizes)
	}
}

// plainJobs is the content of jobs as text: their arguments are compressed, so a
// search for a secret in the arguments themselves would never find one.
func plainJobs(t *testing.T, list []river.JobArgs) []byte {
	t.Helper()
	var out []byte
	for _, j := range list {
		var v any
		switch a := j.(type) {
		case ProcessLogsArgs:
			v = packedRecords[LogRecord]{a.Resources, a.Records}
		case ProcessSpansArgs:
			v = packedRecords[SpanRecord]{a.Resources, a.Records}
		default:
			t.Fatalf("job of type %T", j)
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw...)
	}
	return out
}

func TestPackedArgs(t *testing.T) {
	in := ProcessLogsArgs{
		Origin{OrganizationID: "o", ProjectID: "p", ReceivedAt: time.Unix(1, 0).UTC()},
		[]Resource{{Service: "a", Attributes: json.RawMessage(`{"k":1}`)}},
		[]LogRecord{{ID: "1", Body: "héllo", TraceID: []byte{1}, Time: time.Unix(2, 0).UTC(), Attributes: json.RawMessage(`{"x":"y"}`)}},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out ProcessLogsArgs
	if err := json.Unmarshal(raw, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("got %+v, %v", out, err)
	}
	// One value however many the records: each would be an index entry in River's table.
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 4 {
		t.Errorf("fields = %v, %v", fields, err)
	}
	for _, bad := range []string{`{}`, `{"data":"AAAA"}`, `[]`} {
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestSampling(t *testing.T) {
	kept := 0
	for i := range 10_000 {
		id := []byte(fmt.Sprintf("%016d", i))
		if sampled(id, 0) || !sampled(id, 100) {
			t.Fatal("0 % keeps nothing and 100 % keeps everything")
		}
		if sampled(id, 25) {
			kept++
			if !sampled(id, 60) {
				t.Fatal("a trace kept at 25 % must be kept at 60 %")
			}
		}
	}
	if kept < 2300 || kept > 2700 {
		t.Errorf("kept %d of 10000 at 25 %%", kept)
	}
}

func TestSeverity(t *testing.T) {
	for text, want := range map[string]int16{"": 9, "INFO": 9, "Warning": 13, "err": 17, "ERROR": 17, "critical": 21, "debug": 5, "trace": 1, "?": 9} {
		if got := severity(0, text); got != want {
			t.Errorf("%q = %d, want %d", text, got, want)
		}
	}
	for n, want := range map[int16]string{1: "trace", 4: "trace", 5: "debug", 9: "info", 16: "warn", 17: "error", 24: "fatal"} {
		if got := levelOf(n); got != want {
			t.Errorf("%d = %s, want %s", n, got, want)
		}
	}
}

// checkBatch is what must hold for anything the decoders accept.
func checkBatch(t *testing.T, b *builder) {
	t.Helper()
	if b.size()+b.rejected > b.max {
		t.Fatalf("%d records", b.size()+b.rejected)
	}
	valid := func(raw json.RawMessage, limit int) {
		if !json.Valid(raw) || len(raw) > limit || bytes.Contains(raw, []byte(`\u0000`)) {
			t.Fatalf("bad JSON of %d bytes: %.200q", len(raw), raw)
		}
	}
	for _, r := range b.resources {
		valid(r.Attributes, 6*maxResourceBytes)
		if r.Service == "" || len(r.Service) > maxServiceName {
			t.Fatalf("service %q", r.Service)
		}
	}
	for _, l := range b.logs {
		valid(l.Attributes, 6*maxRecordBytes)
		if len(l.Body) > maxBodyBytes || strings.ContainsRune(l.Body, 0) || l.Severity < 1 || l.Severity > 24 || l.Dropped < 0 {
			t.Fatalf("log %+v", l)
		}
	}
	for _, s := range b.spans {
		valid(s.Attributes, 6*maxRecordBytes)
		valid(s.Events, 6*maxRecordBytes)
		if len(s.TraceID) != 16 || len(s.SpanID) != 8 || s.DurationUS < 0 || s.Kind < 0 || s.Kind > 5 || s.Dropped < 0 {
			t.Fatalf("span %+v", s)
		}
	}
	b.split(Origin{})
}

func FuzzDecodeProtobuf(f *testing.F) {
	at := nanos(testNow)
	f.Add(mustProto(f, logsRequest(&logs.LogRecord{TimeUnixNano: at, Body: object2(kv("a", list(str("b"))))})))
	f.Add(mustProto(f, spansRequest(&trace.Span{TraceId: testTrace, SpanId: testSpan, StartTimeUnixNano: at, Events: []*trace.Span_Event{{Name: "e"}}})))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, decode := range []func(*builder, []byte, bool) error{decodeOTLPLogs, decodeOTLPSpans} {
			if b := newBuilder(); decode(b, body, false) == nil {
				checkBatch(t, b)
			}
		}
	})
}

func FuzzDecodeJSON(f *testing.F) {
	at := nanos(testNow)
	for _, m := range []proto.Message{
		logsRequest(&logs.LogRecord{TimeUnixNano: at, Body: object2(kv("a", list(str(`{"password":"x"}`))))}),
		spansRequest(&trace.Span{TraceId: testTrace, SpanId: testSpan, StartTimeUnixNano: at}),
	} {
		raw, _ := protojson.Marshal(m)
		f.Add(raw)
	}
	f.Add([]byte(`{"logs":[{"message":"a","level":"warn","attributes":{"a":[1,{"b":null}]}}]}`))
	f.Add([]byte(base64.StdEncoding.EncodeToString(testTrace)))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, decode := range []func(*builder, []byte, bool) error{
			decodeOTLPLogs, decodeOTLPSpans, func(b *builder, body []byte, _ bool) error { return decodeSimpleLogs(b, body) },
		} {
			if b := newBuilder(); decode(b, body, true) == nil {
				checkBatch(t, b)
			}
		}
	})
}

func BenchmarkDecodeLogs(b *testing.B) {
	var recs []*logs.LogRecord
	for i := range 512 {
		recs = append(recs, &logs.LogRecord{
			TimeUnixNano: nanos(testNow), SeverityNumber: 9, Body: str(fmt.Sprintf("order %d processed in 32 ms for customer 1234", i)),
			Attributes: []*common.KeyValue{kv("http.method", str("GET")), kv("http.route", str("/orders/{id}")), kv("user.id", str("u-1")), kv("order.id", str("abc-123"))},
		})
	}
	body := mustProto(b, logsRequest(recs...))
	b.ReportAllocs()
	for b.Loop() {
		if err := decodeOTLPLogs(newBuilder(), body, false); err != nil {
			b.Fatal(err)
		}
	}
}
