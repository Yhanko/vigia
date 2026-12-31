package telemetry

import (
	"encoding/base64"
	"encoding/hex"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	// maxNodes limits the messages, attributes and values of a request. Without
	// it, 10 MiB of empty records would become gigabytes once decoded.
	maxNodes = 200_000
	// maxNesting is far above maxDepth: what is only a little deeper is cut, not
	// refused.
	maxNesting = 100
)

// decodeOTLPLogs decodes an ExportLogsServiceRequest.
func decodeOTLPLogs(b *builder, body []byte, asJSON bool) error {
	var req collogs.ExportLogsServiceRequest
	if err := unmarshal(body, asJSON, logsShape, &req); err != nil {
		return err
	}
	for _, rl := range req.GetResourceLogs() {
		if err := b.addResource(resourceAttrs(rl.GetResource())); err != nil {
			return err
		}
		for _, sl := range rl.GetScopeLogs() {
			for _, r := range sl.GetLogRecords() {
				at := unixNano(r.GetTimeUnixNano())
				if at.IsZero() {
					at = unixNano(r.GetObservedTimeUnixNano())
				}
				attrs := attrsOf(r.GetAttributes())
				if name := r.GetEventName(); name != "" {
					attrs["event.name"] = name
				}
				if err := b.addLog(rawLog{
					at: at, severity: int(r.GetSeverityNumber()), severityText: r.GetSeverityText(), body: anyOf(r.GetBody()),
					traceID: idOf(r.GetTraceId(), asJSON), spanID: idOf(r.GetSpanId(), asJSON),
					attributes: attrs, dropped: r.GetDroppedAttributesCount(),
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// decodeOTLPSpans decodes an ExportTraceServiceRequest. Span links are not kept.
func decodeOTLPSpans(b *builder, body []byte, asJSON bool) error {
	var req coltrace.ExportTraceServiceRequest
	if err := unmarshal(body, asJSON, spansShape, &req); err != nil {
		return err
	}
	for _, rs := range req.GetResourceSpans() {
		if err := b.addResource(resourceAttrs(rs.GetResource())); err != nil {
			return err
		}
		for _, ss := range rs.GetScopeSpans() {
			for _, s := range ss.GetSpans() {
				events := make([]rawEvent, len(s.GetEvents()))
				for i, e := range s.GetEvents() {
					events[i] = rawEvent{unixNano(e.GetTimeUnixNano()), e.GetName(), attrsOf(e.GetAttributes()), e.GetDroppedAttributesCount()}
				}
				if err := b.addSpan(rawSpan{
					start: unixNano(s.GetStartTimeUnixNano()), end: unixNano(s.GetEndTimeUnixNano()),
					traceID: idOf(s.GetTraceId(), asJSON), spanID: idOf(s.GetSpanId(), asJSON), parent: idOf(s.GetParentSpanId(), asJSON),
					name: s.GetName(), kind: int32(s.GetKind()), status: int32(s.GetStatus().GetCode()), statusMessage: s.GetStatus().GetMessage(),
					attributes: attrsOf(s.GetAttributes()), events: events,
					dropped: s.GetDroppedAttributesCount(), droppedEventCount: s.GetDroppedEventsCount(),
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func unmarshal(body []byte, asJSON bool, shape *shape, into proto.Message) error {
	if asJSON {
		if countJSONNodes(body) > maxNodes {
			return errTooMany
		}
		if (protojson.UnmarshalOptions{DiscardUnknown: true, RecursionLimit: 3 * maxNesting}).Unmarshal(body, into) != nil {
			return errMalformed
		}
		return nil
	}
	nodes := 0
	if err := shape.count(body, &nodes, 0); err != nil {
		return err
	}
	if (proto.UnmarshalOptions{DiscardUnknown: true, RecursionLimit: 3 * maxNesting}).Unmarshal(body, into) != nil {
		return errMalformed
	}
	return nil
}

// shape says which fields of a message are messages themselves.
type shape struct {
	fields map[protowire.Number]*shape
}

var logsShape, spansShape = func() (*shape, *shape) {
	msg := func(f map[protowire.Number]*shape) *shape { return &shape{f} }
	leaf := msg(nil)
	value := msg(nil)
	keyValue := msg(map[protowire.Number]*shape{2: value})
	value.fields = map[protowire.Number]*shape{
		5: msg(map[protowire.Number]*shape{1: value}),
		6: msg(map[protowire.Number]*shape{1: keyValue}),
	}
	res := msg(map[protowire.Number]*shape{1: keyValue, 3: leaf})
	scope := msg(map[protowire.Number]*shape{3: keyValue})
	log := msg(map[protowire.Number]*shape{5: value, 6: keyValue})
	span := msg(map[protowire.Number]*shape{
		9:  keyValue,
		11: msg(map[protowire.Number]*shape{3: keyValue}),
		13: msg(map[protowire.Number]*shape{4: keyValue}),
		15: leaf,
	})
	request := func(record *shape) *shape {
		return msg(map[protowire.Number]*shape{1: msg(map[protowire.Number]*shape{
			1: res, 2: msg(map[protowire.Number]*shape{1: scope, 2: record}),
		})})
	}
	return request(log), request(span)
}()

// count adds up the length-delimited fields of b without decoding them.
func (s *shape) count(b []byte, nodes *int, depth int) error {
	if depth > maxNesting {
		return errMalformed
	}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errMalformed
		}
		b = b[n:]
		if typ != protowire.BytesType {
			if n = protowire.ConsumeFieldValue(num, typ, b); n < 0 {
				return errMalformed
			}
			b = b[n:]
			continue
		}
		field, n := protowire.ConsumeBytes(b)
		if n < 0 {
			return errMalformed
		}
		b = b[n:]
		if *nodes++; *nodes > maxNodes {
			return errTooMany
		}
		if child := s.fields[num]; child != nil {
			if err := child.count(field, nodes, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// countJSONNodes counts the values of a JSON text: one per opening bracket and
// one per comma, outside strings.
func countJSONNodes(b []byte) int {
	n, inString := 0, false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case !inString && (c == '{' || c == '[' || c == ','):
			n++
		}
	}
	return n
}

// idOf returns the id of a record. OTLP/JSON writes ids in hexadecimal, unlike
// other bytes, and protojson has just read those digits as base64: undo it.
func idOf(id []byte, asJSON bool) []byte {
	if !asJSON || len(id) == 0 {
		return id
	}
	out, err := hex.DecodeString(base64.StdEncoding.EncodeToString(id))
	if err != nil {
		return nil
	}
	return out
}

func resourceAttrs(r *resource.Resource) (map[string]any, uint32) {
	return attrsOf(r.GetAttributes()), r.GetDroppedAttributesCount()
}

func attrsOf(kvs []*common.KeyValue) map[string]any {
	out := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		out[kv.GetKey()] = anyOf(kv.GetValue())
	}
	return out
}

func anyOf(v *common.AnyValue) any {
	switch x := v.GetValue().(type) {
	case *common.AnyValue_StringValue:
		return x.StringValue
	case *common.AnyValue_BoolValue:
		return x.BoolValue
	case *common.AnyValue_IntValue:
		return x.IntValue
	case *common.AnyValue_DoubleValue:
		return x.DoubleValue
	case *common.AnyValue_BytesValue:
		return x.BytesValue
	case *common.AnyValue_ArrayValue:
		out := make([]any, len(x.ArrayValue.GetValues()))
		for i, item := range x.ArrayValue.GetValues() {
			out[i] = anyOf(item)
		}
		return out
	case *common.AnyValue_KvlistValue:
		return attrsOf(x.KvlistValue.GetValues())
	default:
		return nil
	}
}
