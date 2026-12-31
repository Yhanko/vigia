package issues

import (
	"encoding/hex"
	"encoding/json"
)

// traceIDOf returns the trace a Sentry SDK put in the event
// (contexts.trace.trace_id), or nil when there is none or it is not valid.
func traceIDOf(payload []byte) []byte {
	var ev struct {
		Contexts struct {
			Trace struct {
				TraceID any `json:"trace_id"`
			} `json:"trace"`
		} `json:"contexts"`
	}
	if json.Unmarshal(payload, &ev) != nil {
		return nil
	}
	s, _ := ev.Contexts.Trace.TraceID.(string)
	id, err := hex.DecodeString(s)
	if err != nil || len(id) != 16 || [16]byte(id) == ([16]byte{}) {
		return nil
	}
	return id
}
