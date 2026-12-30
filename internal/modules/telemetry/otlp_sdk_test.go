package telemetry

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// recordedAt is when testdata/record/run.sh last ran.
var recordedAt = time.Date(2026, 12, 30, 17, 40, 0, 0, time.UTC)

// What the official SDKs of other languages send, byte by byte.
func TestRecordedSDKs(t *testing.T) {
	for _, c := range []struct {
		name, service, root, child, user, message string
		asJSON                                    bool
	}{
		{"python", "python-shop", "checkout", "charge card", "u-1", "ValueError", false},
		{"node", "node-web", "GET /cart", "fetch prices", "u-2", "timeout", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ext := map[bool]string{false: ".pb", true: ".json"}[c.asJSON]
			b := newBuilder()
			b.now = recordedAt
			for signal, decode := range map[string]func(*builder, []byte, bool) error{"traces": decodeOTLPSpans, "logs": decodeOTLPLogs} {
				body, err := os.ReadFile("testdata/" + c.name + "-" + signal + ext)
				if err != nil {
					t.Fatal(err)
				}
				if err := decode(b, body, c.asJSON); err != nil {
					t.Fatalf("%s: %v", signal, err)
				}
			}
			if len(b.spans) != 2 || len(b.logs) != 1 || b.rejected != 0 {
				t.Fatalf("spans = %d, logs = %d, rejected = %d (%s)", len(b.spans), len(b.logs), b.rejected, b.reason)
			}
			root, child, log := b.spans[0], b.spans[1], b.logs[0]
			if root.ParentSpanID != nil {
				root, child = child, root
			}
			if root.Name != c.root || root.Kind != 2 || !strings.Contains(string(root.Attributes), `"user.id":"`+c.user+`"`) {
				t.Errorf("root = %+v %s", root, root.Attributes)
			}
			if child.Name != c.child || child.Status != 2 || !bytes.Equal(child.ParentSpanID, root.SpanID) || !bytes.Equal(child.TraceID, root.TraceID) ||
				!strings.Contains(string(child.Events), c.message) || child.Dropped != 0 {
				t.Errorf("child = %+v %s", child, child.Events)
			}
			if !bytes.Equal(log.TraceID, root.TraceID) || (!bytes.Equal(log.SpanID, child.SpanID) && !bytes.Equal(log.SpanID, root.SpanID)) || levelOf(log.Severity) == "info" {
				t.Errorf("log = %+v", log)
			}
			for _, r := range b.resources {
				if r.Service != c.service {
					t.Errorf("service = %q", r.Service)
				}
			}
			if raw, _ := json.Marshal(b.split(Origin{})); bytes.Contains(raw, []byte("hunter2")) {
				t.Error("the password in the log survived")
			}
		})
	}
}
