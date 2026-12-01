package ingestion_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/platform/redaction"
)

// TestNormalizeCanonicalizesListShapedException: sentry-go sends
// "exception" as a bare list; ingestion stores {"values": [...]} and the
// 250-frame limit applies to it like to any other shape.
func TestNormalizeCanonicalizesListShapedException(t *testing.T) {
	frames := make([]string, 400)
	for i := range frames {
		frames[i] = fmt.Sprintf(`{"function":"f%d","module":"main","in_app":true}`, i)
	}
	raw := []byte(`{"event_id":"0123456789abcdef0123456789abcdef","platform":"go",` +
		`"exception":[{"type":"*errors.errorString","value":"boom","stacktrace":{"frames":[` + strings.Join(frames, ",") + `]}}],` +
		`"threads":[{"stacktrace":{"frames":[{"function":"loop"}]}}]}`)

	norm, filtered, err := ingestion.NormalizeEvent(raw, time.Now(), "", "production", redaction.Options{}, credentials.InboundFilters{}, "")
	if err != nil || filtered {
		t.Fatalf("NormalizeEvent: filtered=%v err=%v", filtered, err)
	}
	var out struct {
		Exception struct {
			Values []struct {
				Value      string `json:"value"`
				Stacktrace struct {
					Frames []json.RawMessage `json:"frames"`
				} `json:"stacktrace"`
			} `json:"values"`
		} `json:"exception"`
		Threads struct {
			Values []json.RawMessage `json:"values"`
		} `json:"threads"`
	}
	if err := json.Unmarshal(norm.Payload, &out); err != nil {
		t.Fatalf("stored payload is not in the canonical object shape: %v\n%s", err, norm.Payload)
	}
	if len(out.Exception.Values) != 1 || out.Exception.Values[0].Value != "boom" {
		t.Fatalf("exception values = %+v", out.Exception.Values)
	}
	if n := len(out.Exception.Values[0].Stacktrace.Frames); n > 250 {
		t.Fatalf("list-shaped exception kept %d frames, limit is 250", n)
	}
	if len(out.Threads.Values) != 1 {
		t.Fatalf("threads values = %d, want 1", len(out.Threads.Values))
	}
}
