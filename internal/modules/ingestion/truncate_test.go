package ingestion

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/redaction"
)

// TestTruncationKeepsCharactersWhole covers CTO #113: half a character became
// U+FFFD in the stored event.
func TestTruncationKeepsCharactersWhole(t *testing.T) {
	long := "a" + strings.Repeat("ã", 9000) // every even limit falls inside a character
	line := map[string]any{"context_line": long, "pre_context": []any{long}, "post_context": []any{long}}
	raw, err := json.Marshal(map[string]any{
		"event_id": "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "environment": long, "message": long,
		"logentry":    map[string]any{"message": long, "formatted": long},
		"fingerprint": []any{long},
		"tags":        map[string]any{long: long},
		"exception": map[string]any{"values": []any{map[string]any{
			"type": "E", "value": long, "stacktrace": map[string]any{"frames": []any{line}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := NormalizeEvent(raw, time.Now(), "", "production", redaction.Options{}, credentials.InboundFilters{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(ev.Payload); strings.Contains(s, "\ufffd") || strings.Contains(s, `\ufffd`) {
		t.Error("the stored event has half a character")
	}
}
