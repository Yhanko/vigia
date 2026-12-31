package telemetry

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Yhanko/vigia/internal/platform/redaction"
)

// Limits of one record (ADR-006 §3.3).
const (
	maxAttributes  = 64
	maxKeyBytes    = 128
	maxValueBytes  = 4 << 10
	maxBodyBytes   = 16 << 10
	maxDepth       = 6
	maxSpanEvents  = 32
	maxNameBytes   = 512
	maxServiceName = 255
	// maxRecordBytes covers all attributes of a record, those of span events
	// included. maxResourceBytes is smaller because every row repeats it.
	maxRecordBytes   = 256 << 10
	maxResourceBytes = 8 << 10
)

// Free text the platform's redaction does not cover: "password: x", also as a
// piece of JSON that is escaped or was cut in the middle.
var (
	colonSecretRe = regexp.MustCompile(`(?i)([\w.-]*(?:password|passwd|pwd|secret|api_?key|token|private_key)\\*"?\s*:\s*)(\\+".*?\\+"|"(?:[^"\\]|\\.)*"?|[^\s,;}&"]+)`)
	headerLineRe  = regexp.MustCompile(`(?i)((?:cookie|authorization)\\*"?\s*:\s*)[^\r\n]+`)
)

// Attributes with a client address: only its network is kept.
var addressKeys = map[string]bool{
	"client.address": true, "client.socket.address": true, "http.client_ip": true,
	"net.peer.ip": true, "net.sock.peer.addr": true, "network.peer.address": true, "source.address": true,
}

// cleaner cuts and redacts the values of one record and counts what it cut.
type cleaner struct {
	left    int // bytes the record may still use
	dropped int32
}

// attributes cleans a set of attributes, taking them from *slots.
func (c *cleaner) attributes(in map[string]any, slots *int) map[string]any {
	out := make(map[string]any, min(len(in), max(*slots, 0)))
	// In order, so the same request is always cut in the same way.
	for _, k := range slices.Sorted(maps.Keys(in)) {
		if *slots <= 0 || c.left <= 0 || k == "" {
			c.dropped++
			continue
		}
		left := min(maxValueBytes, c.left)
		before := left
		v, ok := c.field(k, in[k], 1, &left)
		if !ok {
			c.dropped++
			continue
		}
		key := cleanKey(k)
		c.left -= len(key) + before - left
		out[key] = v
		*slots--
	}
	return out
}

func (c *cleaner) field(key string, v any, depth int, left *int) (any, bool) {
	if redaction.IsSensitiveKey(key) {
		*left -= len(redaction.FilteredValue)
		return redaction.FilteredValue, true
	}
	if s, ok := v.(string); ok && addressKeys[strings.ToLower(key)] {
		if ip := redaction.ScrubIP(s, false); ip != "" {
			v = ip
		}
	}
	return c.value(v, depth, left)
}

// value cleans v within *left bytes. It reports false when nothing is left of it.
func (c *cleaner) value(v any, depth int, left *int) (any, bool) {
	switch x := v.(type) {
	case nil, bool, int64:
		*left -= 8
		return x, true
	case float64:
		*left -= 8
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return strconv.FormatFloat(x, 'g', -1, 64), true
		}
		return x, true
	case json.Number:
		*left -= len(x)
		if _, err := x.Float64(); err != nil || len(x) > 32 {
			return c.value(string(x), depth, left)
		}
		return x, true
	case []byte:
		return c.value(base64.StdEncoding.EncodeToString(x[:min(len(x), maxValueBytes)]), depth, left)
	case string:
		s, cut := cleanText(x, max(*left, 0))
		if cut {
			c.dropped++
		}
		*left -= len(s)
		return s, true
	case map[string]any:
		if depth >= maxDepth {
			return nil, false
		}
		out := make(map[string]any, min(len(x), maxAttributes))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			*left -= len(k)
			if *left <= 0 {
				c.dropped++
				continue
			}
			if item, ok := c.field(k, x[k], depth+1, left); ok {
				out[cleanKey(k)] = item
			} else {
				c.dropped++
			}
		}
		return out, true
	case []any:
		if depth >= maxDepth {
			return nil, false
		}
		out := make([]any, 0, min(len(x), maxAttributes))
		for _, item := range x {
			*left -= 2
			if *left <= 0 {
				c.dropped++
				continue
			}
			if item, ok := c.value(item, depth+1, left); ok {
				out = append(out, item)
			} else {
				c.dropped++
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func cleanKey(k string) string {
	k, _ = cleanText(k, maxKeyBytes)
	return k
}

// cleanText returns s redacted, valid for PostgreSQL and at most limit bytes
// long, and whether it was cut.
func cleanText(s string, limit int) (string, bool) {
	// Redaction must see a secret whole, so it runs before the cut, on a little
	// more text than is kept. The end of that text may hold half a secret.
	const slack, tail = 1024, 256
	cut := len(s) > limit
	partial := len(s) > limit+slack
	if partial {
		s = s[:limit+slack]
	}
	s = scrub(strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' && r != '\r' || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD")))
	if partial {
		s = trimTo(s, max(len(s)-tail, 0))
	}
	return trimTo(s, limit), cut || len(s) > limit
}

func trimTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// scrub redacts text. Text that is JSON is redacted by key.
func scrub(s string) string {
	if t := strings.TrimSpace(s); t != "" && (t[0] == '{' || t[0] == '[') {
		if v, err := parseJSON([]byte(t)); err == nil {
			if b, err := marshal(scrubJSON(v)); err == nil {
				return string(b)
			}
		}
	}
	s = redaction.ScrubString(s)
	s = headerLineRe.ReplaceAllString(s, "${1}"+redaction.FilteredValue)
	return colonSecretRe.ReplaceAllString(s, "${1}"+redaction.FilteredValue)
}

func scrubJSON(v any) any {
	switch x := v.(type) {
	case string:
		return scrub(x)
	case map[string]any:
		for k, item := range x {
			if redaction.IsSensitiveKey(k) {
				x[k] = redaction.FilteredValue
			} else {
				x[k] = scrubJSON(item)
			}
		}
	case []any:
		for i, item := range x {
			x[i] = scrubJSON(item)
		}
	}
	return v
}

var errTrailingData = errors.New("trailing data")

func parseJSON(b []byte) (v any, err error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailingData
	}
	return v, nil
}

// marshal is json.Marshal without the HTML escapes, which only make it longer.
func marshal(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
