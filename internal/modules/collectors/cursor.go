package collectors

import (
	"encoding/json"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	maxCursorLen = 512
	// maxCursorFuture is how far ahead of now a date may be and still move the
	// cursor. One row with a wrong clock would otherwise hide every later row.
	// A day leaves room for dates stored without a time zone.
	maxCursorFuture = 24 * time.Hour
	occurredAtField = "occurred_at"
)

// sourceKey identifies where a collector reads from. While it is the same the
// cursor stays valid; when it changes, the cursor starts again and the items
// of the new source get different identifiers.
func sourceKey(kind string, raw []byte) string {
	var parts []string
	switch kind {
	case KindHTTPGetJSON:
		var c HTTPGetJSONConfig
		_ = json.Unmarshal(raw, &c)
		parts = []string{c.URL, c.ItemsPath, c.CursorField, c.TiebreakerField, c.CursorQueryParam}
	case KindDBReadOnly:
		var c DBReadOnlyConfig
		_ = json.Unmarshal(raw, &c)
		parts = []string{strings.ToLower(strings.TrimSpace(c.Host)), strconv.Itoa(int(c.Port)), strings.TrimSpace(c.Database), c.Schema, c.View, c.CursorColumn, c.TiebreakerColumn}
	}
	key, _ := json.Marshal(parts)
	return string(key)
}

// cursorText is the stored form of a cursor or tiebreaker value. It returns ""
// for anything that cannot identify an item: null, empty, objects, lists.
func cursorText(v any) string {
	var s string
	switch x := normalizeScalar(v).(type) {
	case string:
		s = x
	case json.Number:
		s = x.String()
	case time.Time:
		s = x.UTC().Format(time.RFC3339Nano)
	case int16, int32, int64, int:
		s = strconv.FormatInt(toInt64(x), 10)
	case float32:
		s = strconv.FormatFloat(float64(x), 'g', -1, 32)
	case float64:
		s = strconv.FormatFloat(x, 'g', -1, 64)
	}
	if len(s) > maxCursorLen || strings.ContainsRune(s, 0) {
		return ""
	}
	return s
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	}
	return 0
}

// normalizeScalar turns the driver's own types into plain values that can be
// redacted, compared and written as JSON.
func normalizeScalar(v any) any {
	switch x := v.(type) {
	case [16]byte:
		return uuid.UUID(x).String()
	case uuid.UUID:
		return x.String()
	case pgtype.Numeric:
		if raw, err := x.MarshalJSON(); err == nil && x.Valid && !x.NaN && x.InfinityModifier == pgtype.Finite {
			return json.Number(raw)
		}
		return nil
	default:
		return v
	}
}

// numericValue reads the value of a metric from any numeric type.
func numericValue(v any) (float64, bool) {
	switch x := normalizeScalar(v).(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int16, int32, int64, int:
		return float64(toInt64(x)), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

var plainDecimalRe = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

// compareCursorValues orders two cursors read from JSON: by date when both are
// dates, by value when both are numbers, as text otherwise.
func compareCursorValues(a, b string) int {
	if a == b {
		return 0
	}
	if ta, err := time.Parse(time.RFC3339, a); err == nil {
		if tb, err := time.Parse(time.RFC3339, b); err == nil {
			return ta.Compare(tb)
		}
	}
	if plainDecimalRe.MatchString(a) && plainDecimalRe.MatchString(b) {
		ra, okA := new(big.Rat).SetString(a)
		rb, okB := new(big.Rat).SetString(b)
		if okA && okB {
			return ra.Cmp(rb)
		}
	}
	if fa, err := strconv.ParseFloat(a, 64); err == nil {
		if fb, err := strconv.ParseFloat(b, 64); err == nil {
			switch {
			case fa < fb:
				return -1
			case fa > fb:
				return 1
			}
			return 0
		}
	}
	return strings.Compare(a, b)
}

func compareCursorPair(c1, t1, c2, t2 string) int {
	if n := compareCursorValues(c1, c2); n != 0 {
		return n
	}
	return compareCursorValues(t1, t2)
}

// setOccurredAt gives the item its own date: the mapped occurred_at field or,
// without it, the cursor when it is a date. It returns false when the item has
// an occurred_at that is not a date.
func setOccurredAt(item map[string]any, cursor any) bool {
	if v, ok := item[occurredAtField]; ok && v != nil {
		at, ok := parseTime(v)
		if ok {
			item[occurredAtField] = at
		}
		return ok
	}
	delete(item, occurredAtField)
	if at, ok := parseTime(cursor); ok {
		item[occurredAtField] = at
	}
	return true
}

func parseTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x.UTC(), true
	case string:
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(x))
		return at.UTC(), err == nil
	}
	return time.Time{}, false
}
