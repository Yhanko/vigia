package vigia

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	redactedPlaceholder = "[Filtered]"
	maxScrubInputBytes  = 64 * 1024
	maxScrubDepth       = 12
	maxURLScrubDepth    = 2
)

// Scrubber redacts secrets and PII from an Event locally before transmission.
// Custom scrubbers can be injected via WithScrubber (Open/Closed Principle).
type Scrubber interface {
	Scrub(ev *Event)
}

// DefaultScrubber applies conservative local redaction aligned with Vigia's
// data classification policy (README §17.3, ADR-021 §3.3, CTO #83).
type DefaultScrubber struct{}

var (
	// Pure RE2 patterns (guaranteed linear time, no catastrophic backtracking).
	reAuthScheme   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reVigiaKey     = regexp.MustCompile(`\bvg_(?:ing|cli)_[A-Za-z0-9_-]{8,}\b`)
	reCardDigits   = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	reURLWithCreds = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>@/?#]*:[^\s"'<>@\s]+@[^\s"'<>]+`)
	reURLWithQuery = regexp.MustCompile(`https?://[^\s"'<>]+\?[^\s"'<>]+`)
	reInlineKV     = regexp.MustCompile(`(?i)((?:^|[\s?&;,('"])(?:[A-Za-z0-9_.-]*[_.-])?(?:password|passwd|pwd|secret|api_key|apikey|token|access_token|refresh_token|client_secret|private_key)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s&;,)'"]+)`)

	// Substring matches for unambiguous multi-character secret terms.
	sensitiveKeySubstrings = []string{
		"password",
		"passwd",
		"secret",
		"token",
		"api_key",
		"apikey",
		"authorization",
		"cookie",
		"private_key",
		"credit_card",
		"card_number",
		"passport",
		"passaporte",
		"bilhete",
	}

	// Whole-word matches for short sensitive terms so benign keys like
	// shipping_id, mapping, manifest, significant and billing_cycle are NOT redacted (CTO #83).
	sensitiveKeyWords = map[string]struct{}{
		"pin": {},
		"nif": {},
		"bi":  {},
		"cvv": {},
		"cvc": {},
		"ssn": {},
		"pwd": {},
	}

	sensitiveHeaders = map[string]struct{}{
		"authorization":       {},
		"proxy-authorization": {},
		"cookie":              {},
		"set-cookie":          {},
		"x-api-key":           {},
		"apikey":              {},
		"x-csrf-token":        {},
		"x-sentry-auth":       {},
	}
)

// Scrub redacts sensitive values in place across every Event section.
func (DefaultScrubber) Scrub(ev *Event) {
	if ev == nil {
		return
	}
	if ev.Message != "" {
		ev.Message = scrubText(ev.Message)
	}
	if ev.LogEntry != nil {
		ev.LogEntry.Message = scrubText(ev.LogEntry.Message)
		ev.LogEntry.Formatted = scrubText(ev.LogEntry.Formatted)
	}
	if ev.Exception != nil {
		for i := range ev.Exception.Values {
			ev.Exception.Values[i].Value = scrubText(ev.Exception.Values[i].Value)
		}
	}
	if len(ev.Tags) > 0 {
		for k, v := range ev.Tags {
			if isSensitiveKey(k) {
				ev.Tags[k] = redactedPlaceholder
			} else {
				ev.Tags[k] = scrubText(v)
			}
		}
	}
	if len(ev.Extra) > 0 {
		ev.Extra = scrubMap(ev.Extra, 0)
	}
	if ev.Breadcrumbs != nil {
		for i := range ev.Breadcrumbs.Values {
			ev.Breadcrumbs.Values[i].Message = scrubText(ev.Breadcrumbs.Values[i].Message)
			if len(ev.Breadcrumbs.Values[i].Data) > 0 {
				ev.Breadcrumbs.Values[i].Data = scrubMap(ev.Breadcrumbs.Values[i].Data, 0)
			}
		}
	}
	if ev.Request != nil {
		scrubRequest(ev.Request)
	}
}

func scrubRequest(req *RequestInfo) {
	if req.URL != "" {
		req.URL = sanitizeURLString(req.URL)
	}
	if req.QueryString != "" {
		req.QueryString = sanitizeQueryString(req.QueryString)
	}
	if len(req.Headers) > 0 {
		clean := make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			if isSensitiveHeaderOrKey(k) {
				clean[k] = redactedPlaceholder
			} else {
				clean[k] = scrubText(v)
			}
		}
		req.Headers = clean
	}
}

func isSensitiveHeaderOrKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if _, blocked := sensitiveHeaders[lower]; blocked {
		return true
	}
	return isSensitiveKey(k)
}

func sanitizeURLString(raw string) string {
	return sanitizeURLDepth(raw, 0)
}

func sanitizeURLDepth(raw string, depth int) string {
	_, _, hasCreds := findCredentialAuthority(raw)

	u, err := url.Parse(raw)
	if err != nil || (hasCreds && u.User == nil) {
		return sanitizeInvalidURLDepth(raw, depth)
	}
	if u.User != nil {
		u.User = url.User(redactedPlaceholder)
	}
	if u.RawQuery != "" {
		u.RawQuery = sanitizeQueryDepth(u.RawQuery, depth)
	}
	return u.String()
}

// findCredentialAuthority reports whether raw contains an '@' belonging to URL
// authority userinfo rather than a path handle (/@joao, /@scope/pkg) or a
// query parameter (?email=a@b.com), including when the password contains '/',
// '?' or '#' (CTO #93, #95).
func findCredentialAuthority(raw string) (schemeEnd, atIdx int, ok bool) {
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx < 0 {
		return 0, 0, false
	}
	scheme := strings.ToLower(raw[:schemeIdx])
	schemeEnd = schemeIdx + 3
	rest := raw[schemeEnd:]

	firstAt := strings.IndexByte(rest, '@')
	if firstAt < 0 {
		return 0, 0, false
	}

	delimIdx := strings.IndexAny(rest, "/?#")
	if delimIdx < 0 || firstAt < delimIdx {
		scope := rest
		if qIdx := strings.IndexByte(scope, '?'); qIdx >= 0 && qIdx > firstAt {
			scope = scope[:qIdx]
		}
		if slashAfterAt := strings.IndexByte(scope[firstAt+1:], '/'); slashAfterAt >= 0 {
			scope = scope[:firstAt+1+slashAfterAt]
		}
		relAt := strings.LastIndexByte(scope, '@')
		return schemeEnd, schemeEnd + relAt, true
	}

	firstSeg := rest[:delimIdx]
	if strings.HasPrefix(firstSeg, "[") {
		return 0, 0, false
	}
	_, afterColon, hasColon := strings.Cut(firstSeg, ":")
	if !hasColon {
		return 0, 0, false
	}
	if (scheme == "http" || scheme == "https") && isAllASCIIDigits(afterColon) {
		return 0, 0, false
	}

	scope := rest
	if qAfterAt := strings.IndexByte(rest[firstAt+1:], '?'); qAfterAt >= 0 {
		scope = rest[:firstAt+1+qAfterAt]
	}
	relAt := strings.LastIndexByte(scope, '@')
	return schemeEnd, schemeEnd + relAt, true
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sanitizeInvalidURLDepth scrubs credentials and sensitive query parameters
// from malformed URLs with strictly bounded depth (prevents stack overflow, CTO #88, #93).
func sanitizeInvalidURLDepth(raw string, depth int) string {
	out := raw
	if schemeEnd, atIdx, ok := findCredentialAuthority(out); ok {
		out = out[:schemeEnd] + redactedPlaceholder + "@" + out[atIdx+1:]
	}
	if qIdx := strings.IndexByte(out, '?'); qIdx >= 0 {
		out = out[:qIdx+1] + sanitizeQueryDepth(out[qIdx+1:], depth+1)
	}
	return scrubTextNoURL(out)
}

func sanitizeQueryString(raw string) string {
	return sanitizeQueryDepth(raw, 0)
}

func sanitizeQueryDepth(raw string, depth int) string {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return scrubTextNoURL(raw)
	}
	for k, vs := range vals {
		if isSensitiveKey(k) || strings.EqualFold(k, "sentry_key") || strings.EqualFold(k, "key") {
			vals[k] = []string{redactedPlaceholder}
			continue
		}
		for i, v := range vs {
			if depth < maxURLScrubDepth {
				vs[i] = scrubTextDepth(v, depth+1)
			} else {
				vs[i] = scrubTextNoURL(v)
			}
		}
	}
	return vals.Encode()
}

func scrubMap(m map[string]any, depth int) map[string]any {
	if depth >= maxScrubDepth {
		return map[string]any{"_truncated": true}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitiveHeaderOrKey(k) {
			out[k] = redactedPlaceholder
			continue
		}
		out[k] = scrubAny(v, depth+1)
	}
	return out
}

func scrubAny(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth >= maxScrubDepth {
		return redactedPlaceholder
	}
	switch val := v.(type) {
	case string:
		return scrubText(val)
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return val
	case time.Time:
		return val.UTC().Format(time.RFC3339Nano)
	case http.Header:
		return scrubStringSliceMap(val)
	case map[string][]string:
		return scrubStringSliceMap(val)
	case map[string]any:
		return scrubMap(val, depth)
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, s := range val {
			if isSensitiveHeaderOrKey(k) {
				out[k] = redactedPlaceholder
			} else {
				out[k] = scrubText(s)
			}
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = scrubAny(elem, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = scrubText(s)
		}
		return out
	default:
		// Convert arbitrary Go structs, pointers, maps and slices into detached
		// JSON-safe values so struct fields and custom map types are scrubbed (CTO #83).
		snap := snapshotValue(v, depth, make(map[uintptr]struct{}))
		if snap == nil {
			return nil
		}
		switch snap.(type) {
		case string, map[string]any, []any:
			return scrubAny(snap, depth)
		default:
			return snap
		}
	}
}

func scrubStringSliceMap(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, vals := range m {
		if isSensitiveHeaderOrKey(k) {
			out[k] = []string{redactedPlaceholder}
			continue
		}
		clean := make([]string, len(vals))
		for i, s := range vals {
			clean[i] = scrubText(s)
		}
		out[k] = clean
	}
	return out
}

// snapshotValue produces a detached, JSON-safe deep copy of arbitrary Go values
// (maps, slices, structs, http.Header, pointers) at capture time so later
// mutations by the host application can never race with the background worker
// (CTO #82) and every struct field / header is visible to scrubbers (CTO #83).
func snapshotValue(v any, depth int, seen map[uintptr]struct{}) any {
	if v == nil {
		return nil
	}
	if depth >= maxScrubDepth {
		return redactedPlaceholder
	}
	if t, ok := v.(time.Time); ok {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if errVal, ok := v.(error); ok {
		if isNilInterfaceValue(errVal) {
			return nil
		}
		return safeErrorString(errVal)
	}

	rv := reflect.ValueOf(v)
	return snapshotReflect(rv, depth, seen)
}

func snapshotReflect(rv reflect.Value, depth int, seen map[uintptr]struct{}) any {
	if !rv.IsValid() {
		return nil
	}
	if depth >= maxScrubDepth {
		return redactedPlaceholder
	}

	for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		if rv.Kind() == reflect.Pointer {
			ptr := rv.Pointer()
			if _, ok := seen[ptr]; ok {
				return "[Circular]"
			}
			seen[ptr] = struct{}{}
			defer delete(seen, ptr)
		}
		rv = rv.Elem()
	}

	if rv.CanInterface() {
		if t, ok := rv.Interface().(time.Time); ok {
			return t.UTC().Format(time.RFC3339Nano)
		}
	}

	switch rv.Kind() {
	case reflect.String:
		return rv.String()
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return rv.Uint()
	case reflect.Float32, reflect.Float64:
		return rv.Float()
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			return nil
		}
		n := rv.Len()
		out := make([]any, n)
		for i := 0; i < n; i++ {
			out[i] = snapshotReflect(rv.Index(i), depth+1, seen)
		}
		return out
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		ptr := rv.Pointer()
		if ptr != 0 {
			if _, ok := seen[ptr]; ok {
				return "[Circular]"
			}
			seen[ptr] = struct{}{}
			defer delete(seen, ptr)
		}
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := fmt.Sprint(iter.Key().Interface())
			out[k] = snapshotReflect(iter.Value(), depth+1, seen)
		}
		return out
	case reflect.Struct:
		rt := rv.Type()
		out := make(map[string]any, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, omit := jsonFieldName(sf)
			if omit {
				continue
			}
			out[name] = snapshotReflect(rv.Field(i), depth+1, seen)
		}
		return out
	default:
		if rv.CanInterface() {
			return fmt.Sprint(rv.Interface())
		}
		return nil
	}
}

func jsonFieldName(sf reflect.StructField) (string, bool) {
	tag := sf.Tag.Get("json")
	if tag == "-" {
		return "", true
	}
	if tag != "" {
		if name, _, _ := strings.Cut(tag, ","); name != "" {
			return name, false
		}
	}
	return sf.Name, false
}

func snapshotMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = snapshotValue(v, 0, make(map[uintptr]struct{}))
	}
	return out
}

func isSensitiveKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	for _, w := range splitKeyWords(trimmed) {
		if _, ok := sensitiveKeyWords[w]; ok {
			return true
		}
	}
	return false
}

func splitKeyWords(s string) []string {
	runes := []rune(s)
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

func scrubText(s string) string {
	return scrubTextDepth(s, 0)
}

func scrubTextDepth(s string, depth int) string {
	if s == "" {
		return s
	}
	if len(s) > maxScrubInputBytes {
		s = s[:maxScrubInputBytes]
	}
	if depth < maxURLScrubDepth {
		s = reURLWithCreds.ReplaceAllStringFunc(s, func(m string) string {
			return sanitizeURLDepth(m, depth)
		})
		s = reURLWithQuery.ReplaceAllStringFunc(s, func(m string) string {
			return sanitizeURLDepth(m, depth)
		})
	}
	return scrubTextNoURL(s)
}

// scrubTextNoURL applies all non-URL redaction patterns. Separating this from
// scrubText guarantees sanitizeURLString/sanitizeInvalidURL/sanitizeQueryString
// can never recurse back into URL scanning (CTO #88).
func scrubTextNoURL(s string) string {
	if s == "" {
		return s
	}
	s = reAuthScheme.ReplaceAllString(s, "$1 "+redactedPlaceholder)
	s = reVigiaKey.ReplaceAllString(s, redactedPlaceholder)
	s = reCardDigits.ReplaceAllStringFunc(s, func(match string) string {
		if passesLuhn(match) {
			return redactedPlaceholder
		}
		return match
	})
	s = reInlineKV.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	return s
}

func isNilInterfaceValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func safeErrorString(err error) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprintf("error panic: %v", r)
		}
	}()
	if isNilInterfaceValue(err) {
		return ""
	}
	return err.Error()
}

func passesLuhn(candidate string) bool {
	var digits [19]int
	n := 0
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		if c >= '0' && c <= '9' {
			if n >= len(digits) {
				return false
			}
			digits[n] = int(c - '0')
			n++
		}
	}
	if n < 13 || n > 19 {
		return false
	}
	sum := 0
	double := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
