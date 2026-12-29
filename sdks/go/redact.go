package vigia

import (
	"net/url"
	"regexp"
	"strings"
)

const (
	redactedPlaceholder = "[Filtered]"
	maxScrubInputBytes  = 64 * 1024
	maxScrubDepth       = 12
)

// Scrubber redacts secrets and PII from an Event locally before transmission.
// Custom scrubbers can be injected via WithScrubber (Open/Closed Principle).
type Scrubber interface {
	Scrub(ev *Event)
}

// DefaultScrubber applies conservative local redaction aligned with Vigia's
// data classification policy (README §17.3, ADR-021 §3.3).
type DefaultScrubber struct{}

var (
	// Pure RE2 patterns (guaranteed linear time, no catastrophic backtracking).
	reAuthScheme = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reVigiaKey   = regexp.MustCompile(`\bvg_(?:ing|cli)_[A-Za-z0-9_-]{8,}\b`)
	reCardDigits = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)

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
		"cvv",
		"cvc",
		"pin",
		"ssn",
		"nif",
		"passport",
		"passaporte",
		"bilhete",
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
			lower := strings.ToLower(strings.TrimSpace(k))
			if _, blocked := sensitiveHeaders[lower]; blocked || isSensitiveKey(lower) {
				clean[k] = redactedPlaceholder
			} else {
				clean[k] = scrubText(v)
			}
		}
		req.Headers = clean
	}
}

func sanitizeURLString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return scrubText(raw)
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = sanitizeQueryString(u.RawQuery)
	}
	return u.String()
}

func sanitizeQueryString(raw string) string {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return redactedPlaceholder
	}
	for k, vs := range vals {
		if isSensitiveKey(k) {
			vals[k] = []string{redactedPlaceholder}
			continue
		}
		for i, v := range vs {
			vs[i] = scrubText(v)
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
		if isSensitiveKey(k) {
			out[k] = redactedPlaceholder
			continue
		}
		out[k] = scrubAny(v, depth+1)
	}
	return out
}

func scrubAny(v any, depth int) any {
	if depth >= maxScrubDepth {
		return redactedPlaceholder
	}
	switch val := v.(type) {
	case string:
		return scrubText(val)
	case map[string]any:
		return scrubMap(val, depth)
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, s := range val {
			if isSensitiveKey(k) {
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
		return v
	}
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "bi" {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func scrubText(s string) string {
	if s == "" {
		return s
	}
	if len(s) > maxScrubInputBytes {
		s = s[:maxScrubInputBytes]
	}
	s = reAuthScheme.ReplaceAllString(s, "$1 "+redactedPlaceholder)
	s = reVigiaKey.ReplaceAllString(s, redactedPlaceholder)
	s = reCardDigits.ReplaceAllStringFunc(s, func(match string) string {
		if passesLuhn(match) {
			return redactedPlaceholder
		}
		return match
	})
	return s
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
