// Package redaction implements server-side PII and credential scrubbing for
// ingested error events before they enter the durable job queue (README §2.3,
// §11.4, §17.3; ADR-017 §3.9; TASKS 2.0, 2.2, 2.3).
//
// All regular expressions use Go's RE2 engine (linear-time, anti-ReDoS) with
// an explicit per-string length cap.
package redaction

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

const (
	// FilteredValue replaces redacted values deterministically.
	FilteredValue = "[Filtered]"

	// MaxInputBytes caps any single string scanned by regexes (anti-ReDoS / DoS).
	MaxInputBytes = 64 << 10 // 64 KiB

	// maxURLScrubDepth bounds nested URL scrubbing (e.g. an encoded DSN inside a
	// query parameter like ?next=postgres%3A%2F%2F...) so recursion is strictly
	// finite and can never stack-overflow (CTO #88, #93).
	maxURLScrubDepth = 2
)

// Options controls project-level opt-in privacy overrides (ADR-017 §3.9).
type Options struct {
	AllowRequestBody bool
	AllowUserIP      bool
}

var sensitiveKeySubstrings = []string{
	"password",
	"passwd",
	"passphrase",
	"palavra_passe",
	"palavrapasse",
	"secret",
	"api_key",
	"apikey",
	"token",
	"access_token",
	"auth",
	"authorization",
	"credential",
	"cookie",
	"session",
	"private_key",
	"privatekey",
	"mysql_pwd",
}

var sensitiveKeyWords = map[string]struct{}{
	"pin":   {},
	"nif":   {},
	"bi":    {},
	"cvv":   {},
	"cvc":   {},
	"ssn":   {},
	"pwd":   {},
	"senha": {}, // not inside "desenhar"
}

var sensitiveHeaderKeys = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"apikey":              {},
	"x-api-key":           {},
	"x-vigia-key":         {},
	"x-sentry-auth":       {},
	"x-csrf-token":        {},
}

var (
	// Credit card candidate: 13-19 digits with optional spaces or hyphens between
	// them. It must not take the space after the last digit: the key=value
	// pattern needs it to recognise a password that comes next.
	ccCandidateRe = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	// Bearer / Basic auth headers embedded in free text.
	bearerRe = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}\b`)
	// Vigia secret keys (vg_ing_ / vg_cli_).
	vigiaKeyRe = regexp.MustCompile(`\bvg_(?:ing|cli)_[0-9a-f]{12}_[0-9a-f]{64}\b`)
	// Angolan BI (9 digits + 2 uppercase letters + 3 digits) and US SSN (XXX-XX-XXXX).
	docIDRe = regexp.MustCompile(`\b(?:\d{9}[A-Z]{2}\d{3}|\d{3}-\d{2}-\d{4})\b`)
	// Inline URL with embedded credentials (e.g. postgres://user:pass@host/db,
	// redis://:pass@host, postgres://user:ab/cd@db:5432/x, postgres://user:p?ss@db:5432/x).
	// Requires ':' before any '/', '?' or '#' so normal paths with '@handle' or
	// '?email=a@b.com' without a port are never matched (CTO #93, #95).
	urlCredsRe = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>@/?#]*:[^\s"'<>@\s]+@[^\s"'<>]+`)
	// Inline URL with query string inside free text.
	urlQueryRe = regexp.MustCompile(`https?://[^\s"'<>]+\?[^\s"'<>]+`)
	// Free-text key=value credentials including prefixed env/config keys
	// (e.g. password=..., DB_PASSWORD=..., POSTGRES_PASSWORD=..., APP_SECRET=...,
	// passwd="...", pwd=..., ?token=..., secret=..., api_key=...) (CTO #85, #89).
	inlineKVRe = regexp.MustCompile(`(?i)((?:^|[\s?&;,('"])(?:[A-Za-z0-9_.-]*[_.-])?(?:password|passwd|passphrase|senha|pwd|secret|api[_-]?key|token|access_token|refresh_token|client_secret|private[_-]?key)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s&;,)'"]+)`)
	// The same inside JSON written as text, such as a logged request body.
	jsonKVRe = regexp.MustCompile(`(?i)("[A-Za-z0-9_.-]*(?:password|passwd|passphrase|\bsenha\b|secret|api[_-]?key|token|private[_-]?key)[A-Za-z0-9_.-]*"\s*:\s*)"(?:[^"\\]|\\.)*"`)
)

// IsSensitiveKey reports whether a map/object key or query parameter name
// matches the mandatory scrubbing list (TASKS 2.3, CTO #83, CTO #85).
// Short tokens (pin, nif, bi, cvv, cvc, ssn, pwd) match whole words only so
// benign keys like shipping_id, mapping, manifest and significant are preserved.
func IsSensitiveKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	lk := strings.ReplaceAll(strings.ToLower(trimmed), "-", "_") // api-key, private-key
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lk, sub) {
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

// splitKeyWords splits a key into lowercase words on non-alphanumeric separators
// and camelCase boundaries (e.g. "userPin" -> ["user", "pin"], "companyNIF" -> ["company", "nif"]).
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

// ScrubString redacts credit cards (Luhn-validated), Bearer/Basic credentials,
// Vigia secret keys, document patterns, URL credentials/queries, and inline
// key=value secrets in free text (CTO #85, #88, #89, #93).
func ScrubString(s string) string {
	return scrubStringDepth(s, 0)
}

func scrubStringDepth(s string, depth int) string {
	if s == "" {
		return s
	}
	truncatedSuffix := ""
	if len(s) > MaxInputBytes {
		s = s[:MaxInputBytes]
		truncatedSuffix = "…"
	}

	if depth < maxURLScrubDepth {
		s = urlCredsRe.ReplaceAllStringFunc(s, func(m string) string {
			return scrubURLDepth(m, depth)
		})
		s = urlQueryRe.ReplaceAllStringFunc(s, func(m string) string {
			return scrubURLDepth(m, depth)
		})
	}
	return scrubNonURL(s) + truncatedSuffix
}

// scrubNonURL applies all non-URL patterns with zero recursion (CTO #88).
func scrubNonURL(s string) string {
	if s == "" {
		return s
	}
	s = vigiaKeyRe.ReplaceAllString(s, FilteredValue)
	s = bearerRe.ReplaceAllString(s, FilteredValue)
	s = docIDRe.ReplaceAllString(s, FilteredValue)
	s = ccCandidateRe.ReplaceAllStringFunc(s, func(match string) string {
		if passesLuhn(match) {
			return FilteredValue
		}
		return match
	})
	s = inlineKVRe.ReplaceAllString(s, "${1}"+FilteredValue)
	s = jsonKVRe.ReplaceAllString(s, `${1}"`+FilteredValue+`"`)
	return s
}

// ScrubURL redacts sensitive query parameters and embedded userinfo in rawURL.
// Benign '@' characters in paths (e.g. https://app.ao/@joao/posts) or query
// parameters (e.g. ?email=a@b.com) are preserved, while malformed URLs with
// credentials (e.g. '#' or '/' inside passwords) redact only the authority
// userinfo with bounded depth (CTO #88, #89, #93).
func ScrubURL(rawURL string) string {
	return scrubURLDepth(rawURL, 0)
}

func scrubURLDepth(rawURL string, depth int) string {
	_, _, hasCreds := findCredentialAuthority(rawURL)

	u, err := url.Parse(rawURL)
	if err != nil || (hasCreds && u.User == nil) {
		return scrubInvalidURLDepth(rawURL, depth)
	}
	if u.User != nil {
		u.User = url.User(FilteredValue)
	}
	if u.RawQuery != "" {
		u.RawQuery = scrubQueryStringDepth(u.RawQuery, depth)
	}
	return u.String()
}

// findCredentialAuthority reports whether rawURL contains an '@' that belongs
// to authority userinfo (between "://" and the host), rather than a path handle
// (/@joao, /@scope/pkg) or a query parameter (?email=a@b.com), including when
// the password itself contains '/', '?' or '#' (CTO #93, #95).
func findCredentialAuthority(rawURL string) (schemeEnd, atIdx int, ok bool) {
	schemeIdx := strings.Index(rawURL, "://")
	if schemeIdx < 0 {
		return 0, 0, false
	}
	scheme := strings.ToLower(rawURL[:schemeIdx])
	schemeEnd = schemeIdx + 3
	rest := rawURL[schemeEnd:]

	firstAt := strings.IndexByte(rest, '@')
	if firstAt < 0 {
		return 0, 0, false
	}

	delimIdx := strings.IndexAny(rest, "/?#")
	if delimIdx < 0 || firstAt < delimIdx {
		// '@' appears before any '/', '?' or '#' -> genuine authority userinfo.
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

	// A delimiter ('/', '?', '#') precedes the first '@'. Only treat as
	// credentials (password with '/', '?' or '#') if the leading segment before
	// that delimiter is "user:passPart" rather than a plain host, IPv6 host,
	// or http(s) "host:port" (e.g. https://app.ao:8443/x?email=a@b.com).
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

func scrubInvalidURLDepth(rawURL string, depth int) string {
	out := rawURL
	if schemeEnd, atIdx, ok := findCredentialAuthority(out); ok {
		out = out[:schemeEnd] + FilteredValue + "@" + out[atIdx+1:]
	}
	if qIdx := strings.IndexByte(out, '?'); qIdx >= 0 {
		out = out[:qIdx+1] + scrubQueryStringDepth(out[qIdx+1:], depth+1)
	}
	return scrubNonURL(out)
}

// ScrubQueryString redacts values of sensitive query parameters while preserving
// non-sensitive parameter names and values, and scrubs nested/encoded URLs
// inside parameter values up to maxURLScrubDepth (CTO #93).
func ScrubQueryString(rawQuery string) string {
	return scrubQueryStringDepth(rawQuery, 0)
}

func scrubQueryStringDepth(rawQuery string, depth int) string {
	if rawQuery == "" {
		return ""
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return scrubNonURL(rawQuery)
	}
	for k, vals := range q {
		if IsSensitiveKey(k) || strings.EqualFold(k, "sentry_key") || strings.EqualFold(k, "key") {
			for i := range vals {
				vals[i] = FilteredValue
			}
			q[k] = vals
			continue
		}
		for i, v := range vals {
			if depth < maxURLScrubDepth {
				vals[i] = scrubStringDepth(v, depth+1)
			} else {
				vals[i] = scrubNonURL(v)
			}
		}
		q[k] = vals
	}
	return q.Encode()
}

// ScrubHeaders redacts Authorization, Cookie, Set-Cookie, API key headers, and
// any header whose name matches IsSensitiveKey.
func ScrubHeaders(headers map[string]string) map[string]string {
	if headers == nil {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if _, blocked := sensitiveHeaderKeys[lk]; blocked || IsSensitiveKey(lk) {
			out[k] = FilteredValue
			continue
		}
		out[k] = ScrubString(v)
	}
	return out
}

// ScrubIP returns rawIP unchanged when allowUserIP is true; otherwise truncates
// IPv4 to /24 and IPv6 to /48 (ADR-017 §3.9). Invalid IPs return "".
func ScrubIP(rawIP string, allowUserIP bool) string {
	rawIP = strings.TrimSpace(rawIP)
	if rawIP == "" {
		return ""
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if allowUserIP {
		return addr.String()
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// ScrubValue recursively scrubs arbitrary JSON-like structures (maps, slices,
// strings) respecting sensitive keys and maximum recursion depth.
func ScrubValue(v any, depth int) any {
	if depth > 32 {
		return FilteredValue
	}
	switch x := v.(type) {
	case string:
		return ScrubString(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if IsSensitiveKey(k) {
				out[k] = FilteredValue
				continue
			}
			out[k] = ScrubValue(val, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = ScrubValue(item, depth+1)
		}
		return out
	default:
		return v
	}
}

// ScrubEventMap applies full server-side privacy scrubbing to a normalized
// Sentry-compatible event map before enqueuing (ADR-017 §3.9).
func ScrubEventMap(ev map[string]any, opts Options) map[string]any {
	if ev == nil {
		return nil
	}
	scrubbed, _ := ScrubValue(ev, 0).(map[string]any)
	if scrubbed == nil {
		return nil
	}

	// Handle request block: drop request.data & cookies unless opt-in; scrub headers & URL.
	if req, ok := scrubbed["request"].(map[string]any); ok {
		if !opts.AllowRequestBody {
			delete(req, "data")
			delete(req, "cookies")
		}
		if rawURL, ok := req["url"].(string); ok {
			req["url"] = ScrubURL(rawURL)
		}
		if rawQS, ok := req["query_string"].(string); ok {
			req["query_string"] = ScrubQueryString(rawQS)
		}
		if hdrs, ok := req["headers"].(map[string]any); ok {
			for k, v := range hdrs {
				lk := strings.ToLower(strings.TrimSpace(k))
				if _, blocked := sensitiveHeaderKeys[lk]; blocked || IsSensitiveKey(lk) {
					hdrs[k] = FilteredValue
				} else if sv, ok := v.(string); ok {
					hdrs[k] = ScrubString(sv)
				}
			}
		}
	}

	// Handle user.ip_address according to project privacy setting.
	if usr, ok := scrubbed["user"].(map[string]any); ok {
		if ip, ok := usr["ip_address"].(string); ok {
			usr["ip_address"] = ScrubIP(ip, opts.AllowUserIP)
		}
	}

	return scrubbed
}

// passesLuhn checks whether digits extracted from s satisfy the Luhn checksum
// and fall within standard PAN length (13-19 digits).
func passesLuhn(s string) bool {
	digits := make([]int, 0, 19)
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
