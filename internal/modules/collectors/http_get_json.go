package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/metrics"
	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

var forbiddenHeaderPrefixes = []string{
	"x-forwarded-",
	"metadata",
	"x-aws-",
	"x-google-",
}

var forbiddenExactHeaders = map[string]struct{}{
	"host":                {},
	"cookie":              {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"forwarded":           {},
}

// ValidateHTTPHeader checks that a customer-configured header name/value
// satisfies the ADR-012 §3.3 allowlist/denylist and contains no CR/LF.
func ValidateHTTPHeader(name, value string) error {
	n := strings.TrimSpace(name)
	if n == "" || len(n) > 64 || strings.ContainsAny(n, "\r\n\x00:") {
		return fmt.Errorf("%w: invalid header name %q", ErrInvalidInput, name)
	}
	if len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%w: invalid header value for %q", ErrInvalidInput, name)
	}
	lower := strings.ToLower(n)
	if _, banned := forbiddenExactHeaders[lower]; banned {
		return fmt.Errorf("%w: header %q is forbidden", ErrInvalidInput, name)
	}
	for _, pfx := range forbiddenHeaderPrefixes {
		if strings.HasPrefix(lower, pfx) {
			return fmt.Errorf("%w: header %q is forbidden", ErrInvalidInput, name)
		}
	}
	// ADR-012 §3.3 allowlist: Accept, Authorization, X-API-Key, and custom X-* headers.
	if lower != "accept" && lower != "authorization" && lower != "x-api-key" && !strings.HasPrefix(lower, "x-") {
		return fmt.Errorf("%w: header %q is not in allowlist (Accept, Authorization, X-API-Key, X-*)", ErrInvalidInput, name)
	}
	return nil
}

// ValidateHTTPGetJSONConfig validates URL, headers, redirect/HTTPS policy, and
// safe JSONPath mappings per ADR-012 §3.3.
func ValidateHTTPGetJSONConfig(cfg HTTPGetJSONConfig, hasCreds, requireHTTPS bool) error {
	if strings.TrimSpace(cfg.URL) == "" {
		return fmt.Errorf("%w: url is required", ErrInvalidInput)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid target url", ErrInvalidInput)
	}
	// ADR-012 §3.3: HTTPS mandatory whenever credentials are present; no redirects with credentials.
	if (hasCreds || requireHTTPS) && u.Scheme != "https" {
		return fmt.Errorf("%w: https is required when credentials are configured", ErrInvalidInput)
	}
	if hasCreds && cfg.AllowRedirects {
		return fmt.Errorf("%w: redirects are forbidden when credentials are configured", ErrInvalidInput)
	}
	if len(cfg.Headers) > 16 {
		return fmt.Errorf("%w: too many headers (max 16)", ErrInvalidInput)
	}
	for k, v := range cfg.Headers {
		if err := ValidateHTTPHeader(k, v); err != nil {
			return err
		}
		// The configuration is stored as it is and every member can read it.
		if redaction.IsSensitiveKey(k) {
			return fmt.Errorf("%w: header %q carries a secret: send it in credentials", ErrInvalidInput, k)
		}
	}
	for k := range u.Query() {
		if redaction.IsSensitiveKey(k) {
			return fmt.Errorf("%w: the parameter %q of the url carries a secret: send it in credentials", ErrInvalidInput, k)
		}
	}
	if cfg.ItemsPath != "" {
		if _, err := ParseSafeJSONPath(cfg.ItemsPath); err != nil {
			return err
		}
	}
	if cfg.CursorField != "" {
		if _, err := ParseSafeJSONPath(cfg.CursorField); err != nil {
			return err
		}
	}
	if cfg.TiebreakerField != "" {
		if _, err := ParseSafeJSONPath(cfg.TiebreakerField); err != nil {
			return err
		}
	}
	if cfg.CursorField == "" && cfg.TiebreakerField == "" {
		return fmt.Errorf("%w: cursor_field or tiebreaker_field is required to identify each item", ErrInvalidInput)
	}
	if len(cfg.Mapping) == 0 || len(cfg.Mapping) > MaxMappingFields {
		return fmt.Errorf("%w: mapping must define 1..%d fields", ErrInvalidInput, MaxMappingFields)
	}
	for target, pathExpr := range cfg.Mapping {
		if strings.TrimSpace(target) == "" || len(target) > 64 {
			return fmt.Errorf("%w: invalid mapping target %q", ErrInvalidInput, target)
		}
		if _, err := ParseSafeJSONPath(pathExpr); err != nil {
			return err
		}
	}
	return nil
}

// PullHTTPGetJSON executes one `http_get_json` pull strictly through `ssrfClient`,
// enforcing <= 5 MiB body, JSON depth <= 16, safe JSONPath extraction,
// 60s temporal overlap, redaction, and deterministic event IDs (ADR-012 §3.3 & §3.5).
func PullHTTPGetJSON(
	ctx context.Context,
	ssrfClient *ssrf.Client,
	collectorID string,
	cfg HTTPGetJSONConfig,
	creds *CredentialsPayload,
	curCursor, curTiebreaker string,
) (PullResult, string, error) {
	if ssrfClient == nil {
		return PullResult{}, "INTERNAL_ERROR", errors.New("collectors: ssrf client is required")
	}

	targetURL := cfg.URL
	if cfg.CursorQueryParam != "" && curCursor != "" {
		effectiveCursor := curCursor
		if cfg.CursorIsTemporal {
			if ts, err := time.Parse(time.RFC3339, curCursor); err == nil {
				effectiveCursor = ts.Add(-TemporalCursorOverlap).UTC().Format(time.RFC3339)
			}
		}
		u, err := url.Parse(targetURL)
		if err != nil {
			return PullResult{}, "HTTP_ERROR", err
		}
		q := u.Query()
		q.Set(cfg.CursorQueryParam, effectiveCursor)
		u.RawQuery = q.Encode()
		targetURL = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return PullResult{}, "HTTP_ERROR", err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range cfg.Headers {
		if ValidateHTTPHeader(k, v) == nil {
			req.Header.Set(k, v)
		}
	}
	if creds != nil && strings.TrimSpace(creds.AuthHeader) != "" {
		hdr := strings.TrimSpace(creds.HeaderName)
		if hdr == "" {
			hdr = "Authorization"
		}
		if ValidateHTTPHeader(hdr, creds.AuthHeader) == nil {
			req.Header.Set(hdr, creds.AuthHeader)
		}
	}

	resp, err := ssrfClient.Do(req)
	if err != nil {
		return PullResult{}, classifySSRFCode(err), err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return PullResult{}, "HTTP_ERROR", fmt.Errorf("collector http status %d", resp.StatusCode)
	}

	body, err := ssrf.ReadBody(resp, MaxHTTPResponseBytes)
	if err != nil {
		if ssrf.IsCode(err, ssrf.CodeTooLarge) {
			return PullResult{}, "TOO_LARGE", err
		}
		return PullResult{}, classifySSRFCode(err), err
	}
	// Five MiB of small values take more than a hundred once decoded, and every
	// organization shares the memory of the fetcher.
	if tooManyValues(body) {
		return PullResult{}, "TOO_LARGE", errors.New("collectors: the JSON document has too many values")
	}
	if err := metrics.CheckJSONDepth(body, MaxJSONDepth); err != nil {
		return PullResult{}, "JSON_INVALID", err
	}

	// UseNumber keeps large identifiers exact: 12345678901234567 is not 1.2e16.
	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return PullResult{}, "JSON_INVALID", err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return PullResult{}, "JSON_INVALID", errors.New("collectors: data after the JSON document")
	}

	var rawItems []any
	if cfg.ItemsPath != "" {
		p, err := ParseSafeJSONPath(cfg.ItemsPath)
		if err != nil {
			return PullResult{}, "JSON_INVALID", err
		}
		rawItems = p.Extract(root)
	} else if arr, ok := root.([]any); ok {
		rawItems = arr
	} else {
		rawItems = []any{root}
	}

	parsedMap := make(map[string]SafeJSONPath, len(cfg.Mapping))
	for target, expr := range cfg.Mapping {
		p, err := ParseSafeJSONPath(expr)
		if err != nil {
			return PullResult{}, "JSON_INVALID", err
		}
		parsedMap[target] = p
	}
	var cursorPath, tiePath *SafeJSONPath
	if cfg.CursorField != "" {
		p, _ := ParseSafeJSONPath(cfg.CursorField)
		cursorPath = &p
	}
	if cfg.TiebreakerField != "" {
		p, _ := ParseSafeJSONPath(cfg.TiebreakerField)
		tiePath = &p
	}

	res := PullResult{Items: []map[string]any{}, NextCursor: curCursor, NextTiebreaker: curTiebreaker}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		return PullResult{}, "INTERNAL_ERROR", err
	}
	source := sourceKey(KindHTTPGetJSON, rawCfg)

	type pulled struct {
		item               map[string]any
		cursor, tiebreaker string
	}
	var fresh, overlapped []pulled
	seen := make(map[string]struct{}, len(rawItems))
	for _, raw := range rawItems {
		p := pulled{item: make(map[string]any, len(parsedMap)+2)}
		for target, path := range parsedMap {
			if val := path.ExtractOne(raw); val != nil {
				p.item[target] = scrubField(target, val)
			}
		}
		// Every configured part of the identity must be present, and no two
		// items of a page may share it: the position in the page is not one.
		identified := true
		var cursorVal any
		if cursorPath != nil {
			cursorVal = cursorPath.ExtractOne(raw)
			p.cursor = cursorText(cursorVal)
			identified = p.cursor != ""
		}
		if tiePath != nil {
			p.tiebreaker = cursorText(tiePath.ExtractOne(raw))
			identified = identified && p.tiebreaker != ""
		}
		id := DeterministicEventID(collectorID, source, p.cursor, p.tiebreaker)
		if _, repeated := seen[id]; !identified || repeated || !setOccurredAt(p.item, cursorVal) {
			res.Rejected++
			continue
		}
		seen[id] = struct{}{}
		p.item["event_id"] = id
		switch {
		case cursorPath == nil || curCursor == "" || compareCursorPair(p.cursor, p.tiebreaker, curCursor, curTiebreaker) > 0:
			fresh = append(fresh, p)
		case cfg.CursorIsTemporal && insideOverlap(p.cursor, curCursor):
			overlapped = append(overlapped, p)
		}
	}
	if len(rawItems) > 0 && res.Rejected == len(rawItems) {
		return PullResult{}, "ITEMS_REJECTED", errors.New("collectors: no item has a stable identity and a valid date")
	}

	// Oldest first, so that what does not fit in this run comes in the next.
	if cursorPath != nil {
		slices.SortStableFunc(fresh, func(a, b pulled) int {
			return compareCursorPair(a.cursor, a.tiebreaker, b.cursor, b.tiebreaker)
		})
	}
	if len(fresh) > MaxDBRowLimit {
		fresh, res.Truncated = fresh[:MaxDBRowLimit], true
	}
	if len(overlapped) > MaxDBRowLimit {
		overlapped, res.Truncated = overlapped[:MaxDBRowLimit], true
	}
	res.Items = make([]map[string]any, 0, len(fresh)+len(overlapped))
	for _, p := range fresh {
		res.Items = append(res.Items, p.item)
		if at, isDate := parseTime(p.cursor); cursorPath != nil && (!isDate || time.Until(at) <= maxCursorFuture) {
			res.NextCursor, res.NextTiebreaker, res.HasNewCursor = p.cursor, p.tiebreaker, true
		}
	}
	for _, p := range overlapped {
		res.Items = append(res.Items, p.item)
	}

	if cfg.CursorIsTemporal {
		if at, isDate := parseTime(res.NextCursor); isDate {
			res.CursorLagSeconds = max(0, time.Since(at).Seconds())
		}
	}
	return res, "", nil
}

// tooManyValues counts what separates or opens values, also inside strings,
// without decoding anything.
func tooManyValues(body []byte) bool {
	n := 0
	for _, c := range body {
		if c == ',' || c == '[' || c == '{' {
			n++
		}
	}
	return n > maxJSONValues
}

// insideOverlap tells whether an item up to the cursor is recent enough to
// have been published late (ADR-012 §3.5).
func insideOverlap(value, cursor string) bool {
	at, ok := parseTime(value)
	last, okLast := parseTime(cursor)
	return ok && okLast && !at.Before(last.Add(-TemporalCursorOverlap))
}

func classifySSRFCode(err error) string {
	var se *ssrf.Error
	if errors.As(err, &se) {
		return se.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "TIMEOUT"
	}
	return "HTTP_ERROR"
}
