package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/metrics"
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
	if err := metrics.CheckJSONDepth(body, MaxJSONDepth); err != nil {
		return PullResult{}, "JSON_INVALID", err
	}

	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return PullResult{}, "JSON_INVALID", err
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

	res := PullResult{
		Items:          make([]map[string]any, 0, len(rawItems)),
		NextCursor:     curCursor,
		NextTiebreaker: curTiebreaker,
	}

	for i, item := range rawItems {
		if len(res.Items) >= MaxDBRowLimit {
			break
		}
		mapped := make(map[string]any, len(parsedMap)+2)
		for target, p := range parsedMap {
			val := p.ExtractOne(item)
			if val != nil {
				mapped[target] = scrubField(target, val)
			}
		}

		cVal := fmt.Sprintf("%d", i)
		if cursorPath != nil {
			if v := cursorPath.ExtractOne(item); v != nil {
				cVal = fmt.Sprint(v)
			}
		}
		tVal := fmt.Sprintf("%d", i)
		if tiePath != nil {
			if v := tiePath.ExtractOne(item); v != nil {
				tVal = fmt.Sprint(v)
			}
		}

		mapped["event_id"] = DeterministicEventID(collectorID, cVal, tVal)
		res.Items = append(res.Items, mapped)

		if cursorPath != nil && cVal != "" {
			if !res.HasNewCursor || compareCursorPair(cVal, tVal, res.NextCursor, res.NextTiebreaker) > 0 {
				res.NextCursor = cVal
				res.NextTiebreaker = tVal
				res.HasNewCursor = true
			}
		}
	}

	if cfg.CursorIsTemporal && res.NextCursor != "" {
		if ts, err := time.Parse(time.RFC3339, res.NextCursor); err == nil {
			lag := time.Since(ts).Seconds()
			if lag > 0 {
				res.CursorLagSeconds = lag
			}
		}
	}
	return res, "", nil
}

func compareCursorPair(c1, t1, c2, t2 string) int {
	if c1 != c2 {
		if c1 < c2 {
			return -1
		}
		return 1
	}
	if t1 != t2 {
		if t1 < t2 {
			return -1
		}
		return 1
	}
	return 0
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
