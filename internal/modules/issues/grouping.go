package issues

import (
	"crypto/sha256"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"time"
)

// GroupingVersionV1 is the deterministic fingerprinting algorithm version
// specified in ADR-017 §3.9. Stored in issues.grouping_version.
const (
	GroupingVersionV1      = "v1"
	maxGroupingExceptions  = 5
	maxGroupingFrames      = 50
	maxTitleLen            = 200
	maxCulpritLen          = 200
	maxCustomFingerprint   = 10
	maxCustomFingerprintCh = 256
)

// RE2-only normalization regexes (anti-ReDoS, ADR-017 §3.9, TASKS 2.3).
var (
	reBuildHash     = regexp.MustCompile(`([._-])[0-9a-fA-F]{8,}(\.[a-zA-Z0-9]+)$`)
	reVersionSeg    = regexp.MustCompile(`/(?:v\d+(?:\.\d+)*|\d+\.\d+(?:\.\d+)*)/`)
	reHexAddr       = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	reLambdaSuffix  = regexp.MustCompile(`(?:\$|\.)(?:func|lambda|closure|anon)\d+`)
	reUUID          = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reLongHex       = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	reEmail         = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reIPv4          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reURLQuery      = regexp.MustCompile(`(https?://[^\s?#]+)\?[^\s#]*`)
	reIntegerNumber = regexp.MustCompile(`\b\d+\b`)
)

// GroupingResult holds the deterministic v1 fingerprint and extracted metadata
// from a normalized Sentry event payload (ADR-017 §3.9).
type GroupingResult struct {
	Fingerprint     [32]byte
	GroupingVersion string
	Title           string
	Culprit         string
	Level           string
	Platform        string
	Release         string
	Tags            map[string]string
	HasUser         bool
	OccurredAt      time.Time
}

type rawFrame struct {
	Filename string `json:"filename"`
	AbsPath  string `json:"abs_path"`
	Module   string `json:"module"`
	Function string `json:"function"`
	InApp    *bool  `json:"in_app"`
}

type rawStacktrace struct {
	Frames []rawFrame `json:"frames"`
}

type rawException struct {
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Stacktrace *rawStacktrace `json:"stacktrace"`
}

type rawEventForGrouping struct {
	Timestamp   string         `json:"timestamp"`
	Level       string         `json:"level"`
	Platform    string         `json:"platform"`
	Release     string         `json:"release"`
	Message     string         `json:"message"`
	Culprit     string         `json:"culprit"`
	Fingerprint []string       `json:"fingerprint"`
	Tags        map[string]any `json:"tags"`
	User        map[string]any `json:"user"`
	LogEntry    *struct {
		Message   string `json:"message"`
		Formatted string `json:"formatted"`
	} `json:"logentry"`
	Exception *struct {
		Values []rawException `json:"values"`
	} `json:"exception"`
	Stacktrace *rawStacktrace `json:"stacktrace"`
	Threads    *struct {
		Values []struct {
			Stacktrace *rawStacktrace `json:"stacktrace"`
		} `json:"values"`
	} `json:"threads"`
}

// ComputeGrouping computes the deterministic v1 fingerprint, title, culprit,
// level, release, tags, and occurred_at from a normalized event JSON payload
// (ADR-017 §3.9).
func ComputeGrouping(payload []byte, fallbackTime time.Time) GroupingResult {
	var ev rawEventForGrouping
	_ = json.Unmarshal(payload, &ev)

	occurredAt := fallbackTime.UTC()
	if ev.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
			occurredAt = t.UTC()
		}
	}

	level := normalizeIssueLevel(ev.Level)
	tags := extractTagsMap(ev.Tags)
	hasUser := len(ev.User) > 0

	defaultParts, title, culprit := computeDefaultComponents(&ev)

	var finalParts []string
	if len(ev.Fingerprint) > 0 {
		limit := len(ev.Fingerprint)
		if limit > maxCustomFingerprint {
			limit = maxCustomFingerprint
		}
		for _, fp := range ev.Fingerprint[:limit] {
			fp = strings.TrimSpace(fp)
			if fp == "" {
				continue
			}
			if len(fp) > maxCustomFingerprintCh {
				fp = fp[:maxCustomFingerprintCh]
			}
			if fp == "{{ default }}" {
				finalParts = append(finalParts, defaultParts...)
			} else {
				finalParts = append(finalParts, fp)
			}
		}
	}
	if len(finalParts) == 0 {
		finalParts = defaultParts
	}

	// SHA-256("v1\x00" + components separated by "\x00") per ADR-017 §3.9.
	h := sha256.New()
	_, _ = h.Write([]byte(GroupingVersionV1))
	for _, p := range finalParts {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(p))
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))

	if culprit == "" {
		culprit = strings.TrimSpace(ev.Culprit)
	}
	if len(culprit) > maxCulpritLen {
		culprit = culprit[:maxCulpritLen]
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Untitled Error"
	}
	if len(title) > maxTitleLen {
		title = title[:maxTitleLen]
	}

	return GroupingResult{
		Fingerprint:     sum,
		GroupingVersion: GroupingVersionV1,
		Title:           title,
		Culprit:         culprit,
		Level:           level,
		Platform:        strings.TrimSpace(ev.Platform),
		Release:         strings.TrimSpace(ev.Release),
		Tags:            tags,
		HasUser:         hasUser,
		OccurredAt:      occurredAt,
	}
}

func computeDefaultComponents(ev *rawEventForGrouping) (parts []string, title string, culprit string) {
	// Case 1: Exceptions present (ADR-017 §3.9).
	if ev.Exception != nil && len(ev.Exception.Values) > 0 {
		vals := ev.Exception.Values
		if len(vals) > maxGroupingExceptions {
			vals = vals[len(vals)-maxGroupingExceptions:]
		}
		for _, exc := range vals {
			excType := strings.TrimSpace(exc.Type)
			if excType == "" {
				excType = "Error"
			}
			parts = append(parts, "exc:"+excType)
			if exc.Stacktrace != nil && len(exc.Stacktrace.Frames) > 0 {
				frameParts, frameCulprit := extractFrameComponents(exc.Stacktrace.Frames)
				parts = append(parts, frameParts...)
				if frameCulprit != "" {
					culprit = frameCulprit
				}
			} else {
				// Exception without frames: type + normalized value.
				parts = append(parts, "val:"+NormalizeMessage(exc.Value))
			}
		}
		// Title from innermost (last) exception: "<type>: <value>".
		last := vals[len(vals)-1]
		tType := strings.TrimSpace(last.Type)
		tVal := strings.TrimSpace(last.Value)
		switch {
		case tType != "" && tVal != "":
			title = tType + ": " + tVal
		case tType != "":
			title = tType
		default:
			title = tVal
		}
		return parts, title, culprit
	}

	// Case 2: No exception, but stacktrace present (top-level or threads).
	var trace *rawStacktrace
	if ev.Stacktrace != nil && len(ev.Stacktrace.Frames) > 0 {
		trace = ev.Stacktrace
	} else if ev.Threads != nil {
		for _, th := range ev.Threads.Values {
			if th.Stacktrace != nil && len(th.Stacktrace.Frames) > 0 {
				trace = th.Stacktrace
				break
			}
		}
	}
	if trace != nil {
		frameParts, frameCulprit := extractFrameComponents(trace.Frames)
		parts = append(parts, frameParts...)
		culprit = frameCulprit
		msg := rawEventMessage(ev)
		if msg != "" {
			title = msg
		} else if culprit != "" {
			title = culprit
		}
		return parts, title, culprit
	}

	// Case 3: Message only (logentry.message template preferred over formatted/message).
	msg := rawEventMessage(ev)
	normMsg := NormalizeMessage(msg)
	parts = append(parts, "msg:"+normMsg)
	if msg != "" {
		title = msg
	} else {
		title = normMsg
	}
	return parts, title, ""
}

func extractFrameComponents(frames []rawFrame) (parts []string, culprit string) {
	// Prefer in_app frames; fall back to all frames if none are marked in_app.
	selected := make([]rawFrame, 0, len(frames))
	for _, f := range frames {
		if f.InApp != nil && *f.InApp {
			selected = append(selected, f)
		}
	}
	if len(selected) == 0 {
		selected = frames
	}
	// Keep at most the 50 innermost frames (Sentry orders outermost -> innermost).
	if len(selected) > maxGroupingFrames {
		selected = selected[len(selected)-maxGroupingFrames:]
	}

	for _, f := range selected {
		loc := strings.TrimSpace(f.Module)
		if loc == "" {
			loc = NormalizeFilename(f.Filename)
		}
		if loc == "" {
			loc = NormalizeFilename(f.AbsPath)
		}
		fn := NormalizeFunction(f.Function)
		// Never include line or column numbers (ADR-017 §3.9).
		parts = append(parts, "frame:"+loc+":"+fn)
		if loc != "" || fn != "" {
			if loc != "" && fn != "" {
				culprit = loc + " in " + fn
			} else if loc != "" {
				culprit = loc
			} else {
				culprit = fn
			}
		}
	}
	return parts, culprit
}

// NormalizeFilename strips absolute paths, URL query strings, version segments,
// and JS/bundler build hashes (e.g. app.a1b2c3d4.js -> app.js) per ADR-017 §3.9.
func NormalizeFilename(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip query string and fragment.
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	// Normalize Windows backslashes.
	s = strings.ReplaceAll(s, "\\", "/")
	// Strip scheme+host if URL.
	if idx := strings.Index(s, "://"); idx >= 0 {
		rest := s[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			s = rest[slash:]
		} else {
			s = rest
		}
	}
	// Strip version path segments.
	s = reVersionSeg.ReplaceAllString(s, "/")
	// Keep only the last 2 path segments (drop machine-specific absolute prefixes).
	s = strings.TrimPrefix(s, "/")
	segs := strings.Split(s, "/")
	if len(segs) > 2 {
		segs = segs[len(segs)-2:]
	}
	base := path.Clean(strings.Join(segs, "/"))
	// Strip build hash in filename (e.g., main.9f8e7d6c.bundle.js -> main.js or chunk-deadbeef.js -> chunk.js).
	for {
		next := reBuildHash.ReplaceAllString(base, "$2")
		if next == base {
			break
		}
		base = next
	}
	return base
}

// NormalizeFunction strips memory addresses (0x...) and generated numeric lambda/closure suffixes.
func NormalizeFunction(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = reHexAddr.ReplaceAllString(s, "<addr>")
	s = reLambdaSuffix.ReplaceAllString(s, ".<lambda>")
	return s
}

// NormalizeMessage replaces dynamic tokens (UUIDs, hex >= 8, emails, IPs, URL
// query strings, numbers) with stable placeholders (ADR-017 §3.9).
func NormalizeMessage(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) > 4096 {
		s = s[:4096]
	}
	s = reURLQuery.ReplaceAllString(s, "$1?<query>")
	s = reEmail.ReplaceAllString(s, "<email>")
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reIPv4.ReplaceAllString(s, "<ip>")
	s = reLongHex.ReplaceAllString(s, "<hex>")
	s = reIntegerNumber.ReplaceAllString(s, "<num>")
	return s
}

func rawEventMessage(ev *rawEventForGrouping) string {
	if ev.LogEntry != nil {
		if m := strings.TrimSpace(ev.LogEntry.Message); m != "" {
			return m
		}
		if f := strings.TrimSpace(ev.LogEntry.Formatted); f != "" {
			return f
		}
	}
	return strings.TrimSpace(ev.Message)
}

func normalizeIssueLevel(lvl string) string {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "fatal", "error", "warning", "info", "debug":
		return strings.ToLower(strings.TrimSpace(lvl))
	default:
		return "error"
	}
}

func extractTagsMap(raw map[string]any) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
