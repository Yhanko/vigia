package vigia

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"reflect"
	"runtime"
	"strings"
	"time"
)

// Level represents the severity level of a captured event.
type Level string

const (
	LevelFatal   Level = "fatal"
	LevelError   Level = "error"
	LevelWarning Level = "warning"
	LevelInfo    Level = "info"
	LevelDebug   Level = "debug"
)

const (
	maxCapturedFrames = 50
	sdkModulePrefix   = "github.com/Yhanko/vigia/sdks/go"
)

// Event is the canonical error or message payload encoded into a Vigia envelope.
type Event struct {
	EventID        string            `json:"event_id"`
	Timestamp      string            `json:"timestamp"`
	Platform       string            `json:"platform"`
	Level          Level             `json:"level"`
	Environment    string            `json:"environment,omitempty"`
	Release        string            `json:"release,omitempty"`
	ServerName     string            `json:"server_name,omitempty"`
	Message        string            `json:"message,omitempty"`
	LogEntry       *LogEntry         `json:"logentry,omitempty"`
	Exception      *ExceptionGroup   `json:"exception,omitempty"`
	Tags           map[string]string `json:"tags,omitempty"`
	Extra          map[string]any    `json:"extra,omitempty"`
	User           *User             `json:"user,omitempty"`
	Request        *RequestInfo      `json:"request,omitempty"`
	Breadcrumbs    *BreadcrumbGroup  `json:"breadcrumbs,omitempty"`
	Fingerprint    []string          `json:"fingerprint,omitempty"`
	SDK            *SDKInfo          `json:"sdk,omitempty"`
	encodedPayload []byte            // Frozen JSON bytes captured on caller goroutine (CTO #82).
}

// SDKInfo identifies the SDK producing the event.
type SDKInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// LogEntry carries a structured log/message payload matching Sentry protocol.
type LogEntry struct {
	Message   string `json:"message,omitempty"`
	Formatted string `json:"formatted,omitempty"`
}

// ExceptionGroup wraps one or more exception values in Sentry envelope shape.
type ExceptionGroup struct {
	Values []ExceptionValue `json:"values"`
}

// ExceptionValue describes a single error or recovered panic.
type ExceptionValue struct {
	Type       string      `json:"type"`
	Value      string      `json:"value"`
	Module     string      `json:"module,omitempty"`
	Mechanism  *Mechanism  `json:"mechanism,omitempty"`
	Stacktrace *Stacktrace `json:"stacktrace,omitempty"`
}

// Mechanism indicates whether the exception was handled or recovered from a panic.
type Mechanism struct {
	Type    string `json:"type"`
	Handled bool   `json:"handled"`
}

// Stacktrace holds stack frames ordered outermost-first (innermost crash site last).
type Stacktrace struct {
	Frames []Frame `json:"frames"`
}

// Frame describes one function call in a Go stack trace.
type Frame struct {
	Function string `json:"function"`
	Module   string `json:"module,omitempty"`
	Filename string `json:"filename,omitempty"`
	AbsPath  string `json:"abs_path,omitempty"`
	Lineno   int    `json:"lineno,omitempty"`
	InApp    bool   `json:"in_app"`
}

// User describes the affected end user (never include raw secrets or unnecessary PII).
type User struct {
	ID       string `json:"id,omitempty"`
	Username string `json:"username,omitempty"`
	Email    string `json:"email,omitempty"`
}

// RequestInfo holds sanitized HTTP request metadata (no body by default).
type RequestInfo struct {
	URL         string            `json:"url,omitempty"`
	Method      string            `json:"method,omitempty"`
	QueryString string            `json:"query_string,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// BreadcrumbGroup wraps a list of breadcrumbs.
type BreadcrumbGroup struct {
	Values []Breadcrumb `json:"values"`
}

// Breadcrumb records a diagnostic trail item leading up to an error.
type Breadcrumb struct {
	Timestamp string         `json:"timestamp,omitempty"`
	Category  string         `json:"category,omitempty"`
	Message   string         `json:"message,omitempty"`
	Level     Level          `json:"level,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// EventOption customizes a single captured event.
type EventOption func(*Event)

// WithTag attaches a single key/value tag to the event.
func WithTag(key, value string) EventOption {
	return func(ev *Event) {
		if key == "" {
			return
		}
		if ev.Tags == nil {
			ev.Tags = make(map[string]string)
		}
		ev.Tags[key] = value
	}
}

// WithTags merges a map of tags into the event.
func WithTags(tags map[string]string) EventOption {
	return func(ev *Event) {
		if len(tags) == 0 {
			return
		}
		if ev.Tags == nil {
			ev.Tags = make(map[string]string, len(tags))
		}
		for k, v := range tags {
			if k != "" {
				ev.Tags[k] = v
			}
		}
	}
}

// WithExtra attaches an extra diagnostic key/value pair (scrubbed locally before send).
func WithExtra(key string, value any) EventOption {
	return func(ev *Event) {
		if key == "" {
			return
		}
		if ev.Extra == nil {
			ev.Extra = make(map[string]any)
		}
		ev.Extra[key] = value
	}
}

// WithUser attaches user context to the event.
func WithUser(u User) EventOption {
	return func(ev *Event) {
		cp := u
		ev.User = &cp
	}
}

// WithFingerprint overrides Vigia's default grouping fingerprint (supports "{{ default }}").
func WithFingerprint(parts ...string) EventOption {
	return func(ev *Event) {
		if len(parts) == 0 {
			return
		}
		cp := make([]string, len(parts))
		copy(cp, parts)
		ev.Fingerprint = cp
	}
}

// WithLevel overrides the event severity level.
func WithLevel(level Level) EventOption {
	return func(ev *Event) {
		if level != "" {
			ev.Level = level
		}
	}
}

// WithBreadcrumb appends a breadcrumb to the event.
func WithBreadcrumb(b Breadcrumb) EventOption {
	return func(ev *Event) {
		if ev.Breadcrumbs == nil {
			ev.Breadcrumbs = &BreadcrumbGroup{}
		}
		ev.Breadcrumbs.Values = append(ev.Breadcrumbs.Values, b)
	}
}

// WithEventEnvironment overrides the client's default environment for one event.
func WithEventEnvironment(env string) EventOption {
	return func(ev *Event) {
		ev.Environment = env
	}
}

// WithEventRelease overrides the client's default release for one event.
func WithEventRelease(rel string) EventOption {
	return func(ev *Event) {
		ev.Release = rel
	}
}

func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand never fails on supported Go targets, fallback keeps SDK non-crashing.
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func errorTypeName(err error) string {
	if err == nil {
		return "error"
	}
	// Unwrap once to surface concrete domain types when wrapped with fmt.Errorf("%w").
	target := err
	for {
		unwrapped := errors.Unwrap(target)
		if unwrapped == nil {
			break
		}
		target = unwrapped
	}
	t := reflect.TypeOf(target)
	if t == nil {
		return "error"
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.PkgPath() != "" && t.Name() != "" {
		return t.String()
	}
	if t.Name() != "" {
		return t.Name()
	}
	return "error"
}

func captureStacktrace(skip int) *Stacktrace {
	pcs := make([]uintptr, maxCapturedFrames)
	n := runtime.Callers(skip, pcs)
	if n == 0 {
		return nil
	}
	framesIter := runtime.CallersFrames(pcs[:n])
	var raw []Frame
	for {
		f, more := framesIter.Next()
		if f.Function != "" && !isInternalSDKFrame(f.Function) && !isRuntimeFrame(f.Function) {
			mod, fn := splitGoFuncName(f.Function)
			raw = append(raw, Frame{
				Function: fn,
				Module:   mod,
				Filename: path.Base(f.File),
				AbsPath:  f.File,
				Lineno:   f.Line,
				InApp:    isAppFrame(mod),
			})
		}
		if !more {
			break
		}
	}
	if len(raw) == 0 {
		return nil
	}
	// Sentry envelope convention: outermost caller first, crash site last.
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	return &Stacktrace{Frames: raw}
}

func isInternalSDKFrame(fn string) bool {
	if strings.HasPrefix(fn, sdkModulePrefix+".") || strings.HasPrefix(fn, sdkModulePrefix+"/") {
		// Keep test frames inside sdk_test.go so SDK contract/unit tests see caller frames.
		return !strings.Contains(fn, "_test.") && !strings.HasPrefix(fn, sdkModulePrefix+"_test.")
	}
	return false
}

func isRuntimeFrame(fn string) bool {
	return strings.HasPrefix(fn, "runtime.") || strings.HasPrefix(fn, "testing.")
}

func isAppFrame(module string) bool {
	if module == "" {
		return true
	}
	if module == "main" {
		return true
	}
	// Standard library packages do not contain a dot in their first path segment.
	firstSeg := module
	if idx := strings.IndexByte(module, '/'); idx >= 0 {
		firstSeg = module[:idx]
	}
	if !strings.Contains(firstSeg, ".") {
		return false
	}
	return true
}

func splitGoFuncName(full string) (module, fn string) {
	lastSlash := strings.LastIndexByte(full, '/')
	searchStart := 0
	if lastSlash >= 0 {
		searchStart = lastSlash + 1
	}
	dot := strings.IndexByte(full[searchStart:], '.')
	if dot < 0 {
		return "", full
	}
	idx := searchStart + dot
	return full[:idx], full[idx+1:]
}
