// Package collectors implements Phase 6 pull collectors (`http_get_json` and
// `db_readonly`) strictly adhering to ADR-012:
//   - All outbound HTTP and PostgreSQL dials go through internal/platform/ssrf.
//   - `db_readonly` NEVER accepts client SQL (Vigia builds the sole safe
//     quoted & parameterized query over a registered schema/view/columns/cursor).
//   - Execution happens inside `vigia fetcher` (queue `collectors`), external
//     I/O runs outside any Vigia DB transaction, and cursor advancement commits
//     atomically with enqueuing normalized items to `ingest`.
package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yhanko/vigia/internal/platform/redaction"
)

// PGXDialFunc is the pgx-compatible SSRF-protected dial function signature.
type PGXDialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

func scrubField(key string, v any) any {
	if redaction.IsSensitiveKey(key) {
		return redaction.FilteredValue
	}
	return redaction.ScrubValue(v, 0)
}

const (
	KindHTTPGetJSON = "http_get_json"
	KindDBReadOnly  = "db_readonly"

	OutputMetrics = "metrics"
	OutputEvents  = "events"

	// ADR-012 §3.3, §3.4, §3.5, §3.7 limits.
	MaxCollectorsPerOrg             = 10
	MinIntervalSeconds              = 60
	MaxIntervalSeconds              = 86400
	DefaultTimeoutSeconds           = 10
	MaxTimeoutSeconds               = 30
	MaxHTTPResponseBytes      int64 = 5 << 20  // 5 MiB
	MaxDBReadBytes            int64 = 10 << 20 // 10 MiB
	MaxJSONDepth                    = 16
	maxJSONValues                   = 250_000
	MaxMappingFields                = 32
	MaxDBRowLimit                   = 1000
	DefaultDBRowLimit               = 200
	TemporalCursorOverlap           = 60 * time.Second
	MaxConsecutiveFailures          = 20
	MaxTestPreviewItems             = 3
	TestAndRunRateLimitPerMin       = 10
	MaxConcurrentPerOrg             = 2
	MaxConcurrentGlobal             = 10
	MaxBackoffDuration              = time.Hour
)

var (
	ErrInvalidInput         = errors.New("collectors: invalid input")
	ErrForbidden            = errors.New("collectors: forbidden")
	ErrReauthRequired       = errors.New("collectors: recent authentication required")
	ErrNotFound             = errors.New("collectors: not found")
	ErrQuotaExceeded        = errors.New("collectors: collector quota exceeded")
	ErrRateLimited          = errors.New("collectors: rate limited")
	ErrReenterCredentials   = errors.New("collectors: credentials must be re-entered when changing target host or port")
	ErrPrivilegeCheckFailed = errors.New("collectors: external db role failed least-privilege check")
	ErrMFARequired          = errors.New("collectors: multi-factor authentication setup required")
	ErrBusy                 = errors.New("collectors: organization already runs its maximum of collectors")
	ErrServiceUnavailable   = errors.New("collectors: service unavailable")
)

// PullError is a failure of the customer's source, not of Vigia.
type PullError struct {
	Code string // stable code, safe to show
	Err  error
}

func (e *PullError) Error() string {
	return "collectors: pull failed (" + e.Code + "): " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *PullError) Unwrap() error { return e.Err }

// Collector is the safe API representation of a pull collector.
// NEVER includes encrypted or plaintext credentials (only HasCredentials).
type Collector struct {
	ID                  string         `json:"id"`
	OrganizationID      string         `json:"organization_id"`
	ProjectID           string         `json:"project_id"`
	EnvironmentID       *string        `json:"environment_id,omitempty"`
	Name                string         `json:"name"`
	Kind                string         `json:"kind"`
	OutputKind          string         `json:"output_kind"`
	Enabled             bool           `json:"enabled"`
	IntervalSeconds     int            `json:"interval_seconds"`
	TimeoutSeconds      int            `json:"timeout_seconds"`
	Config              map[string]any `json:"config"`
	HasCredentials      bool           `json:"has_credentials"`
	CursorValue         string         `json:"cursor_value,omitempty"`
	CursorTiebreaker    string         `json:"cursor_tiebreaker,omitempty"`
	CursorUpdatedAt     *time.Time     `json:"cursor_updated_at,omitempty"`
	ConsecutiveFailures int            `json:"consecutive_failures"`
	LastErrorCode       string         `json:"last_error_code,omitempty"`
	LastRunAt           *time.Time     `json:"last_run_at,omitempty"`
	NextRunAt           time.Time      `json:"next_run_at"`
	DisabledReason      *string        `json:"disabled_reason,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// HTTPGetJSONConfig configures an http_get_json pull collector (ADR-012 §3.3).
type HTTPGetJSONConfig struct {
	URL              string            `json:"url"`
	Headers          map[string]string `json:"headers,omitempty"`
	AllowRedirects   bool              `json:"allow_redirects,omitempty"`
	ItemsPath        string            `json:"items_path,omitempty"`       // e.g. "$.items[*]"
	CursorField      string            `json:"cursor_field,omitempty"`     // relative JSONPath within item
	TiebreakerField  string            `json:"tiebreaker_field,omitempty"` // relative JSONPath within item
	CursorIsTemporal bool              `json:"cursor_is_temporal,omitempty"`
	CursorQueryParam string            `json:"cursor_query_param,omitempty"`
	Mapping          map[string]string `json:"mapping"` // target field -> safe JSONPath
}

// DBReadOnlyConfig configures a PostgreSQL 13+ read-only pull collector
// without any client-written SQL (ADR-012 §3.4).
type DBReadOnlyConfig struct {
	Engine           string            `json:"engine"` // MUST be "postgres" in V1
	Host             string            `json:"host"`
	Port             uint16            `json:"port"` // 1024..65535
	Database         string            `json:"database"`
	Username         string            `json:"username"`
	Schema           string            `json:"schema"`
	View             string            `json:"view"`
	Columns          []string          `json:"columns"`
	CursorColumn     string            `json:"cursor_column"`
	TiebreakerColumn string            `json:"tiebreaker_column"`
	CursorIsTemporal bool              `json:"cursor_is_temporal,omitempty"`
	Limit            int               `json:"limit,omitempty"` // 1..1000
	CustomCAPEM      string            `json:"custom_ca_pem,omitempty"`
	ColumnMapping    map[string]string `json:"column_mapping,omitempty"` // target field -> column name
}

// CredentialsPayload is stored ENCRYPTED at rest (ADR-015, ADR-012 §3.6).
type CredentialsPayload struct {
	AuthHeader string `json:"auth_header,omitempty"` // e.g. "Bearer ..." or API key value for http_get_json
	HeaderName string `json:"header_name,omitempty"` // "Authorization" or "X-API-Key"
	DBPass     string `json:"db_pass,omitempty"`     // password for db_readonly
}

// PullResult is the normalized output of a single pull execution.
type PullResult struct {
	Items            []map[string]any
	NextCursor       string
	NextTiebreaker   string
	HasNewCursor     bool
	Rejected         int  // items without a stable identity or with an invalid date
	Truncated        bool // more items than one run accepts
	OverlapSkipped   bool // the rows just before the cursor could not be read again
	CursorLagSeconds float64
}

// DeterministicEventID computes SHA-256(collector, source, cursor, tiebreaker)
// so replaying a page never duplicates telemetry (ADR-012 §3.5). Each part goes
// with its length: "a|b" + "c" is not "a" + "b|c".
func DeterministicEventID(collectorID, source, cursorVal, tiebreakerVal string) string {
	h := sha256.New()
	for _, part := range []string{collectorID, source, cursorVal, tiebreakerVal} {
		_, _ = fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	return "col_" + hex.EncodeToString(h.Sum(nil)[:20])
}

// OperationalMetrics tracks bounded Prometheus counters without client IDs
// in labels (ADR-012 §3.7).
type OperationalMetrics struct {
	RunsSucceeded    atomic.Int64
	AutoDisabled     atomic.Int64
	CursorLagSeconds atomic.Int64 // max observed lag seconds (gauge)
	failuresByCode   sync.Map     // map[string]*atomic.Int64
}

var knownFailureCodes = map[string]struct{}{
	"BLOCKED_ADDRESS": {},
	"DNS_FAILED":      {},
	"TIMEOUT":         {},
	"TLS_FAILED":      {},
	"TOO_LARGE":       {},
	"HTTP_ERROR":      {},
	"JSON_INVALID":    {},
	"DB_ERROR":        {},
	"PRIVILEGE_ERROR": {},
	"QUOTA_EXCEEDED":  {},
	"ITEMS_REJECTED":  {},
	"INTERNAL_ERROR":  {},
}

// IncFailure records one collector failure under a bounded error code.
func (m *OperationalMetrics) IncFailure(code string) {
	if m == nil {
		return
	}
	if _, ok := knownFailureCodes[code]; !ok {
		code = "INTERNAL_ERROR"
	}
	v, _ := m.failuresByCode.LoadOrStore(code, &atomic.Int64{})
	v.(*atomic.Int64).Add(1)
}

// RangeFailures iterates all recorded failure codes.
func (m *OperationalMetrics) RangeFailures(fn func(code string, n int64)) {
	if m == nil {
		return
	}
	m.failuresByCode.Range(func(k, v any) bool {
		fn(k.(string), v.(*atomic.Int64).Load())
		return true
	})
}

// FailureCount returns the failures counted for code.
func (m *OperationalMetrics) FailureCount(code string) int64 {
	if m == nil {
		return 0
	}
	v, ok := m.failuresByCode.Load(code)
	if !ok {
		return 0
	}
	return v.(*atomic.Int64).Load()
}
