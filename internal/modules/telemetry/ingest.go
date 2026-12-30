package telemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	// DefaultMaxBatchItems is the default of OTLP_MAX_BATCH_ITEMS.
	DefaultMaxBatchItems = 2000

	// decodeSlots limits the requests decoded at the same time: each may need
	// tens of MB for a moment.
	decodeSlots = 2
	// enqueueTimeout ends before a pending request key expires.
	enqueueTimeout = 10 * time.Second
)

// Quotas are the limits of logs and spans.
type Quotas interface {
	GetPlan(ctx context.Context, tenant database.TenantID) (quotas.Plan, error)
	ConsumeTelemetry(ctx context.Context, tenant database.TenantID, resource string, count int64) (quotas.QuotaDecision, error)
	RefundTelemetry(ctx context.Context, tenant database.TenantID, resource string, count int64)
	CountUnsampledSpans(ctx context.Context, tenant database.TenantID, count int64)
}

// Enqueuer saves every job of a request, or none.
type Enqueuer interface {
	Enqueue(ctx context.Context, args []river.JobArgs) error
}

// Sampler gives the share of traces a project keeps, 0 to 100.
type Sampler interface {
	SamplePercent(ctx context.Context, tenant database.TenantID, projectID string) (int, error)
}

// Backpressure tells whether the queue is too long to accept more.
type Backpressure interface {
	IsOverloaded(ctx context.Context) (bool, jobs.QueueStats, error)
}

// Observer counts what happens to requests and records. Values are fixed names.
type Observer interface {
	Records(signal, outcome string, n int)
	Refused(reason string)
}

// IngestConfig holds the dependencies of Ingest.
type IngestConfig struct {
	Auth           credentials.Authenticator
	Quotas         Quotas
	Limiter        ratelimit.Limiter
	Backpressure   Backpressure
	Requests       RequestLog
	Enqueuer       Enqueuer
	Sampler        Sampler
	Observer       Observer
	MaxBatchItems  int
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// Ingest receives logs and spans (ADR-006).
type Ingest struct {
	IngestConfig
	slots chan struct{}
}

// NewIngest returns an Ingest.
func NewIngest(cfg IngestConfig) (*Ingest, error) {
	if cfg.Auth == nil || cfg.Quotas == nil || cfg.Limiter == nil || cfg.Backpressure == nil || cfg.Requests == nil ||
		cfg.Enqueuer == nil || cfg.Sampler == nil || cfg.Observer == nil || cfg.Clock == nil || cfg.Logger == nil {
		return nil, errors.New("telemetry: every ingestion dependency is required")
	}
	if cfg.MaxBatchItems <= 0 {
		cfg.MaxBatchItems = DefaultMaxBatchItems
	}
	return &Ingest{IngestConfig: cfg, slots: make(chan struct{}, decodeSlots)}, nil
}

// Mount registers the ingestion routes. They have their own authentication and
// limits, and no CORS: ingestion keys never belong in a browser.
func (h *Ingest) Mount(r chi.Router) {
	r.Post("/api/v1/ingest/otel/v1/logs", h.serve(otlpLogs))
	r.Post("/api/v1/ingest/otel/v1/traces", h.serve(otlpSpans))
	r.Post("/api/v1/ingest/logs", h.serve(simpleLogs))
	// ADR-006 §3.1: OTLP metrics are not accepted.
	r.Post("/api/v1/ingest/otel/v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		writeStatus(w, r, problem{status: http.StatusNotFound, message: "OTLP metrics are not supported; set OTEL_METRICS_EXPORTER=none"})
	})
}

// endpoint is what differs between the routes.
type endpoint struct {
	signal     string // name in metrics
	resource   string // quota it uses
	protobuf   bool   // also accepts application/x-protobuf
	maxItems   int    // 0 means the configured limit
	decode     func(b *builder, body []byte, asJSON bool) error
	writeOK    func(w http.ResponseWriter, r *http.Request, b *batch)
	writeError func(w http.ResponseWriter, r *http.Request, p problem)
}

var (
	otlpLogs = endpoint{
		signal: "logs", resource: quotas.ResourceLogs, protobuf: true,
		decode: decodeOTLPLogs, writeOK: writeLogsOK, writeError: writeStatus,
	}
	otlpSpans = endpoint{
		signal: "spans", resource: quotas.ResourceSpans, protobuf: true,
		decode: decodeOTLPSpans, writeOK: writeSpansOK, writeError: writeStatus,
	}
	simpleLogs = endpoint{
		signal: "logs", resource: quotas.ResourceLogs, maxItems: maxSimpleLogs,
		decode:  func(b *builder, body []byte, _ bool) error { return decodeSimpleLogs(b, body) },
		writeOK: writeSimpleOK, writeError: writeEnvelope,
	}
)

// problem is a refused request. message never contains anything the client sent.
type problem struct {
	status     int
	code       string // of the API error catalogue
	message    string
	retryAfter time.Duration
	reason     string // name in metrics
}

func tooMany(code, message, reason string, after time.Duration) *problem {
	return &problem{status: http.StatusTooManyRequests, code: code, message: message, reason: reason, retryAfter: max(after, time.Second)}
}

func (h *Ingest) unavailable(ctx context.Context, what string, err error) *problem {
	h.Logger.WarnContext(ctx, "telemetry ingestion unavailable", "step", what, "error", err)
	return &problem{
		status: http.StatusServiceUnavailable, code: "SERVICE_UNAVAILABLE", reason: "unavailable",
		message: "Temporarily unavailable, try again.", retryAfter: 30 * time.Second,
	}
}

var (
	tooLarge = &problem{
		status: http.StatusRequestEntityTooLarge, code: "PAYLOAD_TOO_LARGE", reason: "too_large",
		message: "Request too large: send fewer records at a time.",
	}
	badRequest = &problem{
		status: http.StatusBadRequest, code: "VALIDATION_FAILED", reason: "malformed", message: "Malformed request body.",
	}
	badMediaType = &problem{
		status: http.StatusUnsupportedMediaType, code: "UNSUPPORTED_MEDIA_TYPE", reason: "media_type",
		message: "Unsupported Content-Type or Content-Encoding.",
	}
)

func (h *Ingest) serve(e endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, p := h.receive(r, e)
		if p != nil {
			h.Observer.Refused(p.reason)
			if p.retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(p.retryAfter.Seconds())))
			}
			e.writeError(w, r, *p)
			return
		}
		e.writeOK(w, r, b)
	}
}

func (h *Ingest) receive(r *http.Request, e endpoint) (*batch, *problem) {
	ctx := r.Context()
	cred, p := h.authenticate(r)
	if p != nil {
		return nil, p
	}
	tenant, err := database.ParseTenantID(cred.OrganizationID)
	if err != nil {
		return nil, h.unavailable(ctx, "tenant", err)
	}
	asJSON, ok := mediaType(r, e.protobuf)
	if !ok {
		return nil, badMediaType
	}
	if p := h.admit(ctx, tenant, e.resource); p != nil {
		return nil, p
	}
	b, sum, p := h.decode(r, e, asJSON)
	if p != nil {
		return nil, p
	}
	h.Observer.Records(e.signal, "rejected", b.rejected)
	unsampled, err := h.sample(ctx, tenant, cred.ProjectID, b)
	if err != nil {
		return nil, h.unavailable(ctx, "sample", err)
	}
	if b.size() == 0 && unsampled == 0 {
		return b, nil
	}

	key := requestKey(cred.ID, e.signal, sum)
	switch state, err := h.Requests.Begin(ctx, key); {
	case err != nil:
		return nil, h.unavailable(ctx, "request log", err)
	case state == RequestDone:
		h.Observer.Records(e.signal, "duplicate", b.size())
		return b, nil
	case state == RequestPending:
		return nil, &problem{
			status: http.StatusServiceUnavailable, code: "SERVICE_UNAVAILABLE", reason: "in_progress",
			message: "The same request is still being processed.", retryAfter: time.Second,
		}
	}
	if p := h.store(ctx, tenant, cred, e, b); p != nil {
		h.Requests.Forget(ctx, key)
		return nil, p
	}
	h.Requests.Done(ctx, key)
	h.Quotas.CountUnsampledSpans(ctx, tenant, int64(unsampled))
	h.Observer.Records(e.signal, "unsampled", unsampled)
	return b, nil
}

func (h *Ingest) authenticate(r *http.Request) (credentials.AuthenticatedCredential, *problem) {
	denied := &problem{
		status: http.StatusUnauthorized, code: "INVALID_API_KEY", reason: "unauthorized",
		message: "Missing, invalid, expired or revoked API key.",
	}
	raw := credentials.RawCredential(r, credentials.ScopeIngest)
	if raw == "" {
		return credentials.AuthenticatedCredential{}, denied
	}
	noScope := &problem{
		status: http.StatusForbidden, code: "INSUFFICIENT_SCOPE", reason: "forbidden", message: "This endpoint needs an ingestion key (vg_ing_).",
	}
	if credentials.IsDSNKey(raw) {
		return credentials.AuthenticatedCredential{}, noScope
	}
	cred, err := h.Auth.AuthenticateSecret(r.Context(), raw, httpserver.ClientIP(r, h.TrustedProxies))
	switch {
	case errors.Is(err, credentials.ErrBackendUnavailable):
		return cred, h.unavailable(r.Context(), "authentication", err)
	case err != nil:
		return cred, denied
	case !credentials.KindAllowsScope(cred.Kind, credentials.ScopeIngest):
		return cred, noScope
	}
	return cred, nil
}

// mediaType reports whether the body is JSON, and whether it is acceptable.
func mediaType(r *http.Request, protobuf bool) (asJSON, ok bool) {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))) {
	case "", "identity", "gzip":
	default:
		return false, false
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case err != nil:
		return false, false
	case mt == "application/json":
		return true, true
	default:
		return false, protobuf && mt == "application/x-protobuf"
	}
}

// admit applies the limits that do not need the body.
func (h *Ingest) admit(ctx context.Context, tenant database.TenantID, resource string) *problem {
	overloaded, _, err := h.Backpressure.IsOverloaded(ctx)
	if err != nil {
		return h.unavailable(ctx, "backpressure", err)
	}
	if overloaded {
		return tooMany("RATE_LIMIT_EXCEEDED", "Too much data is waiting to be processed.", "backpressure", time.Minute)
	}
	plan, err := h.Quotas.GetPlan(ctx, tenant)
	if err != nil {
		return h.unavailable(ctx, "plan", err)
	}
	// Requests count too: without this, empty ones would have no limit.
	res, err := h.Limiter.Allow(ctx, "telemetry:org:"+tenant.String(), int(plan.MaxRecordsPerMin), time.Minute)
	if err != nil {
		return h.unavailable(ctx, "rate limit", err)
	}
	if !res.Allowed {
		return tooMany("RATE_LIMIT_EXCEEDED", "Too many requests.", "rate_limited", res.RetryAfter)
	}
	return h.consume(ctx, tenant, resource, 0)
}

func (h *Ingest) consume(ctx context.Context, tenant database.TenantID, resource string, n int) *problem {
	dec, err := h.Quotas.ConsumeTelemetry(ctx, tenant, resource, int64(n))
	switch {
	case err != nil:
		return h.unavailable(ctx, "quota", err)
	case dec.Allowed:
		return nil
	case dec.Window == "minute":
		return tooMany("RATE_LIMIT_EXCEEDED", "Too many records per minute.", "rate_limited", dec.RetryAfter)
	default:
		return tooMany("QUOTA_EXCEEDED", "The daily quota of the plan is used up.", "quota_exceeded", dec.RetryAfter)
	}
}

func (h *Ingest) decode(r *http.Request, e endpoint, asJSON bool) (*batch, [sha256.Size]byte, *problem) {
	var sum [sha256.Size]byte
	// Read first: a slow client must not hold one of the slots.
	raw, err := io.ReadAll(io.LimitReader(r.Body, ingestion.MaxCompressedBodyBytes+1))
	if err != nil {
		return nil, sum, badRequest
	}
	if int64(len(raw)) > ingestion.MaxCompressedBodyBytes {
		return nil, sum, tooLarge
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-r.Context().Done():
		return nil, sum, badRequest
	}
	reader, err := ingestion.DecompressReader(bytes.NewReader(raw), r.Header.Get("Content-Encoding"),
		ingestion.MaxCompressedBodyBytes, ingestion.MaxDecompressedBodyBytes)
	if err != nil {
		return nil, sum, badRequest
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if errors.Is(err, ingestion.ErrPayloadTooLarge) {
		return nil, sum, tooLarge
	}
	if err != nil {
		return nil, sum, badRequest
	}
	b := builder{now: h.Clock.Now().UTC(), max: h.MaxBatchItems}
	if e.maxItems > 0 {
		b.max = e.maxItems
	}
	switch err := e.decode(&b, body, asJSON); {
	case errors.Is(err, errTooMany):
		return nil, sum, tooLarge
	case errors.Is(err, errMalformed):
		return nil, sum, badRequest
	case err != nil:
		return nil, sum, h.unavailable(r.Context(), "decode", err)
	}
	return &b.batch, sha256.Sum256(body), nil
}

// sample removes the spans of traces the project does not keep. Spans that
// failed always stay (ADR-006 §3.6).
func (h *Ingest) sample(ctx context.Context, tenant database.TenantID, projectID string, b *batch) (int, error) {
	if len(b.spans) == 0 {
		return 0, nil
	}
	percent, err := h.Sampler.SamplePercent(ctx, tenant, projectID)
	if err != nil || percent >= 100 {
		return 0, err
	}
	kept := b.spans[:0]
	for _, s := range b.spans {
		if s.Status == 2 || sampled(s.TraceID, percent) {
			kept = append(kept, s)
		}
	}
	unsampled := len(b.spans) - len(kept)
	b.spans = kept
	return unsampled, nil
}

// sampled gives the same answer for a trace in every service and request.
func sampled(traceID []byte, percent int) bool {
	sum := sha256.Sum256(traceID)
	return binary.BigEndian.Uint64(sum[:8])%100 < uint64(max(percent, 0)) //nolint:gosec // G115: 0 to 100
}

func (h *Ingest) store(ctx context.Context, tenant database.TenantID, cred credentials.AuthenticatedCredential, e endpoint, b *batch) *problem {
	n := b.size()
	if n == 0 {
		return nil
	}
	if p := h.consume(ctx, tenant, e.resource, n); p != nil {
		return p
	}
	// A client that hangs up must not leave the insert half decided.
	insertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), enqueueTimeout)
	defer cancel()
	if err := h.Enqueuer.Enqueue(insertCtx, b.split(Origin{
		OrganizationID: cred.OrganizationID, ProjectID: cred.ProjectID, EnvironmentID: cred.EnvironmentID,
		ReceivedAt: h.Clock.Now().UTC(),
	})); err != nil {
		h.Quotas.RefundTelemetry(ctx, tenant, e.resource, int64(n))
		return h.unavailable(ctx, "queue", err)
	}
	h.Observer.Records(e.signal, "accepted", n)
	return nil
}

func requestKey(credentialID, signal string, body [sha256.Size]byte) string {
	return "telemetry:req:" + credentialID + ":" + signal + ":" + hex.EncodeToString(body[:])
}
