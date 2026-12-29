package vigia

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultQueueSize     = 100
	defaultBatchSize     = 10
	maxAllowedBatchSize  = 20 // ADR-017 §3.7 max items per envelope
	defaultBatchInterval = 1 * time.Second
	defaultMaxRetries    = 2
	defaultBaseBackoff   = 200 * time.Millisecond
	maxBackoffDuration   = 5 * time.Second
)

// Config holds client configuration constructed through Option functions.
type Config struct {
	Environment   string
	Release       string
	ServerName    string
	QueueSize     int
	BatchSize     int
	BatchInterval time.Duration
	HTTPTimeout   time.Duration
	MaxRetries    int
	BaseBackoff   time.Duration
	Transport     Transport
	Scrubber      Scrubber
	Clock         Clock
	ErrorHandler  func(error)
}

// Option customizes a Client at creation time.
type Option func(*Config)

// WithEnvironment sets the default environment tag (e.g., "production").
func WithEnvironment(env string) Option {
	return func(c *Config) { c.Environment = env }
}

// WithRelease sets the default release identifier (e.g., "api@1.2.0").
func WithRelease(release string) Option {
	return func(c *Config) { c.Release = release }
}

// WithServerName overrides the server_name attached to events.
func WithServerName(name string) Option {
	return func(c *Config) { c.ServerName = name }
}

// WithQueueSize sets the bounded in-memory queue capacity (default 100).
func WithQueueSize(size int) Option {
	return func(c *Config) {
		if size > 0 {
			c.QueueSize = size
		}
	}
}

// WithBatchSize sets the maximum events grouped into one envelope (1..20).
func WithBatchSize(size int) Option {
	return func(c *Config) {
		if size > 0 {
			if size > maxAllowedBatchSize {
				size = maxAllowedBatchSize
			}
			c.BatchSize = size
		}
	}
}

// WithBatchInterval sets how long partial batches wait before flushing.
func WithBatchInterval(d time.Duration) Option {
	return func(c *Config) {
		if d > 0 {
			c.BatchInterval = d
		}
	}
}

// WithHTTPTimeout sets the per-request HTTP timeout (default 5s).
func WithHTTPTimeout(d time.Duration) Option {
	return func(c *Config) {
		if d > 0 {
			c.HTTPTimeout = d
		}
	}
}

// WithMaxRetries sets retry attempts for retryable 5xx/network errors (default 2).
func WithMaxRetries(n int) Option {
	return func(c *Config) {
		if n >= 0 {
			c.MaxRetries = n
		}
	}
}

// WithBaseBackoff sets the initial exponential backoff delay for retries.
func WithBaseBackoff(d time.Duration) Option {
	return func(c *Config) {
		if d > 0 {
			c.BaseBackoff = d
		}
	}
}

// WithTransport injects a custom Transport (Dependency Inversion).
func WithTransport(tr Transport) Option {
	return func(c *Config) {
		if tr != nil {
			c.Transport = tr
		}
	}
}

// WithScrubber injects a custom local Scrubber (default: DefaultScrubber).
func WithScrubber(s Scrubber) Option {
	return func(c *Config) {
		if s != nil {
			c.Scrubber = s
		}
	}
}

// WithClock injects a custom Clock for deterministic testing.
func WithClock(clk Clock) Option {
	return func(c *Config) {
		if clk != nil {
			c.Clock = clk
		}
	}
}

// WithErrorHandler registers an optional callback for internal SDK send errors.
// The callback is never allowed to panic the host application.
func WithErrorHandler(fn func(error)) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}

type flushReq struct {
	done chan struct{}
}

// Client manages a bounded non-blocking event queue and asynchronous delivery
// worker. All methods are safe for concurrent use by multiple goroutines.
type Client struct {
	dsn          DSN
	cfg          Config
	transport    Transport
	scrubber     Scrubber
	clk          Clock
	limiter      *rateLimiter
	queue        chan *Event
	flushCh      chan flushReq
	closeCh      chan struct{}
	doneCh       chan struct{}
	workerCtx    context.Context
	cancelWorker context.CancelFunc

	closed    atomic.Bool
	dropped   atomic.Int64
	closeOnce sync.Once
}

// NewClient validates the DSN and starts the background batching worker.
func NewClient(rawDSN string, opts ...Option) (*Client, error) {
	dsn, err := ParseDSN(rawDSN)
	if err != nil {
		return nil, err
	}

	host, _ := os.Hostname()
	cfg := Config{
		Environment:   "production",
		ServerName:    host,
		QueueSize:     defaultQueueSize,
		BatchSize:     defaultBatchSize,
		BatchInterval: defaultBatchInterval,
		HTTPTimeout:   defaultHTTPTimeout,
		MaxRetries:    defaultMaxRetries,
		BaseBackoff:   defaultBaseBackoff,
		Scrubber:      DefaultScrubber{},
		Clock:         systemClock{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.BatchSize > maxAllowedBatchSize {
		cfg.BatchSize = maxAllowedBatchSize
	}
	if cfg.Transport == nil {
		cfg.Transport = NewHTTPTransport(dsn, cfg.HTTPTimeout, cfg.Clock)
	}

	workerCtx, cancelWorker := context.WithCancel(context.Background())
	c := &Client{
		dsn:          dsn,
		cfg:          cfg,
		transport:    cfg.Transport,
		scrubber:     cfg.Scrubber,
		clk:          cfg.Clock,
		limiter:      newRateLimiter(cfg.Clock),
		queue:        make(chan *Event, cfg.QueueSize),
		flushCh:      make(chan flushReq, 1),
		closeCh:      make(chan struct{}),
		doneCh:       make(chan struct{}),
		workerCtx:    workerCtx,
		cancelWorker: cancelWorker,
	}

	go c.runWorker()
	return c, nil
}

// CaptureException captures a Go error with its stack trace asynchronously.
// Returns the generated event ID (or empty string if err is nil or dropped).
// Never blocks or panics into the caller (CTO #82).
func (c *Client) CaptureException(err error, opts ...EventOption) (eventID string) {
	if c == nil || isNilInterfaceValue(err) || c.closed.Load() {
		return ""
	}
	defer func() {
		if r := recover(); r != nil {
			c.dropped.Add(1)
			c.reportError(fmt.Errorf("vigia: capture exception panic: %v", r))
			eventID = ""
		}
	}()
	ev := c.newBaseEvent(LevelError)
	ev.Exception = &ExceptionGroup{
		Values: []ExceptionValue{
			{
				Type:       errorTypeName(err),
				Value:      safeErrorString(err),
				Mechanism:  &Mechanism{Type: "generic", Handled: true},
				Stacktrace: captureStacktrace(3),
			},
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(ev)
		}
	}
	return c.enqueue(ev)
}

// CaptureMessage captures a plain diagnostic message asynchronously.
// Returns the generated event ID (or empty string if msg is empty or dropped).
// Never blocks or panics into the caller (CTO #82).
func (c *Client) CaptureMessage(msg string, level Level, opts ...EventOption) (eventID string) {
	if c == nil || msg == "" || c.closed.Load() {
		return ""
	}
	defer func() {
		if r := recover(); r != nil {
			c.dropped.Add(1)
			c.reportError(fmt.Errorf("vigia: capture message panic: %v", r))
			eventID = ""
		}
	}()
	if level == "" {
		level = LevelInfo
	}
	ev := c.newBaseEvent(level)
	ev.Message = msg
	ev.LogEntry = &LogEntry{Message: msg, Formatted: msg}
	for _, opt := range opts {
		if opt != nil {
			opt(ev)
		}
	}
	return c.enqueue(ev)
}

func (c *Client) capturePanic(recovered any, req *RequestInfo) (eventID string) {
	if c == nil || recovered == nil || c.closed.Load() {
		return ""
	}
	defer func() {
		if r := recover(); r != nil {
			c.dropped.Add(1)
			c.reportError(fmt.Errorf("vigia: capture panic internal error: %v", r))
			eventID = ""
		}
	}()
	var errType, errVal string
	if e, ok := recovered.(error); ok && !isNilInterfaceValue(e) {
		errType = errorTypeName(e)
		errVal = safeErrorString(e)
	} else {
		errType = "panic"
		errVal = formatPanicValue(recovered)
	}
	ev := c.newBaseEvent(LevelFatal)
	ev.Request = req
	ev.Exception = &ExceptionGroup{
		Values: []ExceptionValue{
			{
				Type:       errType,
				Value:      errVal,
				Mechanism:  &Mechanism{Type: "recover", Handled: false},
				Stacktrace: captureStacktrace(4),
			},
		},
	}
	return c.enqueue(ev)
}

func (c *Client) newBaseEvent(level Level) *Event {
	return &Event{
		EventID:     newEventID(),
		Timestamp:   c.clk.Now().UTC().Format(time.RFC3339Nano),
		Platform:    "go",
		Level:       level,
		Environment: c.cfg.Environment,
		Release:     c.cfg.Release,
		ServerName:  c.cfg.ServerName,
		SDK:         &SDKInfo{Name: SDKName, Version: SDKVersion},
	}
}

func (c *Client) enqueue(ev *Event) string {
	// Detach caller-owned maps/slices/structs on the caller goroutine BEFORE
	// scrubbing and queueing so concurrent caller mutations can never race or
	// trigger fatal concurrent map iteration in the worker (CTO #82).
	freezeEvent(ev)
	if c.scrubber != nil {
		c.scrubber.Scrub(ev)
	}
	encoded, err := json.Marshal(ev)
	if err != nil {
		c.dropped.Add(1)
		c.reportError(fmt.Errorf("vigia: marshal event at capture: %w", err))
		return ""
	}
	ev.encodedPayload = encoded

	if c.closed.Load() {
		c.dropped.Add(1)
		return ""
	}
	select {
	case c.queue <- ev:
		return ev.EventID
	default:
		c.dropped.Add(1)
		return ""
	}
}

func freezeEvent(ev *Event) {
	if ev == nil {
		return
	}
	if len(ev.Extra) > 0 {
		ev.Extra = snapshotMap(ev.Extra)
	}
	if ev.Breadcrumbs != nil {
		for i := range ev.Breadcrumbs.Values {
			if len(ev.Breadcrumbs.Values[i].Data) > 0 {
				ev.Breadcrumbs.Values[i].Data = snapshotMap(ev.Breadcrumbs.Values[i].Data)
			}
		}
	}
}

// DroppedCount returns the total number of events dropped due to a full queue,
// active rate-limit window, or closed client.
func (c *Client) DroppedCount() int64 {
	if c == nil {
		return 0
	}
	return c.dropped.Load()
}

// Flush blocks until all currently queued events have been processed or the
// timeout expires. Returns true if flush completed within timeout.
func (c *Client) Flush(timeout time.Duration) bool {
	if c == nil {
		return true
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	req := flushReq{done: make(chan struct{})}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case c.flushCh <- req:
	case <-c.doneCh:
		return true
	case <-timer.C:
		return false
	}

	select {
	case <-req.done:
		return true
	case <-c.doneCh:
		return true
	case <-timer.C:
		return false
	}
}

// Close stops accepting new events, flushes pending batches up to timeout, and
// terminates the background worker cleanly. Safe to call multiple times.
func (c *Client) Close(timeout time.Duration) bool {
	if c == nil {
		return true
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-c.doneCh:
		c.cancelWorker()
		return true
	case <-timer.C:
		c.cancelWorker()
		<-c.doneCh
		return false
	}
}

func (c *Client) runWorker() {
	defer close(c.doneCh)
	defer func() {
		// Safety net: the SDK must never crash the host application.
		_ = recover()
	}()

	ticker := time.NewTicker(c.cfg.BatchInterval)
	defer ticker.Stop()

	batch := make([]*Event, 0, c.cfg.BatchSize)

	flushBatch := func() {
		if len(batch) == 0 {
			return
		}
		toSend := make([]*Event, len(batch))
		copy(toSend, batch)
		batch = batch[:0]
		c.deliverBatch(toSend)
	}

	drainQueue := func() {
		for {
			select {
			case ev := <-c.queue:
				batch = append(batch, ev)
				if len(batch) >= c.cfg.BatchSize {
					flushBatch()
				}
			default:
				flushBatch()
				return
			}
		}
	}

	for {
		select {
		case ev := <-c.queue:
			batch = append(batch, ev)
			if len(batch) >= c.cfg.BatchSize {
				flushBatch()
			}
		case <-ticker.C:
			flushBatch()
		case req := <-c.flushCh:
			drainQueue()
			close(req.done)
		case <-c.closeCh:
			drainQueue()
			return
		}
	}
}

func (c *Client) deliverBatch(batch []*Event) {
	if len(batch) == 0 {
		return
	}
	// Isolate any panic inside delivery so a single bad batch or panicking
	// Transport never kills the background worker goroutine (CTO #82).
	defer func() {
		if r := recover(); r != nil {
			c.dropped.Add(int64(len(batch)))
			c.reportError(fmt.Errorf("vigia: worker batch panic: %v", r))
		}
	}()
	if c.limiter.IsBlocked() {
		c.dropped.Add(int64(len(batch)))
		return
	}

	attempts := c.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if c.workerCtx.Err() != nil {
			c.dropped.Add(int64(len(batch)))
			return
		}
		res := c.safeTransportSend(c.workerCtx, batch)
		c.limiter.ApplyHeaders(res.StatusCode, res.RateLimitHeader, res.RetryAfterHeader)

		if res.Err == nil {
			if res.Dropped > 0 {
				c.dropped.Add(int64(res.Dropped))
			}
			return
		}
		c.reportError(res.Err)

		if !res.Retryable || c.limiter.IsBlocked() || attempt == attempts-1 {
			unsent := len(batch) - res.Sent
			if unsent < 0 {
				unsent = 0
			}
			c.dropped.Add(int64(unsent))
			return
		}

		delay := computeBackoff(c.cfg.BaseBackoff, attempt)
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-c.workerCtx.Done():
			timer.Stop()
			c.dropped.Add(int64(len(batch)))
			return
		}
	}
}

func (c *Client) safeTransportSend(ctx context.Context, batch []*Event) (res SendResult) {
	defer func() {
		if r := recover(); r != nil {
			res = SendResult{
				Retryable: false,
				Err:       fmt.Errorf("vigia: transport panic: %v", r),
			}
		}
	}()
	return c.transport.Send(ctx, batch)
}

func (c *Client) reportError(err error) {
	if c.cfg.ErrorHandler == nil || err == nil {
		return
	}
	defer func() { _ = recover() }()
	c.cfg.ErrorHandler(err)
}

func computeBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = defaultBaseBackoff
	}
	if attempt > 10 {
		attempt = 10
	}
	d := base << attempt
	if d > maxBackoffDuration {
		d = maxBackoffDuration
	}
	// Add 0..25% cryptographic jitter to avoid synchronized retry storms.
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		jitterRange := int64(d / 4)
		if jitterRange > 0 {
			jitter := int64(binary.BigEndian.Uint32(b[:])) % jitterRange
			d += time.Duration(jitter)
		}
	}
	return d
}

// ─── Package-level default client API (TASKS 2.10) ─────────────────────────────

var (
	defaultMu     sync.RWMutex
	defaultClient *Client
)

// Init initializes the package-level default Vigia client. If a previous
// default client was active, it is closed gracefully first.
func Init(dsn string, opts ...Option) error {
	c, err := NewClient(dsn, opts...)
	if err != nil {
		return err
	}
	defaultMu.Lock()
	prev := defaultClient
	defaultClient = c
	defaultMu.Unlock()

	if prev != nil {
		prev.Close(2 * time.Second)
	}
	return nil
}

func getDefaultClient() *Client {
	defaultMu.RLock()
	c := defaultClient
	defaultMu.RUnlock()
	return c
}

// CaptureException captures an error using the default client initialized by Init.
func CaptureException(err error, opts ...EventOption) string {
	return getDefaultClient().CaptureException(err, opts...)
}

// CaptureMessage captures a message using the default client initialized by Init.
func CaptureMessage(msg string, level Level, opts ...EventOption) string {
	return getDefaultClient().CaptureMessage(msg, level, opts...)
}

// Recover returns a net/http middleware backed by the default client.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := getDefaultClient()
		if c == nil {
			next.ServeHTTP(w, r)
			return
		}
		c.Recover(next).ServeHTTP(w, r)
	})
}

// Flush waits for pending events on the default client to finish sending.
func Flush(timeout time.Duration) bool {
	return getDefaultClient().Flush(timeout)
}

// Close flushes and shuts down the default client cleanly.
func Close(timeout time.Duration) bool {
	defaultMu.Lock()
	c := defaultClient
	defaultClient = nil
	defaultMu.Unlock()
	return c.Close(timeout)
}
