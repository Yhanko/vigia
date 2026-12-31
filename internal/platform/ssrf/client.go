package ssrf

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultTimeout          = 10 * time.Second
	MaxTimeout              = 30 * time.Second
	DefaultDialTimeout      = 5 * time.Second
	DefaultMaxResponseBytes = 5 << 20 // 5 MiB (ADR-012 §3.3)
	HardMaxRedirects        = 3       // ADR-012 §3.2
)

// Options configures an SSRF-protected HTTP Client (ADR-012 §3.2).
type Options struct {
	Timeout          time.Duration
	DialTimeout      time.Duration
	MaxResponseBytes int64
	AllowRedirects   bool
	MaxRedirects     int // capped at HardMaxRedirects (3)
	RequireHTTPS     bool
	AllowedPorts     map[uint16]struct{}
	Resolver         Resolver
	RootCAs          *x509.CertPool
}

// TestOptions enables test-only overrides via NewClientForTests (ADR-012 §3.2).
// There is intentionally NO environment variable that activates AllowLoopback.
type TestOptions struct {
	AllowLoopback bool
	// AllowPorts adds test-only ephemeral ports (e.g. httptest.Server ports)
	// when AllowLoopback is true.
	AllowAnyPort bool
}

// Client is an SSRF-hardened HTTP client for outbound customer requests.
type Client struct {
	httpClient       *http.Client
	maxResponseBytes int64
	requireHTTPS     bool
	allowedPorts     map[uint16]struct{}
	allowLoopback    bool
	allowAnyPort     bool
}

// NewClient constructs a production SSRF-protected HTTP client.
// Loopback and private addresses are ALWAYS blocked.
func NewClient(opts Options) (*Client, error) {
	return newClient(opts, TestOptions{})
}

// NewClientForTests constructs an SSRF client for unit/integration tests that
// need to talk to local httptest servers (ADR-012 §3.2).
func NewClientForTests(opts Options, testOpts TestOptions) (*Client, error) {
	return newClient(opts, testOpts)
}

func newClient(opts Options, testOpts TestOptions) (*Client, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponseBytes
	}
	maxRedirects := 0
	if opts.AllowRedirects {
		maxRedirects = opts.MaxRedirects
		if maxRedirects <= 0 || maxRedirects > HardMaxRedirects {
			maxRedirects = HardMaxRedirects
		}
	}

	var allowedPorts map[uint16]struct{}
	if len(opts.AllowedPorts) > 0 {
		allowedPorts = make(map[uint16]struct{}, len(opts.AllowedPorts))
		for p := range opts.AllowedPorts {
			allowedPorts[p] = struct{}{}
		}
	} else if !testOpts.AllowAnyPort {
		allowedPorts = DefaultAllowedHTTPPorts
	}

	sd := &safeDialer{
		resolver:      opts.Resolver,
		dialTimeout:   dialTimeout,
		allowLoopback: testOpts.AllowLoopback,
		allowedPorts:  allowedPorts,
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    opts.RootCAs,
	}

	transport := &http.Transport{
		Proxy:                 nil, // explicitly ignore HTTP_PROXY / HTTPS_PROXY (ADR-012 §3.2)
		DialContext:           sd.dialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true, // never share keep-alive connections across tenants
		DisableCompression:    true, // we decompress explicitly to bound decompressed bytes
		MaxIdleConns:          0,
		// The default, 10 MiB, is more than a whole response may have.
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      false,
	}

	urlOpts := URLOptions{
		RequireHTTPS:  opts.RequireHTTPS,
		AllowedPorts:  allowedPorts,
		allowLoopback: testOpts.AllowLoopback,
		allowAnyPort:  testOpts.AllowAnyPort,
	}

	hc := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !opts.AllowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return &Error{Code: CodeTooManyRedirects, Message: "maximum redirect count exceeded"}
			}
			prev := via[len(via)-1]
			// Never downgrade from HTTPS to HTTP on redirect (ADR-012 §3.2).
			if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return &Error{Code: CodeBlockedScheme, Message: "redirect from https to http is blocked"}
			}
			// Re-validate redirect target URL completely.
			if _, _, _, err := ValidateURL(req.URL.String(), urlOpts); err != nil {
				return err
			}
			// Strip sensitive headers on cross-origin redirect (ADR-012 §3.2).
			if !sameOrigin(via[0].URL, req.URL) {
				stripSensitiveHeaders(req.Header)
			}
			return nil
		},
	}

	return &Client{
		httpClient:       hc,
		maxResponseBytes: maxResp,
		requireHTTPS:     opts.RequireHTTPS,
		allowedPorts:     allowedPorts,
		allowLoopback:    testOpts.AllowLoopback,
		allowAnyPort:     testOpts.AllowAnyPort,
	}, nil
}

// Do executes req through the SSRF-hardened transport, returning a response
// whose Body transparently decompresses gzip/deflate while enforcing
// MaxResponseBytes on the decompressed stream (ADR-012 §3.2).
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, &Error{Code: CodeInvalidURL, Message: "request url is required"}
	}

	urlOpts := URLOptions{
		RequireHTTPS:  c.requireHTTPS,
		AllowedPorts:  c.allowedPorts,
		allowLoopback: c.allowLoopback,
		allowAnyPort:  c.allowAnyPort,
	}
	if _, _, _, err := ValidateURL(req.URL.String(), urlOpts); err != nil {
		return nil, err
	}

	clone := req.Clone(req.Context())
	if clone.Header.Get("Accept-Encoding") == "" {
		clone.Header.Set("Accept-Encoding", "gzip, deflate")
	}

	// #nosec G704 -- this IS the SSRF-hardened client: URL, DNS, all IPs and net.Dialer.Control are validated (ADR-012 §3.2).
	resp, err := c.httpClient.Do(clone)
	if err != nil {
		return nil, classifyHTTPError(err)
	}

	wrapped, wErr := wrapDecompressedLimit(resp.Body, resp.Header.Get("Content-Encoding"), c.maxResponseBytes)
	if wErr != nil {
		_ = resp.Body.Close()
		return nil, wErr
	}
	resp.Body = wrapped
	return resp, nil
}

// ReadBody reads the full response body up to maxBytes (after decompression),
// closing resp.Body and returning CodeTooLarge if the limit is exceeded.
func ReadBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	defer func() { _ = resp.Body.Close() }()
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	lr := io.LimitReader(resp.Body, maxBytes+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		if IsCode(err, CodeTooLarge) {
			return nil, err
		}
		if errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err) {
			return nil, &Error{Code: CodeTimeout, Message: "reading response timed out", Err: err}
		}
		return nil, &Error{Code: CodeConnectFailed, Message: "failed to read response body", Err: err}
	}
	if int64(len(b)) > maxBytes {
		return nil, &Error{Code: CodeTooLarge, Message: "response body exceeded maximum allowed size"}
	}
	return b, nil
}

func wrapDecompressedLimit(raw io.ReadCloser, contentEncoding string, maxBytes int64) (io.ReadCloser, error) {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	var r io.Reader = raw
	var extraCloser io.Closer

	switch enc {
	case "", "identity":
	case "gzip":
		gr, err := gzip.NewReader(raw)
		if err != nil {
			return nil, &Error{Code: CodeConnectFailed, Message: "invalid gzip response stream", Err: err}
		}
		r = gr
		extraCloser = gr
	case "deflate":
		fr := flate.NewReader(raw)
		r = fr
		extraCloser = fr
	default:
		// Unsupported content-encoding: still cap raw bytes cleanly.
	}

	return &boundedReadCloser{
		r:           r,
		extraCloser: extraCloser,
		rawCloser:   raw,
		remaining:   maxBytes,
	}, nil
}

type boundedReadCloser struct {
	r           io.Reader
	extraCloser io.Closer
	rawCloser   io.Closer
	remaining   int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, &Error{Code: CodeTooLarge, Message: "decompressed response body exceeded limit"}
	}
	// Read at most remaining+1 bytes so we detect overflow cleanly.
	capLen := b.remaining + 1
	if int64(len(p)) > capLen {
		p = p[:capLen]
	}
	n, err := b.r.Read(p)
	if int64(n) > b.remaining {
		b.remaining = -1
		return 0, &Error{Code: CodeTooLarge, Message: "decompressed response body exceeded limit"}
	}
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedReadCloser) Close() error {
	var err1 error
	if b.extraCloser != nil {
		err1 = b.extraCloser.Close()
	}
	err2 := b.rawCloser.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func classifyHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var se *Error
	if errors.As(err, &se) {
		return se
	}
	if errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err) {
		return &Error{Code: CodeTimeout, Message: "request timed out", Err: err}
	}
	var (
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		unkAuth     x509.UnknownAuthorityError
		tlsAlert    tls.RecordHeaderError
	)
	if errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &unkAuth) || errors.As(err, &tlsAlert) ||
		strings.Contains(strings.ToLower(err.Error()), "tls:") || strings.Contains(strings.ToLower(err.Error()), "x509:") {
		return &Error{Code: CodeTLSFailed, Message: "TLS verification failed", Err: err}
	}
	return &Error{Code: CodeConnectFailed, Message: "outbound request failed", Err: err}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func stripSensitiveHeaders(h http.Header) {
	for _, k := range []string{
		"Authorization",
		"Proxy-Authorization",
		"Cookie",
		"X-Api-Key",
		"X-Vigia-Key",
	} {
		h.Del(k)
	}
}
