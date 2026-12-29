package vigia

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	defaultHTTPTimeout    = 5 * time.Second
	maxEnvelopeRawBytes   = 900 * 1024 // Stays safely below ADR-017 1 MiB limit.
	maxDrainResponseBytes = 4096
)

// SendResult describes the outcome of transmitting a batch of events.
type SendResult struct {
	StatusCode       int
	Retryable        bool
	RateLimitHeader  string
	RetryAfterHeader string
	Err              error
}

// Transport sends a batch of scrubbed events to Vigia (injectable for tests
// and future transports — Open/Closed & Dependency Inversion).
type Transport interface {
	Send(ctx context.Context, events []*Event) SendResult
}

// HTTPTransport sends gzip-compressed Sentry-compatible envelopes over HTTP.
type HTTPTransport struct {
	dsn    DSN
	client *http.Client
	clk    Clock
}

// NewHTTPTransport builds an HTTPTransport with explicit timeouts and redirects
// disabled so X-Sentry-Auth headers can never leak across redirects.
func NewHTTPTransport(dsn DSN, timeout time.Duration, clk Clock) *HTTPTransport {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if clk == nil {
		clk = systemClock{}
	}
	dialTimeout := 3 * time.Second
	if timeout < dialTimeout {
		dialTimeout = timeout
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
	}
	return &HTTPTransport{
		dsn: dsn,
		clk: clk,
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Send encodes events into a gzip-compressed envelope and POSTs it to Vigia.
func (t *HTTPTransport) Send(ctx context.Context, events []*Event) SendResult {
	if len(events) == 0 {
		return SendResult{StatusCode: http.StatusOK}
	}
	body, err := encodeEnvelopeGzip(t.dsn, events, t.clk.Now())
	if err != nil {
		return SendResult{Err: fmt.Errorf("vigia: encode envelope: %w", err)}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.dsn.EnvelopeURL(), bytes.NewReader(body))
	if err != nil {
		return SendResult{Err: fmt.Errorf("vigia: build request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/x-sentry-envelope")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("X-Sentry-Auth", t.dsn.AuthHeader())
	req.Header.Set("User-Agent", SDKName+"/"+SDKVersion)

	resp, err := t.client.Do(req)
	if err != nil {
		return SendResult{
			Retryable: ctx.Err() == nil,
			Err:       fmt.Errorf("vigia: http post: %w", err),
		}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainResponseBytes))
		_ = resp.Body.Close()
	}()

	res := SendResult{
		StatusCode:       resp.StatusCode,
		RateLimitHeader:  resp.Header.Get("X-Sentry-Rate-Limits"),
		RetryAfterHeader: resp.Header.Get("Retry-After"),
	}

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return res
	case resp.StatusCode == http.StatusTooManyRequests:
		// Rate limit is handled via cooldown headers; do not immediately retry.
		res.Err = fmt.Errorf("vigia: rate limited (HTTP 429)")
		return res
	case resp.StatusCode >= 500:
		res.Retryable = true
		res.Err = fmt.Errorf("vigia: server error (HTTP %d)", resp.StatusCode)
		return res
	default:
		res.Err = fmt.Errorf("vigia: rejected by server (HTTP %d)", resp.StatusCode)
		return res
	}
}

type envelopeHeader struct {
	EventID string   `json:"event_id,omitempty"`
	SentAt  string   `json:"sent_at"`
	SDK     *SDKInfo `json:"sdk"`
}

type itemHeader struct {
	Type        string `json:"type"`
	ContentType string `json:"content_type"`
	Length      int    `json:"length"`
}

func encodeEnvelopeGzip(_ DSN, events []*Event, now time.Time) ([]byte, error) {
	var raw bytes.Buffer
	hdr := envelopeHeader{
		SentAt: now.UTC().Format(time.RFC3339Nano),
		SDK:    &SDKInfo{Name: SDKName, Version: SDKVersion},
	}
	if len(events) == 1 && events[0].EventID != "" {
		hdr.EventID = events[0].EventID
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	raw.Write(hdrBytes)
	raw.WriteByte('\n')

	included := 0
	for _, ev := range events {
		payload, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		ihBytes, err := json.Marshal(itemHeader{
			Type:        "event",
			ContentType: "application/json",
			Length:      len(payload),
		})
		if err != nil {
			continue
		}
		needed := len(ihBytes) + 1 + len(payload) + 1
		if included > 0 && raw.Len()+needed > maxEnvelopeRawBytes {
			break
		}
		raw.Write(ihBytes)
		raw.WriteByte('\n')
		raw.Write(payload)
		raw.WriteByte('\n')
		included++
	}
	if included == 0 {
		return nil, fmt.Errorf("no serializable events in batch")
	}

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}
