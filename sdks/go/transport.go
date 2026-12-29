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
	Sent             int
	Dropped          int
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

type encodedEnvelope struct {
	body  []byte
	count int
}

// Send encodes events into one or more gzip-compressed envelopes (each <= 900 KiB
// uncompressed so large batches are split rather than silently truncated — CTO #84)
// and POSTs them to Vigia. Events that individually exceed the envelope limit or
// cannot be marshaled are reported in SendResult.Dropped.
func (t *HTTPTransport) Send(ctx context.Context, events []*Event) SendResult {
	if len(events) == 0 {
		return SendResult{StatusCode: http.StatusOK}
	}
	envelopes, dropped, err := buildEnvelopesGzip(t.dsn, events, t.clk.Now())
	if err != nil {
		return SendResult{
			Dropped: len(events),
			Err:     fmt.Errorf("vigia: encode envelope: %w", err),
		}
	}
	if len(envelopes) == 0 {
		return SendResult{
			Dropped: dropped,
			Err:     fmt.Errorf("vigia: %d event(s) exceeded %d-byte envelope limit or could not be encoded", dropped, maxEnvelopeRawBytes),
		}
	}

	sent := 0
	var lastRes SendResult
	for _, env := range envelopes {
		res := t.postEnvelope(ctx, env.body)
		lastRes = res
		if res.Err != nil {
			res.Sent = sent
			res.Dropped = dropped
			return res
		}
		sent += env.count
	}
	lastRes.Sent = sent
	lastRes.Dropped = dropped
	return lastRes
}

func (t *HTTPTransport) postEnvelope(ctx context.Context, body []byte) SendResult {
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

func buildEnvelopesGzip(_ DSN, events []*Event, now time.Time) ([]encodedEnvelope, int, error) {
	sentAt := now.UTC().Format(time.RFC3339Nano)
	sdk := &SDKInfo{Name: SDKName, Version: SDKVersion}

	type serializedItem struct {
		eventID string
		itemHdr []byte
		payload []byte
		size    int
	}

	var (
		items   []serializedItem
		dropped int
	)
	for _, ev := range events {
		if ev == nil {
			dropped++
			continue
		}
		payload := ev.encodedPayload
		if len(payload) == 0 {
			var err error
			payload, err = json.Marshal(ev)
			if err != nil {
				dropped++
				continue
			}
		}
		ihBytes, err := json.Marshal(itemHeader{
			Type:        "event",
			ContentType: "application/json",
			Length:      len(payload),
		})
		if err != nil {
			dropped++
			continue
		}
		itemSize := len(ihBytes) + 1 + len(payload) + 1
		// Compute worst-case envelope header size (single-item includes event_id).
		singleHdrBytes, err := json.Marshal(envelopeHeader{EventID: ev.EventID, SentAt: sentAt, SDK: sdk})
		if err != nil {
			dropped++
			continue
		}
		if len(singleHdrBytes)+1+itemSize > maxEnvelopeRawBytes {
			// Single event exceeds 900 KiB limit; account explicitly in DroppedCount (CTO #84).
			dropped++
			continue
		}
		items = append(items, serializedItem{
			eventID: ev.EventID,
			itemHdr: ihBytes,
			payload: payload,
			size:    itemSize,
		})
	}

	if len(items) == 0 {
		return nil, dropped, nil
	}

	// Partition serialized items into chunks where each uncompressed envelope <= maxEnvelopeRawBytes.
	var envelopes []encodedEnvelope
	start := 0
	for start < len(items) {
		end := start
		// Measure header with event_id reserved so single-event envelopes fit safely.
		hdrBytes, err := json.Marshal(envelopeHeader{EventID: items[start].eventID, SentAt: sentAt, SDK: sdk})
		if err != nil {
			return nil, dropped, err
		}
		curSize := len(hdrBytes) + 1
		for end < len(items) {
			if end > start && curSize+items[end].size > maxEnvelopeRawBytes {
				break
			}
			curSize += items[end].size
			end++
		}

		chunk := items[start:end]
		hdr := envelopeHeader{SentAt: sentAt, SDK: sdk}
		if len(chunk) == 1 && chunk[0].eventID != "" {
			hdr.EventID = chunk[0].eventID
		}
		actualHdr, err := json.Marshal(hdr)
		if err != nil {
			return nil, dropped, err
		}

		var raw bytes.Buffer
		raw.Grow(curSize)
		raw.Write(actualHdr)
		raw.WriteByte('\n')
		for _, it := range chunk {
			raw.Write(it.itemHdr)
			raw.WriteByte('\n')
			raw.Write(it.payload)
			raw.WriteByte('\n')
		}

		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		if _, err := zw.Write(raw.Bytes()); err != nil {
			_ = zw.Close()
			return nil, dropped, err
		}
		if err := zw.Close(); err != nil {
			return nil, dropped, err
		}
		envelopes = append(envelopes, encodedEnvelope{
			body:  compressed.Bytes(),
			count: len(chunk),
		})
		start = end
	}

	return envelopes, dropped, nil
}
