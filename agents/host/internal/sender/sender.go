// Package sender delivers queued samples to the Vigia ingestion API.
package sender

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/Yhanko/vigia/agents/host/internal/config"
	"github.com/Yhanko/vigia/agents/host/internal/queue"
)

const (
	batchSize      = 500 // INGEST_MAX_BATCH_ITEMS (ADR-007 §3.2)
	requestTimeout = 15 * time.Second
	baseBackoff    = 5 * time.Second
	maxBackoff     = 5 * time.Minute
	// maxRetryAfter keeps a wrong or hostile header from silencing the agent.
	maxRetryAfter = time.Hour
	maxDrainBytes = 64 << 10
)

// StatusError is a non-2xx answer. It never carries the response body.
type StatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *StatusError) Error() string { return fmt.Sprintf("sender: server answered %d", e.Status) }

// Sender posts batches and tracks the retry backoff. Not safe for concurrent use.
type Sender struct {
	cfg      config.Config
	version  string
	client   *http.Client
	failures int
}

// New builds a Sender. Proxies from the environment are honoured; redirects are
// not, because the request carries the credential.
func New(cfg config.Config, version string) *Sender {
	return &Sender{cfg: cfg, version: version, client: &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     cfg.TLS,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: requestTimeout,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConns:        1,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type wireMetric struct {
	EventID   string            `json:"event_id"`
	Name      string            `json:"name"`
	Value     float64           `json:"value"`
	Type      string            `json:"type"`
	Unit      string            `json:"unit,omitempty"`
	Timestamp string            `json:"occurred_at"`
	Labels    map[string]string `json:"labels"`
}

type wireBatch struct {
	SchemaVersion int          `json:"schema_version"`
	Metrics       []wireMetric `json:"metrics"`
}

// Flush sends batches until the queue is empty or a request fails. The returned
// delay is how long to wait before trying again; it is zero on success.
func (s *Sender) Flush(ctx context.Context, q *queue.Queue, now time.Time) (time.Duration, error) {
	for {
		items := q.Peek(batchSize, now)
		if len(items) == 0 {
			s.failures = 0
			return 0, nil
		}
		err := s.post(ctx, items)
		var se *StatusError
		switch {
		case err == nil:
			s.failures = 0
			q.Remove(items)
		case errors.As(err, &se) && (se.Status == http.StatusBadRequest || se.Status == http.StatusRequestEntityTooLarge || se.Status == http.StatusUnprocessableEntity):
			// The same content will always be refused: drop it, or it would block
			// every later sample.
			q.Remove(items)
			return s.backoff(0), fmt.Errorf("%w; %d samples discarded", err, len(items))
		case errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden):
			return maxBackoff, err
		case errors.As(err, &se):
			return s.backoff(se.RetryAfter), err
		default:
			return s.backoff(0), err
		}
	}
}

func (s *Sender) post(ctx context.Context, items []queue.Item) error {
	batch := wireBatch{SchemaVersion: 1, Metrics: make([]wireMetric, 0, len(items))}
	for _, it := range items {
		batch.Metrics = append(batch.Metrics, wireMetric{
			EventID: it.EventID, Name: it.Point.Name, Value: it.Point.Value, Type: it.Point.Type,
			Unit: it.Point.Unit, Timestamp: it.Point.Time.UTC().Format(time.RFC3339Nano), Labels: it.Point.Labels,
		})
	}
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	if err := json.NewEncoder(gz).Encode(batch); err != nil {
		return fmt.Errorf("sender: encode batch: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("sender: compress batch: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, &body)
	if err != nil {
		return errors.New("sender: invalid endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+string(s.cfg.IngestKey))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "vigia-agent/"+s.version)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("sender: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &StatusError{Status: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
}

func (s *Sender) backoff(retryAfter time.Duration) time.Duration {
	s.failures = min(s.failures+1, 10)
	d := min(baseBackoff<<(s.failures-1), maxBackoff)
	d = d/2 + rand.N(d/2+1) //nolint:gosec // G404: jitter, not a secret
	return max(d, retryAfter)
}

func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 {
		return 0
	}
	if secs > int(maxRetryAfter/time.Second) {
		return maxRetryAfter
	}
	return time.Duration(secs) * time.Second
}
