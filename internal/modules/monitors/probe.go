package monitors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	userAgent     = "Vigia-Monitor/1.0"
	maxProbeBody  = 1 << 20 // only read when there is content to look for
	retryInterval = time.Second
)

// Target is what a probe needs to know about a monitor.
type Target struct {
	URL              string
	Method           string
	Timeout          time.Duration
	Retries          int
	ExpectedStatuses []int32
	ExpectedContent  string
	FollowRedirects  bool
}

// Outcome is the result of a check, after its retries.
type Outcome struct {
	Up         bool
	HTTPStatus int // 0 when there was no response
	Latency    time.Duration
	ErrorCode  string // never contains data from the target
	Attempts   int
}

// Doer is satisfied by *ssrf.Client.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Prober makes the HTTP request of a check.
type Prober struct {
	direct, following Doer
	pause             time.Duration
}

// NewProber returns a Prober whose requests all go through the SSRF client.
func NewProber() (*Prober, error) {
	opts := ssrf.Options{Timeout: ssrf.MaxTimeout, MaxResponseBytes: maxProbeBody}
	direct, err := ssrf.NewClient(opts)
	if err != nil {
		return nil, fmt.Errorf("monitors: ssrf client: %w", err)
	}
	opts.AllowRedirects = true
	following, err := ssrf.NewClient(opts)
	if err != nil {
		return nil, fmt.Errorf("monitors: ssrf client: %w", err)
	}
	return &Prober{direct: direct, following: following, pause: retryInterval}, nil
}

// Check probes t, trying again up to t.Retries times while it fails.
func (p *Prober) Check(ctx context.Context, t Target) (Outcome, error) {
	var out Outcome
	for attempt := 1; ; attempt++ {
		out = p.attempt(ctx, t)
		out.Attempts = attempt
		// A blocked address stays blocked: retrying only wastes a slot.
		if out.Up || attempt > t.Retries || out.ErrorCode == ssrf.CodeBlockedAddress {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(p.pause):
		}
		if ctx.Err() != nil {
			break
		}
	}
	// Our own shutdown is not the target's fault.
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	return out, nil
}

func (p *Prober) attempt(ctx context.Context, t Target) Outcome {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	start := time.Now()
	fail := func(status int, code string) Outcome {
		return Outcome{HTTPStatus: status, Latency: time.Since(start), ErrorCode: code}
	}
	req, err := http.NewRequestWithContext(ctx, t.Method, t.URL, nil)
	if err != nil {
		return fail(0, ssrf.CodeInvalidURL)
	}
	req.Header.Set("User-Agent", userAgent)
	client := p.direct
	if t.FollowRedirects {
		client = p.following
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(0, errorCode(err))
	}
	defer func() { _ = resp.Body.Close() }()

	if !statusExpected(resp.StatusCode, t.ExpectedStatuses) {
		return fail(resp.StatusCode, CodeUnexpectedStatus)
	}
	if t.ExpectedContent != "" {
		body, err := ssrf.ReadBody(resp, maxProbeBody)
		if err != nil {
			return fail(resp.StatusCode, errorCode(err))
		}
		if !bytes.Contains(body, []byte(t.ExpectedContent)) {
			return fail(resp.StatusCode, CodeContentMismatch)
		}
	}
	return Outcome{Up: true, HTTPStatus: resp.StatusCode, Latency: time.Since(start)}
}

func statusExpected(got int, want []int32) bool {
	if len(want) == 0 {
		return got >= 200 && got <= 299
	}
	return slices.Contains(want, int32(got)) //nolint:gosec // an HTTP status fits
}

func errorCode(err error) string {
	if code := ssrf.CodeOf(err); code != "" {
		return code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ssrf.CodeTimeout
	}
	return ssrf.CodeConnectFailed
}
