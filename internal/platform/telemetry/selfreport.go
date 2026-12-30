package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/getsentry/sentry-go"

	"github.com/Yhanko/vigia/internal/platform/redaction"
)

const (
	// Self-reported events are ingested by Vigia itself. If ingestion is what
	// fails, each report could cause another error; the budget breaks the loop.
	selfReportBurst     = 10
	selfReportPerMinute = 10

	selfReportMaxErrorLen = 2048
)

// SelfReporter sends the platform's own error logs to a Vigia project
// (dogfooding, README §14.3) with the official Sentry Go SDK. It never
// replaces the external watchdog, which must not depend on Vigia.
type SelfReporter struct {
	client *sentry.Client
	budget *tokenBudget
}

// NewSelfReporter validates dsn and builds the client. An empty dsn returns
// nil, and a nil reporter is a valid disabled reporter.
func NewSelfReporter(dsn, service, version, env string) (*SelfReporter, error) {
	return newSelfReporter(dsn, service, version, env, nil, time.Now)
}

func newSelfReporter(dsn, service, version, env string, tr sentry.Transport, now func() time.Time) (*SelfReporter, error) {
	if dsn = strings.TrimSpace(dsn); dsn == "" {
		return nil, nil
	}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:              dsn,
		Release:          version,
		Environment:      env,
		ServerName:       service, // never the hostname
		AttachStacktrace: true,
		MaxBreadcrumbs:   -1,
		Transport:        tr,
		Integrations:     func([]sentry.Integration) []sentry.Integration { return nil },
	})
	if err != nil {
		// The SDK error quotes the DSN.
		return nil, errors.New("invalid self-monitoring DSN")
	}
	return &SelfReporter{client: client, budget: newTokenBudget(now)}, nil
}

// Close flushes pending events for at most timeout.
func (s *SelfReporter) Close(timeout time.Duration) {
	if s == nil {
		return
	}
	s.client.Flush(timeout)
}

// Handler wraps next so error-level records are also reported.
func (s *SelfReporter) Handler(next slog.Handler) slog.Handler {
	if s == nil {
		return next
	}
	return &reportHandler{Handler: next, reporter: s}
}

type reportHandler struct {
	slog.Handler
	reporter *SelfReporter
	attrs    []slog.Attr
}

// reportedAttrs is the allowlist of attributes that leave the log line. Every
// other attribute may hold customer data and stays in the local log.
var reportedAttrs = map[string]bool{"error": true, "error_code": true, "kind": true, "queue": true, "role": true, "check": true, "method": true, "panic": true}

func (h *reportHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		h.reporter.report(r, h.attrs)
	}
	return h.Handler.Handle(ctx, r)
}

func (h *reportHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &reportHandler{
		Handler:  h.Handler.WithAttrs(attrs),
		reporter: h.reporter,
		attrs:    append(append([]slog.Attr(nil), h.attrs...), attrs...),
	}
}

func (h *reportHandler) WithGroup(name string) slog.Handler {
	return &reportHandler{Handler: h.Handler.WithGroup(name), reporter: h.reporter, attrs: h.attrs}
}

func (s *SelfReporter) report(r slog.Record, attrs []slog.Attr) {
	if !s.budget.take() {
		return
	}
	tags := map[string]string{}
	var detail string
	collect := func(a slog.Attr) bool {
		if !reportedAttrs[a.Key] {
			return true
		}
		v := a.Value.Resolve()
		text := v.String()
		if v.Kind() == slog.KindAny {
			text = fmt.Sprint(v.Any())
		}
		text = redaction.ScrubString(text)
		if a.Key == "error" || a.Key == "panic" {
			if len(text) > selfReportMaxErrorLen {
				text = strings.ToValidUTF8(text[:selfReportMaxErrorLen], "")
			}
			detail = text
			return true
		}
		tags[a.Key] = text
		return true
	}
	for _, a := range attrs {
		collect(a)
	}
	r.Attrs(collect)

	ev := s.client.EventFromMessage(r.Message, sentry.LevelError)
	// Log messages are constants, so they group better than error texts.
	ev.Fingerprint = []string{r.Message, tags["error_code"], tags["kind"]}
	ev.Tags = tags
	if detail != "" {
		ev.Contexts = map[string]sentry.Context{"error": {"detail": detail}}
	}
	s.client.CaptureEvent(ev, nil, nil)
}

type tokenBudget struct {
	mu     sync.Mutex
	now    func() time.Time
	tokens float64
	last   time.Time
}

func newTokenBudget(now func() time.Time) *tokenBudget {
	return &tokenBudget{now: now, tokens: selfReportBurst, last: now()}
}

func (b *tokenBudget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.tokens = min(selfReportBurst, b.tokens+now.Sub(b.last).Minutes()*selfReportPerMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
