// Package porttest provides the reusable contract test suite that every
// notification provider adapter MUST run against a local fake server
// (ADR-020 §3.7).
package porttest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

// SenderFactory supplies fresh adapter instances wired to local fake servers for
// each contract scenario. Optional scenarios may be left nil when not applicable
// to a protocol (e.g. SMTP has no HTTP 429 Retry-After header).
type SenderFactory struct {
	NewOK                 func(t *testing.T) (port.Sender, port.Destination)
	NewRateLimited        func(t *testing.T, retryAfter time.Duration) (port.Sender, port.Destination)
	NewTransientError     func(t *testing.T) (port.Sender, port.Destination)
	NewPermanentError     func(t *testing.T) (port.Sender, port.Destination)
	NewInvalidDestination func(t *testing.T) (port.Sender, port.Destination)
	NewSlow               func(t *testing.T, delay time.Duration) (port.Sender, port.Destination)
	// SecretSubstrings lists secret values (tokens, passwords) that MUST NEVER
	// appear in returned error strings.
	SecretSubstrings []string
}

// SampleMessage returns a neutral rendered OutboundMessage for contract tests.
func SampleMessage() port.OutboundMessage {
	return port.OutboundMessage{
		IdempotencyKey:  "alert:contract-test-1",
		TemplateID:      "alert",
		TemplateVersion: "v1",
		Subject:         "[Vigia][Checkout/production] new_issue: Timeout",
		TextBody:        "Alerta Vigia (new_issue)\nProjecto: Checkout\nErro: Timeout\n",
		HTMLBody:        "<b>Vigia · new_issue</b>\n<b>Erro:</b> Timeout",
		TriggeredAt:     time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	}
}

// RunSenderContract verifies the ADR-020 §3.7 contract for a port.Sender adapter.
func RunSenderContract(t *testing.T, f SenderFactory) {
	t.Helper()
	if f.NewOK == nil {
		t.Fatal("porttest: SenderFactory.NewOK is required")
	}

	t.Run("metadata_and_successful_send", func(t *testing.T) {
		sender, dest := f.NewOK(t)
		if sender.Channel() == "" {
			t.Fatal("Channel() must be non-empty")
		}
		if strings.TrimSpace(sender.Provider()) == "" {
			t.Fatal("Provider() must be non-empty")
		}
		caps := sender.Capabilities()
		if caps.MaxBodyRunes < 0 || caps.MaxPerMinute < 0 {
			t.Fatalf("Capabilities() must not have negative limits: %+v", caps)
		}

		res, err := sender.Send(context.Background(), dest, SampleMessage())
		if err != nil {
			t.Fatalf("Send(OK) unexpected error: %v", err)
		}
		if strings.TrimSpace(res.ProviderMessageID) == "" {
			t.Fatal("Send(OK) must return a non-empty ProviderMessageID")
		}
	})

	if f.NewRateLimited != nil {
		t.Run("rate_limited_is_retryable_with_retry_after", func(t *testing.T) {
			sender, dest := f.NewRateLimited(t, 7*time.Second)
			_, err := sender.Send(context.Background(), dest, SampleMessage())
			if err == nil {
				t.Fatal("expected error on rate limit")
			}
			assertNoSecretLeak(t, err, dest.Address, f.SecretSubstrings)
			class, _, retryAfter := port.ClassifyError(err)
			if class != port.ErrClassRetryable {
				t.Fatalf("expected ErrClassRetryable on rate limit, got %q (%v)", class, err)
			}
			if retryAfter <= 0 {
				t.Fatalf("expected positive RetryAfter on rate limit, got %v", retryAfter)
			}
		})
	}

	if f.NewTransientError != nil {
		t.Run("transient_error_is_retryable", func(t *testing.T) {
			sender, dest := f.NewTransientError(t)
			_, err := sender.Send(context.Background(), dest, SampleMessage())
			if err == nil {
				t.Fatal("expected error on transient failure")
			}
			assertNoSecretLeak(t, err, dest.Address, f.SecretSubstrings)
			class, _, _ := port.ClassifyError(err)
			if class != port.ErrClassRetryable {
				t.Fatalf("expected ErrClassRetryable on transient error, got %q (%v)", class, err)
			}
		})
	}

	if f.NewPermanentError != nil {
		t.Run("permanent_error_is_not_retried", func(t *testing.T) {
			sender, dest := f.NewPermanentError(t)
			_, err := sender.Send(context.Background(), dest, SampleMessage())
			if err == nil {
				t.Fatal("expected error on permanent failure")
			}
			assertNoSecretLeak(t, err, dest.Address, f.SecretSubstrings)
			class, _, _ := port.ClassifyError(err)
			if class != port.ErrClassPermanent {
				t.Fatalf("expected ErrClassPermanent on permanent error, got %q (%v)", class, err)
			}
		})
	}

	if f.NewInvalidDestination != nil {
		t.Run("invalid_destination_classified", func(t *testing.T) {
			sender, dest := f.NewInvalidDestination(t)
			_, err := sender.Send(context.Background(), dest, SampleMessage())
			if err == nil {
				t.Fatal("expected error on invalid destination")
			}
			assertNoSecretLeak(t, err, dest.Address, f.SecretSubstrings)
			class, _, _ := port.ClassifyError(err)
			if class != port.ErrClassInvalidDestination {
				t.Fatalf("expected ErrClassInvalidDestination, got %q (%v)", class, err)
			}
		})
	}

	if f.NewSlow != nil {
		t.Run("respects_context_deadline", func(t *testing.T) {
			sender, dest := f.NewSlow(t, 2*time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err := sender.Send(ctx, dest, SampleMessage())
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("expected error when context deadline expires")
			}
			if elapsed > 1*time.Second {
				t.Fatalf("adapter ignored context deadline: elapsed=%v", elapsed)
			}
			assertNoSecretLeak(t, err, dest.Address, f.SecretSubstrings)
			class, _, _ := port.ClassifyError(err)
			if class != port.ErrClassRetryable {
				t.Fatalf("expected ErrClassRetryable on deadline exceeded, got %q (%v)", class, err)
			}
			// Also verify already-canceled context fails immediately.
			canceledCtx, cancelNow := context.WithCancel(context.Background())
			cancelNow()
			_, cErr := sender.Send(canceledCtx, dest, SampleMessage())
			if cErr == nil {
				t.Fatal("expected error on already-canceled context")
			}
			var de *port.DeliveryError
			if !errors.As(cErr, &de) {
				t.Fatalf("expected *port.DeliveryError, got %T", cErr)
			}
		})
	}
}

// InboundFactory supplies a port.InboundHandler and sample requests for contract tests.
type InboundFactory struct {
	NewHandler         func(t *testing.T) port.InboundHandler
	ValidRequest       func(t *testing.T) (*http.Request, []byte)
	InvalidAuthRequest func(t *testing.T) (*http.Request, []byte)
	MalformedBody      func(t *testing.T) []byte
}

// RunInboundContract verifies the ADR-020 §3.6 & §3.7 contract for a port.InboundHandler.
func RunInboundContract(t *testing.T, f InboundFactory) {
	t.Helper()
	h := f.NewHandler(t)

	t.Run("route_follows_adr020_convention", func(t *testing.T) {
		wantPrefix := fmt.Sprintf("/integrations/%s/%s/", h.Channel(), h.Provider())
		if !strings.HasPrefix(h.Route(), wantPrefix) {
			t.Fatalf("Route() = %q, must start with %q (ADR-020 §3.6)", h.Route(), wantPrefix)
		}
	})

	t.Run("verify_rejects_invalid_and_accepts_valid", func(t *testing.T) {
		badReq, badBody := f.InvalidAuthRequest(t)
		if err := h.Verify(badReq, badBody); err == nil {
			t.Fatal("Verify() must reject invalid/missing credentials")
		}
		okReq, okBody := f.ValidRequest(t)
		if err := h.Verify(okReq, okBody); err != nil {
			t.Fatalf("Verify() rejected valid request: %v", err)
		}
	})

	t.Run("parse_normalizes_and_is_idempotent", func(t *testing.T) {
		_, okBody := f.ValidRequest(t)
		ev1, err := h.Parse(okBody)
		if err != nil {
			t.Fatalf("Parse(valid) unexpected error: %v", err)
		}
		if len(ev1) == 0 {
			t.Fatal("Parse(valid) returned zero events")
		}
		for _, ev := range ev1 {
			if ev.Type == "" || ev.Channel != h.Channel() || ev.Provider != h.Provider() {
				t.Fatalf("event missing normalized metadata: %+v", ev)
			}
		}
		// Repeated parsing of the same webhook payload must be deterministic/idempotent.
		ev2, err := h.Parse(okBody)
		if err != nil {
			t.Fatalf("Parse(repeat) unexpected error: %v", err)
		}
		if len(ev2) != len(ev1) || ev2[0].Type != ev1[0].Type || ev2[0].Token != ev1[0].Token {
			t.Fatalf("Parse() not idempotent: first=%+v second=%+v", ev1, ev2)
		}
	})

	t.Run("parse_rejects_malformed_body", func(t *testing.T) {
		if _, err := h.Parse(f.MalformedBody(t)); err == nil {
			t.Fatal("Parse(malformed) must return an error")
		}
	})
}

func assertNoSecretLeak(t *testing.T, err error, destAddr string, secrets []string) {
	t.Helper()
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("SECURITY: secret leaked in error string: %q", msg)
		}
	}
	if destAddr != "" && strings.Contains(destAddr, "@") && strings.Contains(msg, destAddr) {
		t.Fatalf("SECURITY: full destination address leaked in error string: %q", msg)
	}
}
