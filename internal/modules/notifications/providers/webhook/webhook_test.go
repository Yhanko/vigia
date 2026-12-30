package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

func TestWebhookSender_SignVerifyRotateAndSSRF(t *testing.T) {
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	fakeClk := clock.NewFake(now)

	t.Run("production SSRF client blocks loopback, private IP, and cloud metadata", func(t *testing.T) {
		sender, err := New(nil, fakeClk)
		if err != nil {
			t.Fatalf("New default sender: %v", err)
		}
		for _, target := range []string{
			"https://127.0.0.1/hook",
			"https://169.254.169.254/latest/meta-data/",
			"https://10.0.0.5/internal",
			"http://example.com/non-https",
		} {
			cfgJSON, _ := json.Marshal(DestConfig{URL: target, SigningKey: "whsec_test123"})
			_, sErr := sender.Send(context.Background(), port.Destination{
				Channel: port.ChannelWebhook,
				Address: string(cfgJSON),
			}, port.OutboundMessage{IdempotencyKey: "ev-1", Subject: "Alert", TextBody: "CPU high"})
			if sErr == nil {
				t.Fatalf("target %q: expected SSRF block, got nil", target)
			}
			var de *port.DeliveryError
			if !errors.As(sErr, &de) || de.Class != port.ErrClassInvalidDestination {
				t.Fatalf("target %q: got %v, want InvalidDestination error", target, sErr)
			}
		}
	})

	t.Run("Challenge-Echo verification succeeds on matching echo and fails on mismatch", func(t *testing.T) {
		secret, err := GenerateSigningSecret()
		if err != nil {
			t.Fatal(err)
		}
		mismatch := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			ts := r.Header.Get(HeaderTimestamp)
			sig := r.Header.Get(HeaderSignature)
			if !VerifySignature(sig, secret, ts, raw) {
				http.Error(w, "bad signature", http.StatusUnauthorized)
				return
			}
			var in struct {
				Type      string `json:"type"`
				Challenge string `json:"challenge"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Type != "vigia.challenge" || in.Challenge == "" {
				http.Error(w, "bad challenge", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			respChallenge := in.Challenge
			if mismatch {
				respChallenge = "wrong"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": respChallenge})
		}))
		defer srv.Close()

		testClient, err := ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
		if err != nil {
			t.Fatal(err)
		}
		sender, err := New(testClient, fakeClk)
		if err != nil {
			t.Fatal(err)
		}

		if err := sender.VerifyChallenge(context.Background(), DestConfig{URL: srv.URL, SigningKey: secret}); err != nil {
			t.Fatalf("VerifyChallenge valid: %v", err)
		}
		mismatch = true
		if err := sender.VerifyChallenge(context.Background(), DestConfig{URL: srv.URL, SigningKey: secret}); err == nil {
			t.Fatal("VerifyChallenge mismatch: expected error, got nil")
		}
	})

	t.Run("Send signs with HMAC-SHA256, supports rotated secret, and classifies 410/500", func(t *testing.T) {
		oldSecret, _ := GenerateSigningSecret()
		newSecret, _ := GenerateSigningSecret()
		status := http.StatusOK
		var gotHeaders http.Header
		var gotBody []byte

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeaders = r.Header.Clone()
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(status)
		}))
		defer srv.Close()

		testClient, _ := ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
		sender, _ := New(testClient, fakeClk)

		cfgJSON, _ := json.Marshal(DestConfig{URL: srv.URL, SigningKey: newSecret, PrevSigningKey: oldSecret, PrevKeyExpiresAt: now.Add(time.Hour)})
		dest := port.Destination{Channel: port.ChannelWebhook, Address: string(cfgJSON)}
		msg := port.OutboundMessage{
			IdempotencyKey: "evt-123",
			Subject:        "CPU critical",
			TextBody:       "Host srv-01 above 90%",
			TriggeredAt:    now,
		}

		res, err := sender.Send(context.Background(), dest, msg)
		if err != nil || res.ProviderMessageID != "evt-123" {
			t.Fatalf("Send 200: res=%+v err=%v", res, err)
		}
		if gotHeaders.Get(HeaderEventID) != "evt-123" {
			t.Fatalf("X-Vigia-Event-Id = %q", gotHeaders.Get(HeaderEventID))
		}
		ts := gotHeaders.Get(HeaderTimestamp)
		sig := gotHeaders.Get(HeaderSignature)
		if !VerifySignature(sig, newSecret, ts, gotBody) || !VerifySignature(sig, oldSecret, ts, gotBody) {
			t.Fatalf("dual-secret rotation verification failed: sig=%q", sig)
		}
		if VerifySignature(sig, "wrong-secret", ts, gotBody) {
			t.Fatal("wrong secret unexpectedly verified")
		}

		status = http.StatusGone
		_, err = sender.Send(context.Background(), dest, msg)
		var de *port.DeliveryError
		if !errors.As(err, &de) || de.Class != port.ErrClassInvalidDestination {
			t.Fatalf("410 status: got %v, want InvalidDestination", err)
		}

		status = http.StatusServiceUnavailable
		_, err = sender.Send(context.Background(), dest, msg)
		if !errors.As(err, &de) || de.Class != port.ErrClassRetryable {
			t.Fatalf("503 status: got %v, want Retryable", err)
		}
		_ = strings.TrimSpace("")
	})
}
