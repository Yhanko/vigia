package brevo_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/brevo"
)

func TestBrevoInboundContract(t *testing.T) {
	const token = "brevo-test-bearer-token-32bytes"
	payload := []byte(`{"event":"hard_bounce","email":"user@example.com","message-id":"<abc@vigia.ao>","ts_event":1764331200,"reason":"550 user unknown"}`)

	porttest.RunInboundContract(t, porttest.InboundFactory{
		NewHandler: func(t *testing.T) port.InboundHandler {
			t.Helper()
			h, err := brevo.NewInbound(brevo.Config{WebhookToken: token})
			if err != nil {
				t.Fatalf("brevo.NewInbound: %v", err)
			}
			return h
		},
		ValidRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/email/brevo/events", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer "+token)
			return req, payload
		},
		InvalidAuthRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/email/brevo/events", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer wrong-token")
			return req, payload
		},
		MalformedBody: func(t *testing.T) []byte {
			return []byte(`{bad json`)
		},
	})
}

func TestBrevoEventNormalizationAndLoadConfig(t *testing.T) {
	h, err := brevo.NewInbound(brevo.Config{WebhookToken: "tok"})
	if err != nil {
		t.Fatalf("NewInbound: %v", err)
	}

	batch := []byte(`[
		{"event":"hard_bounce","email":"A@EXAMPLE.COM","message-id":"m1","ts_event":1764331200},
		{"event":"invalid_email","email":"b@example.com","message-id":"m2"},
		{"event":"blocked","email":"c@example.com","message-id":"m3"},
		{"event":"soft_bounce","email":"d@example.com","message-id":"m4"},
		{"event":"spam","email":"e@example.com","message-id":"m5"},
		{"event":"unsubscribed","email":"f@example.com","message-id":"m6"},
		{"event":"delivered","email":"g@example.com","message-id":"m7"},
		{"event":"opened","email":"ignored@example.com","message-id":"m8"}
	]`)

	events, err := h.Parse(batch)
	if err != nil {
		t.Fatalf("Parse batch: %v", err)
	}
	want := []port.InboundEventType{
		port.EventBouncedHard,
		port.EventBouncedHard,
		port.EventBouncedHard,
		port.EventBouncedSoft,
		port.EventComplaint,
		port.EventUnsubscribed,
		port.EventDelivered,
	}
	if len(events) != len(want) {
		t.Fatalf("expected %d normalized events (opened ignored), got %d", len(want), len(events))
	}
	for i, w := range want {
		if events[i].Type != w {
			t.Fatalf("event[%d].Type = %q, want %q", i, events[i].Type, w)
		}
	}
	if events[0].Address != "a@example.com" {
		t.Fatalf("expected lowercased email, got %q", events[0].Address)
	}

	// LoadConfig validation.
	if _, err := brevo.LoadConfig(nil, func(string) (string, error) { return "", nil }); err == nil {
		t.Fatal("expected error when BREVO_WEBHOOK_TOKEN_FILE is empty")
	}
	cfg, err := brevo.LoadConfig(nil, func(k string) (string, error) {
		if k == "BREVO_WEBHOOK_TOKEN_FILE" {
			return "secret-token", nil
		}
		return "", nil
	})
	if err != nil || cfg.WebhookToken != "secret-token" {
		t.Fatalf("LoadConfig valid: cfg=%+v err=%v", cfg, err)
	}
}
