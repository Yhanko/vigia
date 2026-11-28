package electrosoftware_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/whatsapp/electrosoftware"
)

func TestElectroSoftwareSenderContract(t *testing.T) {
	const testKey = "es-secret-apikey-value"
	dest := port.Destination{
		Channel: port.ChannelWhatsApp,
		Address: "+244923456789",
		Label:   "+244***6789",
	}

	newWithHandler := func(t *testing.T, fn http.HandlerFunc) (port.Sender, port.Destination) {
		t.Helper()
		srv := httptest.NewServer(fn)
		t.Cleanup(srv.Close)
		s, err := electrosoftware.New(electrosoftware.Config{
			BaseURL:              srv.URL,
			Instance:             "vigia-prod",
			APIKey:               testKey,
			Timeout:              2 * time.Second,
			MinSendInterval:      time.Millisecond,
			AllowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatalf("electrosoftware.New: %v", err)
		}
		return s, dest
	}

	porttest.RunSenderContract(t, porttest.SenderFactory{
		SecretSubstrings: []string{testKey},
		NewOK: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/message/sendText/vigia-prod" {
					t.Errorf("unexpected path %q (only sendText allowed)", r.URL.Path)
				}
				if r.Header.Get("apikey") != testKey {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"key":{"id":"wa-msg-101"}}`))
			})
		},
		NewRateLimited: func(t *testing.T, retryAfter time.Duration) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusTooManyRequests)
			})
		},
		NewTransientError: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			})
		},
		NewPermanentError: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
			})
		},
		NewInvalidDestination: func(t *testing.T) (port.Sender, port.Destination) {
			s, _ := newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			return s, port.Destination{Channel: port.ChannelWhatsApp, Address: "not-a-phone"}
		},
		NewSlow: func(t *testing.T, delay time.Duration) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(delay):
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"key":{"id":"wa-slow"}}`))
				case <-r.Context().Done():
				}
			})
		},
	})
}

func TestElectroSoftwareInboundContract(t *testing.T) {
	const tok = "secret-path-token-32bytes"
	payload := []byte(`{"event":"messages.upsert","instance":"vigia-prod","data":{"key":{"id":"m1","remoteJid":"244923456789@s.whatsapp.net","fromMe":false},"message":{"conversation":"VIGIA 482910"}}}`)

	porttest.RunInboundContract(t, porttest.InboundFactory{
		NewHandler: func(t *testing.T) port.InboundHandler {
			t.Helper()
			h, err := electrosoftware.NewInbound(electrosoftware.Config{
				Instance:     "vigia-prod",
				WebhookToken: tok,
			})
			if err != nil {
				t.Fatalf("NewInbound: %v", err)
			}
			return h
		},
		ValidRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/whatsapp/electrosoftware/webhook/"+tok, bytes.NewReader(payload))
			return req, payload
		},
		InvalidAuthRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/whatsapp/electrosoftware/webhook/wrong-token", bytes.NewReader(payload))
			return req, payload
		},
		MalformedBody: func(t *testing.T) []byte {
			return []byte(`{malformed`)
		},
	})
}

func TestElectroSoftwareADR018Safeguards(t *testing.T) {
	// 1. Host allowlist & https-only enforcement + CTO #68 staging/production startup refusal.
	for _, badURL := range []string{
		"http://api.electrosoftwares.com",
		"https://api.electrosoftwares.com",
		"https://app.electrosoftwares.com",
		"https://evolution.electrosoftwares.com",
		"https://evil.attacker.com",
		"https://169.254.169.254",
	} {
		if _, err := electrosoftware.New(electrosoftware.Config{
			AppEnv:   "development",
			BaseURL:  badURL,
			Instance: "vigia",
			APIKey:   "k",
		}); err == nil {
			t.Fatalf("expected startup rejection for unconfirmed URL %q", badURL)
		}
	}

	// CTO #68: staging and production MUST refuse to start until ElectroSoftware confirms host in writing.
	for _, env := range []string{"staging", "production"} {
		if _, err := electrosoftware.New(electrosoftware.Config{
			AppEnv:               env,
			BaseURL:              "http://127.0.0.1:8080",
			Instance:             "vigia",
			APIKey:               "k",
			AllowLoopbackForTest: true,
		}); err == nil || !strings.Contains(err.Error(), "CTO #68") {
			t.Fatalf("expected New to refuse startup in %s, got %v", env, err)
		}
		if _, err := electrosoftware.NewInbound(electrosoftware.Config{
			AppEnv:       env,
			Instance:     "vigia",
			WebhookToken: "secret-tok",
		}); err == nil || !strings.Contains(err.Error(), "CTO #68") {
			t.Fatalf("expected NewInbound to refuse startup in %s, got %v", env, err)
		}
	}

	// 2. Redirect refusal, response without key.id, HealthChecker open vs close, and text sanitization.
	var gotPayload map[string]string
	state := "open"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/instance/connectionState/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"instance":{"state":"` + state + `"}}`))
		case r.URL.Path == "/message/sendText/redir":
			w.Header().Set("Location", "https://evil.example")
			w.WriteHeader(http.StatusFound)
		default:
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`)) // no key.id
		}
	}))
	defer srv.Close()

	s, err := electrosoftware.New(electrosoftware.Config{
		BaseURL:              srv.URL,
		Instance:             "vigia-prod",
		APIKey:               "k",
		MinSendInterval:      time.Millisecond,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	caps := s.Capabilities()
	if caps.OptInMode != port.OptInUserInitiated || caps.DeliveryReceipts || caps.MaxPerMinute != 20 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Send without key.id succeeds with empty ProviderMessageID & neutralized formatting.
	res, err := s.Send(context.Background(), port.Destination{
		Channel: port.ChannelWhatsApp,
		Address: "+244923000111",
	}, port.OutboundMessage{
		TextBody: "Alert *bold* _italic_ ~strike~ `code`\x00",
	})
	if err != nil || res.ProviderMessageID != "" {
		t.Fatalf("Send without key.id: res=%+v err=%v", res, err)
	}
	if gotPayload["number"] != "244923000111" {
		t.Fatalf("expected E.164 digits only, got %q", gotPayload["number"])
	}
	if strings.ContainsAny(gotPayload["text"], "*_~`\x00") {
		t.Fatalf("formatting/control chars not neutralized: %q", gotPayload["text"])
	}

	// HealthChecker open -> Healthy=true; close -> Healthy=false.
	st, err := s.Health(context.Background())
	if err != nil || !st.Healthy || st.Detail != "open" {
		t.Fatalf("Health(open): %+v err=%v", st, err)
	}
	state = "close"
	st, err = s.Health(context.Background())
	if err != nil || st.Healthy || st.Detail != "close" {
		t.Fatalf("Health(close): %+v err=%v", st, err)
	}

	// Redirect must be blocked (never followed).
	sRedir, _ := electrosoftware.New(electrosoftware.Config{
		BaseURL:              srv.URL,
		Instance:             "redir",
		APIKey:               "k",
		MinSendInterval:      time.Millisecond,
		AllowLoopbackForTest: true,
	})
	if _, err := sRedir.Send(context.Background(), port.Destination{Address: "+244923000111"}, porttest.SampleMessage()); err == nil {
		t.Fatal("expected redirect to be blocked")
	}

	// 3. Webhook negative tests: wrong token -> ErrWebhookNotFound (404), instance mismatch, fromMe, PARAR/STOP, unknown event.
	wh, _ := electrosoftware.NewInbound(electrosoftware.Config{
		Instance:         "vigia-prod",
		WebhookToken:     "cur-tok",
		WebhookTokenPrev: "prev-tok",
	})
	badReq := httptest.NewRequest(http.MethodPost, "/integrations/whatsapp/electrosoftware/webhook/bad", nil)
	if err := wh.Verify(badReq, nil); !errors.Is(err, port.ErrWebhookNotFound) {
		t.Fatalf("expected port.ErrWebhookNotFound (404), got %v", err)
	}
	prevReq := httptest.NewRequest(http.MethodPost, "/integrations/whatsapp/electrosoftware/webhook/prev-tok", nil)
	if err := wh.Verify(prevReq, nil); err != nil {
		t.Fatalf("expected previous rotation token to be accepted: %v", err)
	}

	// Instance mismatch -> error.
	if _, err := wh.Parse([]byte(`{"event":"messages.upsert","instance":"other","data":{}}`)); err == nil {
		t.Fatal("expected error on instance mismatch")
	}
	// fromMe=true -> ignored.
	if evs, err := wh.Parse([]byte(`{"event":"messages.upsert","instance":"vigia-prod","data":{"key":{"id":"1","remoteJid":"244923000111@s.whatsapp.net","fromMe":true},"message":{"conversation":"PARAR"}}}`)); err != nil || len(evs) != 0 {
		t.Fatalf("expected fromMe=true ignored, got evs=%+v err=%v", evs, err)
	}
	// PARAR -> EventOptOut.
	evs, err := wh.Parse([]byte(`{"event":"messages.upsert","instance":"vigia-prod","data":{"key":{"id":"2","remoteJid":"244923000111@s.whatsapp.net","fromMe":false},"message":{"conversation":"parar"}}}`))
	if err != nil || len(evs) != 1 || evs[0].Type != port.EventOptOut {
		t.Fatalf("expected EventOptOut on PARAR, got evs=%+v err=%v", evs, err)
	}
	// Unrelated chat text -> ignored (nothing stored).
	if evs, err := wh.Parse([]byte(`{"event":"messages.upsert","instance":"vigia-prod","data":{"key":{"id":"3","remoteJid":"244923000111@s.whatsapp.net","fromMe":false},"message":{"conversation":"ola bom dia"}}}`)); err != nil || len(evs) != 0 {
		t.Fatalf("expected unrelated message ignored, got evs=%+v err=%v", evs, err)
	}
	// Unknown event -> ignored cleanly.
	if evs, err := wh.Parse([]byte(`{"event":"presence.update","instance":"vigia-prod","data":{}}`)); err != nil || len(evs) != 0 {
		t.Fatalf("expected unknown event ignored, got evs=%+v err=%v", evs, err)
	}
}
