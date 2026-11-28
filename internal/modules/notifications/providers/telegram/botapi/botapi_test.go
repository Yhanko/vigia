package botapi_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/telegram/botapi"
)

func TestTelegramBotAPIContract(t *testing.T) {
	const testBotToken = "fake-bot-token-for-contract-test"
	dest := port.Destination{
		Channel: port.ChannelTelegram,
		Address: "987654321",
		Label:   "Telegram",
	}

	newWithHandler := func(t *testing.T, fn http.HandlerFunc) (port.Sender, port.Destination) {
		t.Helper()
		srv := httptest.NewServer(fn)
		t.Cleanup(srv.Close)
		s, err := botapi.New(botapi.Config{BotToken: testBotToken, BaseURL: srv.URL, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("botapi.New: %v", err)
		}
		return s, dest
	}

	porttest.RunSenderContract(t, porttest.SenderFactory{
		SecretSubstrings: []string{testBotToken},
		NewOK: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":4242}}`))
			})
		},
		NewRateLimited: func(t *testing.T, retryAfter time.Duration) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = fmt.Fprintf(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":%d}}`, int(retryAfter.Seconds()))
			})
		},
		NewTransientError: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":502}`))
			})
		},
		NewPermanentError: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":400}`))
			})
		},
		NewInvalidDestination: func(t *testing.T) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked"}`))
			})
		},
		NewSlow: func(t *testing.T, delay time.Duration) (port.Sender, port.Destination) {
			return newWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(delay):
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
				case <-r.Context().Done():
				}
			})
		},
	})
}

func TestTelegramBotAPIInboundContract(t *testing.T) {
	const secret = "test-webhook-secret-token"
	validPayload := []byte(`{"message":{"text":"/start tok-abc-123","date":1764331200,"chat":{"id":987654321,"type":"private","title":"Alice"}}}`)

	porttest.RunInboundContract(t, porttest.InboundFactory{
		NewHandler: func(t *testing.T) port.InboundHandler {
			t.Helper()
			h, err := botapi.NewInbound(secret)
			if err != nil {
				t.Fatalf("botapi.NewInbound: %v", err)
			}
			return h
		},
		ValidRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/telegram/botapi/webhook", bytes.NewReader(validPayload))
			req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
			return req, validPayload
		},
		InvalidAuthRequest: func(t *testing.T) (*http.Request, []byte) {
			req := httptest.NewRequest(http.MethodPost, "/integrations/telegram/botapi/webhook", bytes.NewReader(validPayload))
			req.Header.Set("X-Telegram-Bot-Api-Secret-Token", "wrong-secret")
			return req, validPayload
		},
		MalformedBody: func(t *testing.T) []byte {
			return []byte(`{not valid json`)
		},
	})
}
