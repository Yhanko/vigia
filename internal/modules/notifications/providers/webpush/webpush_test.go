package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

func TestWebPushSender_NoPII_SSRF_AndAutoRemove410(t *testing.T) {
	privKey, pubKey, err := wp.GenerateVAPIDKeys()
	if err != nil {
		t.Fatalf("GenerateVAPIDKeys: %v", err)
	}

	// Generate valid browser ECDH P-256 + 16-byte auth secret for RFC 8291 encryption.
	browserKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	p256dh := base64.RawURLEncoding.EncodeToString(browserKey.PublicKey().Bytes())
	authB64 := base64.RawURLEncoding.EncodeToString(authSecret)

	t.Run("BuildSafePreview strips PII and rejects external URLs", func(t *testing.T) {
		prev := BuildSafePreview(port.OutboundMessage{
			Subject:  "DB error postgres://admin:hunter2@db:5432/prod",
			TextBody: "User alice@example.ao failed with token=secret123",
			Metadata: map[string]string{
				"severity":     "critical",
				"project":      "billing",
				"relative_url": "https://evil.example/phish",
			},
		})
		b, _ := json.Marshal(prev)
		if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "alice@example.ao") || strings.Contains(string(b), "secret123") {
			t.Fatalf("PII leaked in Web Push preview: %s", string(b))
		}
		if prev.URL != "/" {
			t.Fatalf("external URL not rejected: got %q, want /", prev.URL)
		}
	})

	t.Run("SSRF client blocks private push endpoints", func(t *testing.T) {
		sender, err := New(Config{VAPIDPublicKey: pubKey, VAPIDPrivateKey: privKey, Subscriber: "mailto:test@vigia.ao"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		subCfg := SubscriptionConfig{Endpoint: "https://127.0.0.1/push"}
		subCfg.Keys.P256dh = p256dh
		subCfg.Keys.Auth = authB64
		subBytes, _ := json.Marshal(subCfg)

		_, sErr := sender.Send(context.Background(), port.Destination{
			Channel: port.ChannelWebPush,
			Address: string(subBytes),
		}, port.OutboundMessage{Subject: "Alert"})
		var de *port.DeliveryError
		if !errors.As(sErr, &de) || de.Class != port.ErrClassInvalidDestination {
			t.Fatalf("SSRF block: got %v, want InvalidDestination", sErr)
		}
	})

	t.Run("Sends encrypted VAPID push on 201 and classifies 410 Gone as InvalidDestination for auto-removal", func(t *testing.T) {
		status := http.StatusCreated
		var gotEncoding, gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotEncoding = r.Header.Get("Content-Encoding")
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(status)
		}))
		defer srv.Close()

		testClient, _ := ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
		sender, err := New(Config{VAPIDPublicKey: pubKey, VAPIDPrivateKey: privKey, Subscriber: "mailto:test@vigia.ao"}, testClient)
		if err != nil {
			t.Fatal(err)
		}

		subCfg := SubscriptionConfig{Endpoint: srv.URL + "/push/sub1"}
		subCfg.Keys.P256dh = p256dh
		subCfg.Keys.Auth = authB64
		subBytes, _ := json.Marshal(subCfg)
		dest := port.Destination{Channel: port.ChannelWebPush, Address: string(subBytes)}

		if _, err := sender.Send(context.Background(), dest, port.OutboundMessage{Subject: "CPU high", IdempotencyKey: "wp-1"}); err != nil {
			t.Fatalf("Send 201 failed: %v", err)
		}
		if gotEncoding != "aes128gcm" || !strings.HasPrefix(gotAuth, "vapid ") {
			t.Fatalf("missing WebPush/VAPID headers: encoding=%q auth=%q", gotEncoding, gotAuth)
		}

		status = http.StatusGone
		_, err = sender.Send(context.Background(), dest, port.OutboundMessage{Subject: "CPU high", IdempotencyKey: "wp-2"})
		var de *port.DeliveryError
		if !errors.As(err, &de) || de.Class != port.ErrClassInvalidDestination {
			t.Fatalf("410 Gone: got %v, want InvalidDestination", err)
		}
	})
}
