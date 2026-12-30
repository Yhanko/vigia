package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// TestSendErrorClassification: only a forbidden destination is invalid. Trouble
// on the network is temporary and must not disable it (CTO #103).
func TestSendErrorClassification(t *testing.T) {
	local, err := ssrf.NewClientForTests(ssrf.Options{Timeout: 300 * time.Millisecond}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := ssrf.NewClient(ssrf.Options{Timeout: time.Second, RequireHTTPS: true, AllowedPorts: map[uint16]struct{}{443: {}}})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + ln.Addr().String()
	_ = ln.Close()

	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	answer := func(status int, retryAfter string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(status)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	for _, tc := range []struct {
		name     string
		client   *ssrf.Client
		url      string
		want     port.ErrorClass
		min, max time.Duration // accepted RetryAfter
	}{
		{"connection refused", local, refused, port.ErrClassRetryable, 0, 0},
		{"timeout", local, slow.URL, port.ErrClassRetryable, 0, 0},
		{"name does not resolve", local, "https://nothing.invalid", port.ErrClassRetryable, 0, 0},
		{"TLS failure", local, "https" + plain.URL[len("http"):], port.ErrClassRetryable, 0, 0},
		{"forbidden address", strict, "https://127.0.0.1", port.ErrClassInvalidDestination, 0, 0},
		{"forbidden port", strict, "https://example.com:22", port.ErrClassInvalidDestination, 0, 0},
		{"forbidden scheme", strict, "http://example.com", port.ErrClassInvalidDestination, 0, 0},
		{"429 with seconds", local, answer(http.StatusTooManyRequests, "120"), port.ErrClassRetryable, 2 * time.Minute, 2 * time.Minute},
		{"503 with a date", local, answer(http.StatusServiceUnavailable, time.Now().Add(5*time.Minute).UTC().Format(http.TimeFormat)), port.ErrClassRetryable, 4 * time.Minute, 5 * time.Minute},
		{"429 with nonsense", local, answer(http.StatusTooManyRequests, "soon"), port.ErrClassRetryable, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, dest := classificationSender(t, tc.client, tc.url)
			_, err := sender.Send(context.Background(), dest, port.OutboundMessage{Subject: "Alert", IdempotencyKey: "k"})
			var de *port.DeliveryError
			if !errors.As(err, &de) {
				t.Fatalf("Send = %v, want a DeliveryError", err)
			}
			if de.Class != tc.want || de.RetryAfter < tc.min || de.RetryAfter > tc.max {
				t.Errorf("class=%s retryAfter=%s, want %s and %s..%s (%v)", de.Class, de.RetryAfter, tc.want, tc.min, tc.max, err)
			}
		})
	}
}

func classificationSender(t *testing.T, client *ssrf.Client, url string) (port.Sender, port.Destination) {
	t.Helper()
	priv, pub, err := wp.GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{VAPIDPublicKey: pub, VAPIDPrivateKey: priv, Subscriber: "mailto:test@vigia.example"}, client)
	if err != nil {
		t.Fatal(err)
	}
	browser, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return s, port.Destination{Channel: port.ChannelWebPush, Address: `{"endpoint":"` + url + `","keys":{"p256dh":"` +
		b64(browser.PublicKey().Bytes()) + `","auth":"` + b64([]byte("0123456789abcdef")) + `"}}`}
}
