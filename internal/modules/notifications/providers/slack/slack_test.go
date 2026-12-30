package slack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

func TestValidateWebhookURL(t *testing.T) {
	t.Parallel()

	if err := ValidateWebhookURL("https://hooks.slack.com/services/T00/B00/XXX", false); err != nil {
		t.Fatalf("valid Slack URL rejected: %v", err)
	}
	if err := ValidateWebhookURL("https://hooks.slack-gov.com/services/T00/B00/XXX", false); err != nil {
		t.Fatalf("valid Slack Gov URL rejected: %v", err)
	}

	rejected := []string{
		"",
		"http://hooks.slack.com/services/T00/B00/XXX",
		"https://evil.example.com/services/T00/B00/XXX",
		"https://hooks.slack.com/api/chat.postMessage",
		"https://user:pass@hooks.slack.com/services/T00/B00/XXX",
		"https://169.254.169.254/services/T00/B00/XXX",
	}
	for _, raw := range rejected {
		if err := ValidateWebhookURL(raw, false); err == nil {
			t.Fatalf("ValidateWebhookURL(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestEscapeMrkdwnAndBlockKit(t *testing.T) {
	t.Parallel()

	payload, err := BuildBlockKitPayload(port.OutboundMessage{
		Subject:  "<!channel> Error <https://evil.io|click> & boom\x00",
		TextBody: "NullPointerException in <!here> service",
		Metadata: map[string]string{
			"project":     "billing",
			"environment": "production",
			"severity":    "critical",
			"url":         "https://vigia.example.ao/issues/123",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatal(err)
	}
	s := string(payload)
	if strings.Contains(parsed.Text, "<!channel>") || strings.Contains(s, "<!here>") || strings.Contains(parsed.Text, "<https://evil.io") {
		t.Fatalf("Slack mention/link injection was not escaped: %s", s)
	}
	if !strings.Contains(parsed.Text, "&lt;!channel&gt;") || !strings.Contains(s, "Ver no Vigia") {
		t.Fatalf("unexpected Block Kit payload: %s", s)
	}
}

func TestSenderDeliveryAndErrorClassification(t *testing.T) {
	t.Parallel()

	var status int
	var respBody string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "12")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	p, _ := strconv.Atoi(u.Port())
	cli, err := ssrf.NewClientForTests(ssrf.Options{
		Timeout:      5 * time.Second,
		AllowedPorts: map[uint16]struct{}{uint16(p): {}},
	}, ssrf.TestOptions{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := NewForTests(cli)
	if err != nil {
		t.Fatal(err)
	}

	dest := port.Destination{
		Channel: port.ChannelSlack,
		Address: `{"webhook_url":"` + srv.URL + `/services/T1/B1/X"}`,
	}
	msg := port.OutboundMessage{
		IdempotencyKey: "evt-1",
		Subject:        "API 500 spike",
		TextBody:       "Error rate exceeded 5%",
	}

	// 200 OK
	status, respBody = http.StatusOK, "ok"
	res, err := sender.Send(context.Background(), dest, msg)
	if err != nil || res.ProviderMessageID != "evt-1" {
		t.Fatalf("200 Send failed: res=%+v err=%v", res, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(gotBody, &parsed); err != nil || parsed["blocks"] == nil {
		t.Fatalf("invalid Slack JSON sent: %s", string(gotBody))
	}

	// 429 -> Retryable with RetryAfter
	status, respBody = http.StatusTooManyRequests, "rate_limited"
	_, err = sender.Send(context.Background(), dest, msg)
	class, _, retryAfter := port.ClassifyError(err)
	if class != port.ErrClassRetryable || retryAfter != 12*time.Second {
		t.Fatalf("429 class=%s retryAfter=%v want retryable/12s", class, retryAfter)
	}

	// 404 / no_service -> InvalidDestination
	status, respBody = http.StatusNotFound, "no_service"
	_, err = sender.Send(context.Background(), dest, msg)
	class, _, _ = port.ClassifyError(err)
	if class != port.ErrClassInvalidDestination {
		t.Fatalf("404 class=%s want invalid_destination", class)
	}
}
