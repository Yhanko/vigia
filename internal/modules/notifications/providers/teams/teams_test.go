package teams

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

	valid := []string{
		"https://prod-01.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke",
		"https://tenant.webhook.office.com/webhookb2/abc/IncomingWebhook/def/ghi",
		"https://default.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/123",
	}
	for _, raw := range valid {
		if err := ValidateWebhookURL(raw, false); err != nil {
			t.Fatalf("valid Teams URL %q rejected: %v", raw, err)
		}
	}

	rejected := []string{
		"",
		"http://tenant.webhook.office.com/webhookb2/abc",
		"https://evil.example.com/webhookb2/abc",
		"https://webhook.office.com/webhookb2/abc", // bare suffix without tenant subdomain
		"https://user:pass@tenant.webhook.office.com/webhookb2/abc",
		"https://169.254.169.254/latest/meta-data",
	}
	for _, raw := range rejected {
		if err := ValidateWebhookURL(raw, false); err == nil {
			t.Fatalf("ValidateWebhookURL(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestAdaptiveCardSanitization(t *testing.T) {
	t.Parallel()

	payload, err := BuildAdaptiveCardPayload(port.OutboundMessage{
		Subject:  "<at>All</at> [phish](https://evil.io)",
		TextBody: "Service degraded `code`",
		Metadata: map[string]string{
			"project":     "payments",
			"environment": "production",
			"severity":    "critical",
			"url":         "https://vigia.example.ao/incidents/42",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(payload)
	if strings.Contains(s, "<at>") || strings.Contains(s, "[phish]") {
		t.Fatalf("Adaptive Card injection not sanitized: %s", s)
	}
	if !strings.Contains(s, "application/vnd.microsoft.card.adaptive") || !strings.Contains(s, `"Attention"`) {
		t.Fatalf("unexpected Adaptive Card payload: %s", s)
	}
}

func TestSenderDeliveryAndErrors(t *testing.T) {
	t.Parallel()

	var status int
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "9")
		}
		w.WriteHeader(status)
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
		Channel: port.ChannelTeams,
		Address: `{"webhook_url":"` + srv.URL + `/workflows/1"}`,
	}
	msg := port.OutboundMessage{
		IdempotencyKey: "evt-t1",
		Subject:        "DB latency high",
		TextBody:       "P95 query latency > 500ms",
	}

	// 202 Accepted (Power Automate returns 202)
	status = http.StatusAccepted
	res, err := sender.Send(context.Background(), dest, msg)
	if err != nil || res.ProviderMessageID != "evt-t1" {
		t.Fatalf("202 Send failed: res=%+v err=%v", res, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(gotBody, &parsed); err != nil || parsed["attachments"] == nil {
		t.Fatalf("invalid Teams JSON sent: %s", string(gotBody))
	}

	// 429 -> Retryable
	status = http.StatusTooManyRequests
	_, err = sender.Send(context.Background(), dest, msg)
	class, _, retryAfter := port.ClassifyError(err)
	if class != port.ErrClassRetryable || retryAfter != 9*time.Second {
		t.Fatalf("429 class=%s retryAfter=%v want retryable/9s", class, retryAfter)
	}

	// 410 Gone -> InvalidDestination
	status = http.StatusGone
	_, err = sender.Send(context.Background(), dest, msg)
	class, _, _ = port.ClassifyError(err)
	if class != port.ErrClassInvalidDestination {
		t.Fatalf("410 class=%s want invalid_destination", class)
	}
}
