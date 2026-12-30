// Package slack implements the Phase 10 native Slack notification adapter
// (ADR-020 port.Sender, ADR-023 §2.2, README §12).
//
// Security invariants:
//   - All outbound requests go strictly through internal/platform/ssrf (HTTPS
//     port 443, no redirects, bounded response body).
//   - Destination host is restricted to official Slack Incoming Webhook hosts
//     (hooks.slack.com, hooks.slack-gov.com) unless overridden in unit tests.
//   - All untrusted event text is escaped (&, <, >) so attackers cannot inject
//     <!channel>, <!here>, <!everyone>, or <@U...> mentions or forged links.
//   - No PII or full stack traces are included; messages use native Block Kit.
package slack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	ProviderName = "slack"

	maxHeaderRunes = 140
	maxBodyRunes   = 2800
)

var allowedSlackHosts = map[string]struct{}{
	"hooks.slack.com":     {},
	"hooks.slack-gov.com": {},
}

// DestConfig is stored ENCRYPTED inside notification_destinations.config_encrypted.
// The webhook URL contains a bearer token in its path and MUST NEVER be logged.
type DestConfig struct {
	WebhookURL string `json:"webhook_url"`
	ChannelTag string `json:"channel_tag,omitempty"`
}

// ValidateWebhookURL checks that rawURL is a valid HTTPS Slack Incoming Webhook
// URL on an official Slack host with no userinfo (ADR-023 §2.2).
func ValidateWebhookURL(rawURL string, allowCustomHostForTests bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || len(rawURL) > 2048 {
		return errors.New("slack: webhook URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("slack: invalid webhook URL")
	}
	if !allowCustomHostForTests {
		if u.Scheme != "https" {
			return errors.New("slack: webhook URL must use https")
		}
		if _, ok := allowedSlackHosts[strings.ToLower(u.Hostname())]; !ok {
			return errors.New("slack: host must be hooks.slack.com or hooks.slack-gov.com")
		}
		if !strings.HasPrefix(u.Path, "/services/") {
			return errors.New("slack: webhook path must start with /services/")
		}
	} else if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("slack: invalid URL scheme")
	}
	return nil
}

// Sender delivers native Slack Block Kit notifications through ssrf.Client.
type Sender struct {
	client             *ssrf.Client
	allowCustomForTest bool
}

// New constructs a production Slack Sender backed by an SSRF-hardened client.
func New(client *ssrf.Client) (*Sender, error) {
	return newSender(client, false)
}

// NewForTests constructs a Slack Sender permitting local httptest URLs in tests.
func NewForTests(client *ssrf.Client) (*Sender, error) {
	return newSender(client, true)
}

func newSender(client *ssrf.Client, allowCustom bool) (*Sender, error) {
	if client == nil {
		var err error
		client, err = ssrf.NewClient(ssrf.Options{
			Timeout:          10 * time.Second,
			AllowRedirects:   false,
			MaxResponseBytes: 32 << 10,
			RequireHTTPS:     !allowCustom,
			AllowedPorts:     map[uint16]struct{}{443: {}},
		})
		if err != nil {
			return nil, fmt.Errorf("slack: init ssrf client: %w", err)
		}
	}
	return &Sender{client: client, allowCustomForTest: allowCustom}, nil
}

// Channel implements port.Sender.
func (s *Sender) Channel() port.Channel { return port.ChannelSlack }

// Provider implements port.Sender.
func (s *Sender) Provider() string { return ProviderName }

// Capabilities implements port.Sender.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInNone,
		MaxPerMinute:              60,
		MaxBodyRunes:              maxBodyRunes,
		MeteredMessages:           false,
	}
}

// Send formats msg as a sanitized Slack Block Kit payload and posts it via ssrf.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	targetURL := extractWebhookURL(dest.Address)
	if err := ValidateWebhookURL(targetURL, s.allowCustomForTest); err != nil {
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassInvalidDestination,
			Code:  "invalid_slack_url",
			Cause: err,
		}
	}

	payload, err := BuildBlockKitPayload(msg)
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassPermanent,
			Code:  "marshal_failed",
			Cause: err,
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassInvalidDestination,
			Code:  "invalid_request",
			Cause: err,
		}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "Vigia-Slack/1.0")

	resp, err := s.client.Do(req)
	if err != nil {
		if ssrf.IsCode(err, ssrf.CodeBlockedAddress) || ssrf.IsCode(err, ssrf.CodeBlockedPort) || ssrf.IsCode(err, ssrf.CodeInvalidURL) {
			return port.SendResult{}, &port.DeliveryError{
				Class: port.ErrClassInvalidDestination,
				Code:  ssrf.CodeOf(err),
				Cause: err,
			}
		}
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassRetryable,
			Code:  "network_error",
			Cause: err,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := ssrf.ReadBody(resp, 4096)
	bodyText := strings.ToLower(strings.TrimSpace(string(body)))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return port.SendResult{ProviderMessageID: msg.IdempotencyKey}, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		return port.SendResult{}, &port.DeliveryError{
			Class:      port.ErrClassRetryable,
			Code:       "rate_limited",
			RetryAfter: retryAfter,
		}
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone ||
		strings.Contains(bodyText, "invalid_token") ||
		strings.Contains(bodyText, "channel_not_found") ||
		strings.Contains(bodyText, "no_service") ||
		strings.Contains(bodyText, "action_prohibited"):
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassInvalidDestination,
			Code:  fmt.Sprintf("slack_http_%d", resp.StatusCode),
		}
	case resp.StatusCode >= 500:
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassRetryable,
			Code:  fmt.Sprintf("slack_http_%d", resp.StatusCode),
		}
	default:
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassPermanent,
			Code:  fmt.Sprintf("slack_http_%d", resp.StatusCode),
		}
	}
}

// EscapeMrkdwn escapes Slack mrkdwn special characters (&, <, >) and strips
// control characters so untrusted event data can NEVER trigger <!channel>,
// <!here>, or forged links.
func EscapeMrkdwn(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\x00' || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			continue
		}
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// BuildBlockKitPayload builds a sanitized Slack Block Kit JSON message without
// PII or full stack traces.
func BuildBlockKitPayload(msg port.OutboundMessage) ([]byte, error) {
	headerText := truncateRunes(EscapeMrkdwn(msg.Subject), maxHeaderRunes)
	if headerText == "" {
		headerText = "Vigia Alert"
	}
	bodyText := truncateRunes(EscapeMrkdwn(msg.TextBody), maxBodyRunes)
	if bodyText == "" {
		bodyText = headerText
	}

	blocks := []map[string]any{
		{
			"type": "header",
			"text": map[string]any{
				"type":  "plain_text",
				"text":  headerText,
				"emoji": false,
			},
		},
		{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": bodyText,
			},
		},
	}

	var fields []map[string]any
	for _, kv := range [][2]string{
		{"Projecto", msg.Metadata["project"]},
		{"Ambiente", msg.Metadata["environment"]},
		{"Severidade", msg.Metadata["severity"]},
	} {
		if val := EscapeMrkdwn(kv[1]); val != "" {
			fields = append(fields, map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*%s:* %s", kv[0], truncateRunes(val, 64)),
			})
		}
	}
	if len(fields) > 0 {
		blocks = append(blocks, map[string]any{
			"type":   "section",
			"fields": fields,
		})
	}

	if link := strings.TrimSpace(msg.Metadata["url"]); isSafeHTTPURL(link) {
		blocks = append(blocks, map[string]any{
			"type": "actions",
			"elements": []map[string]any{
				{
					"type": "button",
					"text": map[string]any{
						"type": "plain_text",
						"text": "Ver no Vigia",
					},
					"url": link,
				},
			},
		})
	}

	return json.Marshal(map[string]any{
		"text":   headerText,
		"blocks": blocks,
	})
}

func extractWebhookURL(address string) string {
	trimmed := strings.TrimSpace(address)
	if strings.HasPrefix(trimmed, "{") {
		var cfg DestConfig
		if err := json.Unmarshal([]byte(trimmed), &cfg); err == nil && cfg.WebhookURL != "" {
			return cfg.WebhookURL
		}
	}
	return trimmed
}

func truncateRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen-1]) + "…"
}

func parseRetryAfter(val string) time.Duration {
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 5 * time.Second
}

func isSafeHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}
