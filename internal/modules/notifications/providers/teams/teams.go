// Package teams implements the Phase 10 native Microsoft Teams notification
// adapter (ADR-020 port.Sender, ADR-023 §2.2, README §12).
//
// Security invariants:
//   - All outbound requests go strictly through internal/platform/ssrf (HTTPS
//     port 443, no redirects, bounded response body).
//   - Destination host is restricted to official Microsoft Teams Workflows /
//     Power Automate / Incoming Webhook host suffixes.
//   - Payloads use Adaptive Card v1.4 with sanitized plain text (zero PII, zero
//     full stack trace, control characters stripped and Markdown neutralized).
package teams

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
	ProviderName = "teams"

	maxTitleRunes = 140
	maxBodyRunes  = 2800
)

var allowedHostSuffixes = []string{
	".logic.azure.com",
	".webhook.office.com",
	".api.powerplatform.com",
}

// DestConfig is stored ENCRYPTED inside notification_destinations.config_encrypted.
type DestConfig struct {
	WebhookURL string `json:"webhook_url"`
	ChannelTag string `json:"channel_tag,omitempty"`
}

// ValidateWebhookURL verifies that rawURL is an HTTPS Microsoft Teams Workflows
// or Incoming Webhook URL on an official Microsoft domain (ADR-023 §2.2).
func ValidateWebhookURL(rawURL string, allowCustomHostForTests bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || len(rawURL) > 2048 {
		return errors.New("teams: webhook URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("teams: invalid webhook URL")
	}
	if !allowCustomHostForTests {
		if u.Scheme != "https" {
			return errors.New("teams: webhook URL must use https")
		}
		host := strings.ToLower(u.Hostname())
		matched := false
		for _, suffix := range allowedHostSuffixes {
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("teams: host must be an official Microsoft Teams / Power Automate webhook domain")
		}
	} else if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("teams: invalid URL scheme")
	}
	return nil
}

// Sender delivers native Microsoft Teams Adaptive Card notifications via ssrf.
type Sender struct {
	client             *ssrf.Client
	allowCustomForTest bool
}

// New constructs a production Teams Sender backed by an SSRF-hardened client.
func New(client *ssrf.Client) (*Sender, error) {
	return newSender(client, false)
}

// NewForTests constructs a Teams Sender allowing local httptest targets in tests.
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
			return nil, fmt.Errorf("teams: init ssrf client: %w", err)
		}
	}
	return &Sender{client: client, allowCustomForTest: allowCustom}, nil
}

// Channel implements port.Sender.
func (s *Sender) Channel() port.Channel { return port.ChannelTeams }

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

// Send formats msg as a sanitized Adaptive Card v1.4 payload and posts it via ssrf.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	targetURL := extractWebhookURL(dest.Address)
	if err := ValidateWebhookURL(targetURL, s.allowCustomForTest); err != nil {
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassInvalidDestination,
			Code:  "invalid_teams_url",
			Cause: err,
		}
	}

	payload, err := BuildAdaptiveCardPayload(msg)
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
	req.Header.Set("User-Agent", "Vigia-Teams/1.0")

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
	_, _ = ssrf.ReadBody(resp, 4096)

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return port.SendResult{ProviderMessageID: msg.IdempotencyKey}, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return port.SendResult{}, &port.DeliveryError{
			Class:      port.ErrClassRetryable,
			Code:       "rate_limited",
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassInvalidDestination,
			Code:  fmt.Sprintf("teams_http_%d", resp.StatusCode),
		}
	case resp.StatusCode >= 500:
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassRetryable,
			Code:  fmt.Sprintf("teams_http_%d", resp.StatusCode),
		}
	default:
		return port.SendResult{}, &port.DeliveryError{
			Class: port.ErrClassPermanent,
			Code:  fmt.Sprintf("teams_http_%d", resp.StatusCode),
		}
	}
}

// SanitizeText strips control characters and neutralizes Adaptive Card
// Markdown injection (`[text](url)`, `<at>...</at>`, headings, code fences).
func SanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\x00' || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			continue
		}
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '[', ']', '`':
			b.WriteRune('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// BuildAdaptiveCardPayload generates a Teams Workflows compatible Adaptive Card v1.4 payload.
func BuildAdaptiveCardPayload(msg port.OutboundMessage) ([]byte, error) {
	title := truncateRunes(SanitizeText(msg.Subject), maxTitleRunes)
	if title == "" {
		title = "Vigia Alert"
	}
	bodyText := truncateRunes(SanitizeText(msg.TextBody), maxBodyRunes)
	if bodyText == "" {
		bodyText = title
	}

	color := "Default"
	switch strings.ToLower(strings.TrimSpace(msg.Metadata["severity"])) {
	case "critical", "error":
		color = "Attention"
	case "warning":
		color = "Warning"
	case "resolved", "info":
		color = "Good"
	}

	cardBody := []map[string]any{
		{
			"type":   "TextBlock",
			"size":   "Medium",
			"weight": "Bolder",
			"color":  color,
			"wrap":   true,
			"text":   title,
		},
		{
			"type": "TextBlock",
			"wrap": true,
			"text": bodyText,
		},
	}

	var facts []map[string]string
	for _, kv := range [][2]string{
		{"Projecto", msg.Metadata["project"]},
		{"Ambiente", msg.Metadata["environment"]},
		{"Severidade", msg.Metadata["severity"]},
	} {
		if v := SanitizeText(kv[1]); v != "" {
			facts = append(facts, map[string]string{
				"title": kv[0],
				"value": truncateRunes(v, 64),
			})
		}
	}
	if len(facts) > 0 {
		cardBody = append(cardBody, map[string]any{
			"type":  "FactSet",
			"facts": facts,
		})
	}

	cardContent := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    cardBody,
	}

	if link := strings.TrimSpace(msg.Metadata["url"]); isSafeHTTPURL(link) {
		cardContent["actions"] = []map[string]any{
			{
				"type":  "Action.OpenUrl",
				"title": "Ver no Vigia",
				"url":   link,
			},
		}
	}

	return json.Marshal(map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content":     cardContent,
			},
		},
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
