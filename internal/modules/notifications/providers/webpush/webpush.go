// Package webpush implements the Phase 5 Web Push (VAPID) notification adapter
// using github.com/SherClockHolmes/webpush-go strictly over internal/platform/ssrf
// (ADR-020 port.Sender, README §7.7).
//
// Security invariants:
//   - Subscriptions are stored encrypted at rest (ADR-015).
//   - Push preview payloads NEVER contain PII, stack traces, or external URLs.
//   - HTTP 404/410 from push services returns port.ErrKindInvalidDestination so
//     the dispatcher automatically disables/removes expired subscriptions.
package webpush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	ProviderName = "vapid"
	MaxTitleLen  = 64
	MaxBodyLen   = 120
)

// Config holds VAPID sender credentials loaded via adapter-local LoadConfig.
type Config struct {
	VAPIDPublicKey  string
	VAPIDPrivateKey string
	Subscriber      string // mailto: or https:// contact required by RFC 8292
}

// LoadConfig reads VAPID configuration without touching internal/platform/config.
func LoadConfig(getenv func(string) string, readSecret func(string) (string, error)) (Config, error) {
	pub := strings.TrimSpace(getenv("VAPID_PUBLIC_KEY"))
	priv, err := readSecret("VAPID_PRIVATE_KEY_FILE")
	if err != nil {
		return Config{}, fmt.Errorf("webpush: read VAPID_PRIVATE_KEY_FILE: %w", err)
	}
	sub := strings.TrimSpace(getenv("VAPID_SUBJECT"))
	if sub == "" {
		sub = "mailto:alerts@vigia.ao"
	}
	return Config{
		VAPIDPublicKey:  pub,
		VAPIDPrivateKey: strings.TrimSpace(priv),
		Subscriber:      sub,
	}, nil
}

// SubscriptionConfig is stored ENCRYPTED inside notification_destinations.config_encrypted.
type SubscriptionConfig struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
}

// PreviewPayload is the PII-free JSON payload delivered to the browser Service Worker.
type PreviewPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	Tag   string `json:"tag,omitempty"`
}

// BuildSafePreview builds a scrubbed, PII-free push notification preview whose
// link is strictly a safe same-origin path.
func BuildSafePreview(msg port.OutboundMessage) PreviewPayload {
	title := strings.TrimSpace(redaction.ScrubString(msg.Subject))
	if title == "" {
		title = "Vigia Alert"
	}
	title = truncateRunes(title, MaxTitleLen)

	severity := strings.TrimSpace(msg.Metadata["severity"])
	project := strings.TrimSpace(redaction.ScrubString(msg.Metadata["project"]))
	var body string
	switch {
	case severity != "" && project != "":
		body = fmt.Sprintf("[%s] Novo alerta em %s. Abre o Vigia para detalhes.", strings.ToUpper(severity), project)
	case severity != "":
		body = fmt.Sprintf("[%s] Novo alerta no Vigia. Abre a aplicação para detalhes.", strings.ToUpper(severity))
	default:
		body = "Novo alerta no Vigia. Abre a aplicação para detalhes."
	}
	body = truncateRunes(body, MaxBodyLen)

	targetURL := "/"
	if rel := strings.TrimSpace(msg.Metadata["relative_url"]); strings.HasPrefix(rel, "/") && !strings.HasPrefix(rel, "//") {
		targetURL = rel
	}
	return PreviewPayload{
		Title: title,
		Body:  body,
		URL:   targetURL,
		Tag:   port.SanitizeHeaderValue(msg.IdempotencyKey),
	}
}

type ssrfHTTPClientAdapter struct {
	c *ssrf.Client
}

func (a ssrfHTTPClientAdapter) Do(req *http.Request) (*http.Response, error) {
	return a.c.Do(req)
}

// Sender implements port.Sender for VAPID Web Push notifications.
type Sender struct {
	cfg    Config
	client *ssrf.Client
}

// New constructs a Web Push VAPID Sender backed by ssrf.Client.
func New(cfg Config, client *ssrf.Client) (*Sender, error) {
	if strings.TrimSpace(cfg.VAPIDPublicKey) == "" || strings.TrimSpace(cfg.VAPIDPrivateKey) == "" {
		return nil, errors.New("webpush: VAPID public and private keys are required")
	}
	if client == nil {
		var err error
		client, err = ssrf.NewClient(ssrf.Options{
			Timeout:          10 * time.Second,
			AllowRedirects:   false,
			MaxResponseBytes: 32 << 10,
			RequireHTTPS:     true,
			AllowedPorts:     map[uint16]struct{}{443: {}},
		})
		if err != nil {
			return nil, fmt.Errorf("webpush: init ssrf client: %w", err)
		}
	}
	return &Sender{cfg: cfg, client: client}, nil
}

// PublicKey returns the configured VAPID public key for browser subscription.
func (s *Sender) PublicKey() string { return s.cfg.VAPIDPublicKey }

// Channel implements port.Sender.
func (s *Sender) Channel() port.Channel { return port.ChannelWebPush }

// Provider implements port.Sender.
func (s *Sender) Provider() string { return ProviderName }

// Capabilities implements port.Sender.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInUserInitiated,
		MaxPerMinute:              60,
		MaxBodyRunes:              MaxBodyLen,
		MeteredMessages:           false,
	}
}

// Send encrypts the PII-free preview with Web Push (RFC 8291) + VAPID (RFC 8292)
// and delivers it through ssrf.Client. 404/410 returns ErrKindInvalidDestination
// so the dispatcher removes/disables the dead subscription automatically.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	var subCfg SubscriptionConfig
	if err := json.Unmarshal([]byte(dest.Address), &subCfg); err != nil ||
		strings.TrimSpace(subCfg.Endpoint) == "" ||
		strings.TrimSpace(subCfg.Keys.P256dh) == "" ||
		strings.TrimSpace(subCfg.Keys.Auth) == "" {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "WEBPUSH_INVALID_SUBSCRIPTION", Cause: errors.New("invalid webpush subscription")}
	}

	previewBytes, err := json.Marshal(BuildSafePreview(msg))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "WEBPUSH_MARSHAL_ERROR", Cause: err}
	}

	sub := &wp.Subscription{
		Endpoint: subCfg.Endpoint,
		Keys: wp.Keys{
			P256dh: subCfg.Keys.P256dh,
			Auth:   subCfg.Keys.Auth,
		},
	}
	resp, err := wp.SendNotificationWithContext(ctx, previewBytes, sub, &wp.Options{
		Subscriber:      s.cfg.Subscriber,
		VAPIDPublicKey:  s.cfg.VAPIDPublicKey,
		VAPIDPrivateKey: s.cfg.VAPIDPrivateKey,
		TTL:             300,
		HTTPClient:      ssrfHTTPClientAdapter{c: s.client},
	})
	if err != nil {
		if ssrf.IsForbidden(err) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "WEBPUSH_SSRF_BLOCKED", Cause: err}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "WEBPUSH_NETWORK_ERROR", Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return port.SendResult{ProviderMessageID: port.SanitizeHeaderValue(resp.Header.Get("Location"))}, nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		// 404/410 signals expired/unsubscribed browser endpoint -> automatic removal!
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: fmt.Sprintf("WEBPUSH_HTTP_%d", resp.StatusCode), Cause: fmt.Errorf("webpush subscription expired (%d)", resp.StatusCode)}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: fmt.Sprintf("WEBPUSH_HTTP_%d", resp.StatusCode), RetryAfter: port.ParseRetryAfter(resp.Header, time.Now()), Cause: fmt.Errorf("webpush temporary error (%d)", resp.StatusCode)}
	default:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("WEBPUSH_HTTP_%d", resp.StatusCode), Cause: fmt.Errorf("webpush rejected request (%d)", resp.StatusCode)}
	}
}

func truncateRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen-1]) + "…"
}
