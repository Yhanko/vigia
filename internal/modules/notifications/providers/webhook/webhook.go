// Package webhook implements the Phase 5 outbound Webhook notification adapter
// (ADR-020 port.Sender, README §7.7). ALL outbound HTTP requests go exclusively
// through internal/platform/ssrf, sign payloads with HMAC-SHA256 over
// "<timestamp>.<body>", emit X-Vigia-Event-Id / X-Vigia-Timestamp /
// X-Vigia-Signature headers, and support Challenge-Echo verification and secret
// rotation.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	ProviderName = "webhook"

	HeaderEventID   = "X-Vigia-Event-Id"
	HeaderTimestamp = "X-Vigia-Timestamp"
	HeaderSignature = "X-Vigia-Signature"

	MaxChallengeResponseBytes = 4096
)

// DestConfig is the JSON payload stored ENCRYPTED inside
// notification_destinations.config_encrypted for webhook destinations.
type DestConfig struct {
	URL            string `json:"url"`
	SigningKey     string `json:"signing_key"`
	PrevSigningKey string `json:"prev_signing_key,omitempty"`
	// PrevKeyExpiresAt is when the previous key stops signing.
	PrevKeyExpiresAt time.Time `json:"prev_key_expires_at,omitzero"`
}

// previousKey returns the previous key while it is valid. One without a date
// is not: it would sign forever.
func (c DestConfig) previousKey(now time.Time) string {
	if now.Before(c.PrevKeyExpiresAt) {
		return c.PrevSigningKey
	}
	return ""
}

// Sender sends signed JSON alert webhooks strictly through ssrf.Client.
type Sender struct {
	client *ssrf.Client
	clk    clock.Clock
}

// New constructs a webhook Sender backed by an SSRF-hardened HTTP client.
func New(client *ssrf.Client, clk clock.Clock) (*Sender, error) {
	if client == nil {
		var err error
		client, err = ssrf.NewClient(ssrf.Options{
			Timeout:          10 * time.Second,
			AllowRedirects:   false,
			MaxResponseBytes: 64 << 10,
			RequireHTTPS:     true,
			AllowedPorts:     map[uint16]struct{}{443: {}},
		})
		if err != nil {
			return nil, fmt.Errorf("webhook: init ssrf client: %w", err)
		}
	}
	if clk == nil {
		clk = clock.System{}
	}
	return &Sender{client: client, clk: clk}, nil
}

// Channel implements port.Sender.
func (s *Sender) Channel() port.Channel { return port.ChannelWebhook }

// Provider implements port.Sender.
func (s *Sender) Provider() string { return ProviderName }

// Capabilities implements port.Sender.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInNone,
		MaxPerMinute:              60,
		MaxBodyRunes:              4000,
		MeteredMessages:           false,
	}
}

// GenerateSigningSecret generates a 256-bit CSPRNG hex signing secret prefixed with whsec_.
func GenerateSigningSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(raw), nil
}

// ComputeSignature computes the HMAC-SHA256 hex digest over "<timestamp>.<body>".
func ComputeSignature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// FormatSignatureHeader builds X-Vigia-Signature supporting dual-secret rotation.
func FormatSignatureHeader(primarySecret, previousSecret, timestamp string, body []byte) string {
	sig := ComputeSignature(primarySecret, timestamp, body)
	if previousSecret != "" && previousSecret != primarySecret {
		sig += "," + ComputeSignature(previousSecret, timestamp, body)
	}
	return sig
}

// VerifySignature checks whether any v1=... signature in header matches secret
// in constant time.
func VerifySignature(header, secret, timestamp string, body []byte) bool {
	expected := ComputeSignature(secret, timestamp, body)
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if subtle.ConstantTimeCompare([]byte(part), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

// VerifyChallenge performs the Challenge-Echo verification handshake strictly
// through ssrf.Client: POSTs a signed {"type":"vigia.challenge","challenge":...}
// body and requires HTTP 200 echoing {"challenge":"<exact match>"}.
func (s *Sender) VerifyChallenge(ctx context.Context, cfg DestConfig) error {
	rawChallenge := make([]byte, 32)
	if _, err := rand.Read(rawChallenge); err != nil {
		return err
	}
	challenge := hex.EncodeToString(rawChallenge)
	eventID := "ch_" + challenge[:16]
	ts := strconv.FormatInt(s.clk.Now().UTC().Unix(), 10)

	body, err := json.Marshal(map[string]any{
		"type":      "vigia.challenge",
		"challenge": challenge,
		"timestamp": ts,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook verify: invalid url: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderEventID, eventID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, FormatSignatureHeader(cfg.SigningKey, cfg.previousKey(s.clk.Now()), ts, body))

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook verify request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("webhook verify failed with HTTP status %d", resp.StatusCode)
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxChallengeResponseBytes+1))
	if err != nil || len(respBytes) > MaxChallengeResponseBytes {
		return errors.New("webhook verify response invalid or too large")
	}
	var echo struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(respBytes, &echo); err != nil {
		return errors.New("webhook verify response must be valid JSON containing challenge")
	}
	if subtle.ConstantTimeCompare([]byte(echo.Challenge), []byte(challenge)) != 1 {
		return errors.New("webhook verify challenge mismatch")
	}
	return nil
}

// Send delivers a signed JSON alert payload strictly through ssrf.Client.
// dest.Address holds the serialized DestConfig JSON (decrypted by dispatcher).
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	var cfg DestConfig
	if err := json.Unmarshal([]byte(dest.Address), &cfg); err != nil || strings.TrimSpace(cfg.URL) == "" || strings.TrimSpace(cfg.SigningKey) == "" {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "WEBHOOK_INVALID_CONFIG", Cause: errors.New("invalid webhook destination config")}
	}

	ts := strconv.FormatInt(s.clk.Now().UTC().Unix(), 10)
	eventID := port.SanitizeHeaderValue(msg.IdempotencyKey)
	if eventID == "" {
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		eventID = "evt_" + hex.EncodeToString(raw)
	}

	payload := map[string]any{
		"type":      "vigia.alert",
		"event_id":  eventID,
		"timestamp": ts,
		"subject":   msg.Subject,
		"text":      msg.TextBody,
		"template":  msg.TemplateID,
		"metadata":  msg.Metadata,
		"triggered": msg.TriggeredAt.UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "WEBHOOK_MARSHAL_ERROR", Cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "WEBHOOK_INVALID_URL", Cause: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderEventID, eventID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, FormatSignatureHeader(cfg.SigningKey, cfg.previousKey(s.clk.Now()), ts, body))

	resp, err := s.client.Do(req)
	if err != nil {
		if ssrf.IsForbidden(err) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "WEBHOOK_SSRF_BLOCKED", Cause: err}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "WEBHOOK_NETWORK_ERROR", Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return port.SendResult{ProviderMessageID: eventID}, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: fmt.Sprintf("WEBHOOK_HTTP_%d", resp.StatusCode), RetryAfter: port.ParseRetryAfter(resp.Header, s.clk.Now()), Cause: fmt.Errorf("webhook returned %d", resp.StatusCode)}
	case resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: fmt.Sprintf("WEBHOOK_HTTP_%d", resp.StatusCode), Cause: fmt.Errorf("webhook endpoint returned %d", resp.StatusCode)}
	default:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("WEBHOOK_HTTP_%d", resp.StatusCode), Cause: fmt.Errorf("webhook rejected request with %d", resp.StatusCode)}
	}
}
