// Package brevo implements the notifications port.InboundHandler adapter for
// Brevo transactional email webhooks (ADR-019 §3.4, ADR-020).
// Outbound email delivery uses providers/email/smtp against smtp-relay.brevo.com:587
// with mandatory STARTTLS.
package brevo

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName = "brevo"
	webhookRoute = "/integrations/email/brevo/events"
)

// Config configures the Brevo transactional events InboundHandler.
type Config struct {
	WebhookToken string
}

// LoadConfig reads and validates BREVO_* secrets inside the adapter package
// (CTO #64, ADR-020 §3.5).
func LoadConfig(_ func(string) string, readSecret func(string) (string, error)) (Config, error) {
	if readSecret == nil {
		return Config{}, errors.New("brevo: secret reader is required")
	}
	tok, err := readSecret("BREVO_WEBHOOK_TOKEN_FILE")
	if err != nil {
		return Config{}, fmt.Errorf("brevo: %w", err)
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return Config{}, errors.New("brevo: BREVO_WEBHOOK_TOKEN_FILE is required when EMAIL_EVENTS_PROVIDER=brevo")
	}
	return Config{WebhookToken: tok}, nil
}

// Inbound implements port.InboundHandler for Brevo transactional webhook events.
// Because Brevo does not sign webhooks, authentication uses a 32-byte bearer token
// verified in constant time (paired with Brevo source-IP allowlisting at the proxy
// per ADR-019 §3.4).
type Inbound struct {
	token []byte
}

// NewInbound constructs a Brevo port.InboundHandler.
func NewInbound(cfg Config) (*Inbound, error) {
	tok := strings.TrimSpace(cfg.WebhookToken)
	if tok == "" {
		return nil, errors.New("brevo: webhook token is required")
	}
	return &Inbound{token: []byte(tok)}, nil
}

// Channel returns port.ChannelEmail.
func (h *Inbound) Channel() port.Channel { return port.ChannelEmail }

// Provider returns "brevo".
func (h *Inbound) Provider() string { return providerName }

// Route returns "/integrations/email/brevo/events" (ADR-019, ADR-020 §3.6).
func (h *Inbound) Route() string { return webhookRoute }

// Verify checks Authorization: Bearer <token> in constant time (ADR-019 §3.4).
func (h *Inbound) Verify(r *http.Request, _ []byte) error {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return errors.New("brevo: missing bearer token")
	}
	provided := []byte(strings.TrimSpace(auth[len(prefix):]))
	if len(provided) == 0 || subtle.ConstantTimeCompare(provided, h.token) != 1 {
		return errors.New("brevo: invalid bearer token")
	}
	return nil
}

type brevoPayload struct {
	Event     string `json:"event"`
	Email     string `json:"email"`
	MessageID string `json:"message-id"`
	Reason    string `json:"reason"`
	TsEvent   int64  `json:"ts_event"`
	TsEpoch   int64  `json:"ts_epoch"`
}

// Parse normalizes a Brevo single-event object or array of events into
// provider-neutral port.InboundEvent values (ADR-019 §3.4).
func (h *Inbound) Parse(body []byte) ([]port.InboundEvent, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("brevo: empty webhook body")
	}

	var raw []brevoPayload
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, errors.New("brevo: malformed webhook array")
		}
	} else {
		var single brevoPayload
		if err := json.Unmarshal(body, &single); err != nil {
			return nil, errors.New("brevo: malformed webhook payload")
		}
		raw = []brevoPayload{single}
	}

	events := make([]port.InboundEvent, 0, len(raw))
	for _, item := range raw {
		evType, ok := mapBrevoEvent(item.Event)
		if !ok {
			continue
		}
		occurred := time.Now().UTC()
		switch {
		case item.TsEpoch > 0:
			// Brevo ts_epoch is milliseconds.
			occurred = time.UnixMilli(item.TsEpoch).UTC()
		case item.TsEvent > 0:
			occurred = time.Unix(item.TsEvent, 0).UTC()
		}
		events = append(events, port.InboundEvent{
			Type:              evType,
			Channel:           port.ChannelEmail,
			Provider:          providerName,
			Address:           strings.ToLower(strings.TrimSpace(item.Email)),
			ProviderMessageID: strings.TrimSpace(item.MessageID),
			Reason:            strings.TrimSpace(item.Reason),
			OccurredAt:        occurred,
		})
	}
	return events, nil
}

func mapBrevoEvent(ev string) (port.InboundEventType, bool) {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "hard_bounce", "invalid_email", "blocked":
		return port.EventBouncedHard, true
	case "soft_bounce":
		return port.EventBouncedSoft, true
	case "spam":
		return port.EventComplaint, true
	case "unsubscribed":
		return port.EventUnsubscribed, true
	case "delivered":
		return port.EventDelivered, true
	default:
		return "", false
	}
}
