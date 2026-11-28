package botapi

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	telegramSecretTokenHeader = "X-Telegram-Bot-Api-Secret-Token" //nolint:gosec // G101: HTTP header name, not a secret
	webhookRoute              = "/integrations/telegram/botapi/webhook"
)

// Inbound implements port.InboundHandler for Telegram Bot API webhook updates.
// It verifies the secret token in constant time and normalizes /start, /link,
// and /stop commands into port.InboundEvent values without touching the domain
// or database (ADR-020 §3.2, §3.6).
type Inbound struct {
	webhookSecret []byte
}

// NewInbound constructs a Telegram Bot API port.InboundHandler.
func NewInbound(webhookSecret string) (*Inbound, error) {
	sec := strings.TrimSpace(webhookSecret)
	if sec == "" {
		return nil, errors.New("botapi: telegram webhook secret is required")
	}
	return &Inbound{webhookSecret: []byte(sec)}, nil
}

// Channel returns port.ChannelTelegram.
func (h *Inbound) Channel() port.Channel { return port.ChannelTelegram }

// Provider returns "botapi".
func (h *Inbound) Provider() string { return providerName }

// Route returns "/integrations/telegram/botapi/webhook" (ADR-020 §3.6).
func (h *Inbound) Route() string { return webhookRoute }

// Verify validates X-Telegram-Bot-Api-Secret-Token in constant time.
func (h *Inbound) Verify(r *http.Request, _ []byte) error {
	provided := []byte(r.Header.Get(telegramSecretTokenHeader))
	if len(provided) == 0 || subtle.ConstantTimeCompare(provided, h.webhookSecret) != 1 {
		return errors.New("botapi: invalid webhook secret")
	}
	return nil
}

// Parse normalizes a Telegram Update JSON payload into provider-neutral events.
func (h *Inbound) Parse(body []byte) ([]port.InboundEvent, error) {
	var update struct {
		Message *struct {
			Text string `json:"text"`
			Date int64  `json:"date"`
			Chat struct {
				ID    int64  `json:"id"`
				Type  string `json:"type"`
				Title string `json:"title"`
			} `json:"chat"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &update); err != nil {
		return nil, errors.New("botapi: malformed webhook payload")
	}
	if update.Message == nil {
		return nil, nil
	}

	text := strings.TrimSpace(update.Message.Text)
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil, nil
	}

	occurred := time.Now().UTC()
	if update.Message.Date > 0 {
		occurred = time.Unix(update.Message.Date, 0).UTC()
	}
	chatIDStr := strconv.FormatInt(update.Message.Chat.ID, 10)
	cmd := strings.ToLower(strings.Split(fields[0], "@")[0])

	switch cmd {
	case "/start", "/link":
		if len(fields) < 2 {
			return nil, nil
		}
		return []port.InboundEvent{{
			Type:       port.EventLinkAccount,
			Channel:    port.ChannelTelegram,
			Provider:   providerName,
			Address:    chatIDStr,
			Token:      strings.TrimSpace(fields[1]),
			ChatTitle:  strings.TrimSpace(update.Message.Chat.Title),
			OccurredAt: occurred,
		}}, nil
	case "/stop":
		return []port.InboundEvent{{
			Type:       port.EventOptOut,
			Channel:    port.ChannelTelegram,
			Provider:   providerName,
			Address:    chatIDStr,
			Reason:     "telegram_stop",
			OccurredAt: occurred,
		}}, nil
	default:
		return nil, nil
	}
}
