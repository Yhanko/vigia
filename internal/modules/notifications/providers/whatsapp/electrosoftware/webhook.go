package electrosoftware

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	webhookRoutePattern = "/integrations/whatsapp/electrosoftware/webhook/{token}"
	webhookPathPrefix   = "/integrations/whatsapp/electrosoftware/webhook/"
)

// Inbound implements port.InboundHandler for ElectroSoftware Evolution API webhooks
// (ADR-018 §3.4, §3.5; ADR-020 §3.6).
//   - Secret token in URL path, verified in constant time (supports dual-token rotation).
//   - Wrong/missing token returns port.ErrWebhookNotFound -> HTTP 404.
//   - Validates instance name matches our configured instance.
//   - Accepts ONLY messages.upsert and connection.update; ignores fromMe=true.
//   - Extracts ONLY VIGIA <6-digit-code> (EventOptInReply) or PARAR/STOP (EventOptOut);
//     never persists inbound message text, media, or pushName.
type Inbound struct {
	instance  string
	token     []byte
	prevToken []byte
}

// NewInbound constructs an ElectroSoftware port.InboundHandler.
func NewInbound(cfg Config) (*Inbound, error) {
	if err := validateStartupEnv(cfg.AppEnv); err != nil {
		return nil, err
	}
	inst := strings.TrimSpace(cfg.Instance)
	if inst == "" {
		return nil, errors.New("electrosoftware: instance is required for inbound webhook")
	}
	tok := strings.TrimSpace(cfg.WebhookToken)
	if tok == "" {
		return nil, errors.New("electrosoftware: ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE is required")
	}
	var prev []byte
	if p := strings.TrimSpace(cfg.WebhookTokenPrev); p != "" {
		prev = []byte(p)
	}
	return &Inbound{
		instance:  inst,
		token:     []byte(tok),
		prevToken: prev,
	}, nil
}

// Channel returns port.ChannelWhatsApp.
func (h *Inbound) Channel() port.Channel { return port.ChannelWhatsApp }

// Provider returns "electrosoftware".
func (h *Inbound) Provider() string { return providerName }

// Route returns "/integrations/whatsapp/electrosoftware/webhook/{token}".
func (h *Inbound) Route() string { return webhookRoutePattern }

// Verify checks the path-embedded webhook token in constant time and returns
// port.ErrWebhookNotFound (HTTP 404) on mismatch (ADR-018 §3.5).
func (h *Inbound) Verify(r *http.Request, _ []byte) error {
	path := r.URL.Path
	if !strings.HasPrefix(path, webhookPathPrefix) {
		return port.ErrWebhookNotFound
	}
	provided := []byte(strings.TrimSpace(strings.TrimPrefix(path, webhookPathPrefix)))
	if len(provided) == 0 {
		return port.ErrWebhookNotFound
	}
	if subtle.ConstantTimeCompare(provided, h.token) == 1 {
		return nil
	}
	if len(h.prevToken) > 0 && subtle.ConstantTimeCompare(provided, h.prevToken) == 1 {
		return nil
	}
	return port.ErrWebhookNotFound
}

type evolutionWebhook struct {
	Event    string          `json:"event"`
	Instance string          `json:"instance"`
	Data     json.RawMessage `json:"data"`
}

type messagesUpsertData struct {
	Key struct {
		ID        string `json:"id"`
		RemoteJid string `json:"remoteJid"`
		FromMe    bool   `json:"fromMe"`
	} `json:"key"`
	Message *struct {
		Conversation        string `json:"conversation"`
		ExtendedTextMessage *struct {
			Text string `json:"text"`
		} `json:"extendedTextMessage"`
	} `json:"message"`
}

type connectionUpdateData struct {
	State string `json:"state"`
}

// Parse normalizes messages.upsert (VIGIA <code6>, PARAR, STOP) and
// connection.update events while validating the instance name and discarding
// all other content (ADR-018 §3.5).
func (h *Inbound) Parse(body []byte) ([]port.InboundEvent, error) {
	var wh evolutionWebhook
	if err := json.Unmarshal(body, &wh); err != nil {
		return nil, errors.New("electrosoftware: malformed webhook payload")
	}
	if strings.TrimSpace(wh.Instance) != h.instance {
		return nil, errors.New("electrosoftware: webhook instance mismatch")
	}

	now := time.Now().UTC()
	switch strings.ToLower(strings.TrimSpace(wh.Event)) {
	case "messages.upsert":
		var data messagesUpsertData
		if err := json.Unmarshal(wh.Data, &data); err != nil {
			return nil, errors.New("electrosoftware: malformed messages.upsert data")
		}
		if data.Key.FromMe || data.Message == nil {
			return nil, nil
		}
		text := strings.TrimSpace(data.Message.Conversation)
		if text == "" && data.Message.ExtendedTextMessage != nil {
			text = strings.TrimSpace(data.Message.ExtendedTextMessage.Text)
		}
		if text == "" {
			return nil, nil
		}

		// Extract E.164 sender from remoteJid ("244900000000@s.whatsapp.net" -> "+244900000000").
		senderDigits := strings.Split(strings.TrimSpace(data.Key.RemoteJid), "@")[0]
		digits, ok := normalizeE164Digits(senderDigits)
		if !ok {
			return nil, nil
		}
		senderE164 := "+" + digits
		msgID := strings.TrimSpace(data.Key.ID)

		upper := strings.ToUpper(text)
		if upper == "PARAR" || upper == "STOP" {
			return []port.InboundEvent{{
				Type:              port.EventOptOut,
				Channel:           port.ChannelWhatsApp,
				Provider:          providerName,
				Address:           senderE164,
				ProviderMessageID: msgID,
				Reason:            "whatsapp_opt_out",
				OccurredAt:        now,
			}}, nil
		}

		fields := strings.Fields(upper)
		if len(fields) == 2 && fields[0] == "VIGIA" && isSixDigits(fields[1]) {
			return []port.InboundEvent{{
				Type:              port.EventOptInReply,
				Channel:           port.ChannelWhatsApp,
				Provider:          providerName,
				Address:           senderE164,
				Token:             fields[1],
				ProviderMessageID: msgID,
				OccurredAt:        now,
			}}, nil
		}
		// Any other message is ignored and NEVER stored (ADR-018 §3.5).
		return nil, nil

	case "connection.update":
		var data connectionUpdateData
		if err := json.Unmarshal(wh.Data, &data); err != nil {
			return nil, errors.New("electrosoftware: malformed connection.update data")
		}
		switch strings.ToLower(strings.TrimSpace(data.State)) {
		case "open":
			return []port.InboundEvent{{
				Type:       port.EventConnectionUp,
				Channel:    port.ChannelWhatsApp,
				Provider:   providerName,
				OccurredAt: now,
			}}, nil
		case "close":
			return []port.InboundEvent{{
				Type:       port.EventConnectionDown,
				Channel:    port.ChannelWhatsApp,
				Provider:   providerName,
				Reason:     "instance_closed",
				OccurredAt: now,
			}}, nil
		default:
			return nil, nil
		}

	default:
		// Unknown events are ignored with 200 OK (ADR-018 §3.5).
		return nil, nil
	}
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
