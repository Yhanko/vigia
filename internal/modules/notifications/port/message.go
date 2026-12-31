package port

import (
	"strings"
	"time"
)

// Channel identifies a notification delivery channel (ADR-020 §3.1).
type Channel string

const (
	ChannelEmail    Channel = "email"
	ChannelTelegram Channel = "telegram"
	ChannelDiscord  Channel = "discord"
	ChannelWhatsApp Channel = "whatsapp"
	ChannelWebhook  Channel = "webhook"
	ChannelWebPush  Channel = "webpush"
	ChannelSlack    Channel = "slack"
	ChannelTeams    Channel = "teams"
)

// OptInMode describes how a channel/provider obtains user consent before delivery.
type OptInMode string

const (
	OptInNone          OptInMode = "none"
	OptInUserInitiated OptInMode = "user_initiated"
	OptInProviderCode  OptInMode = "provider_code"
)

// Capabilities declares what an adapter supports so the domain never branches on
// provider names (ADR-020 §3.3).
type Capabilities struct {
	DeliveryReceipts          bool
	RequiresApprovedTemplates bool
	OptInMode                 OptInMode
	MaxPerMinute              int
	MaxBodyRunes              int
	// MeteredMessages marks channels whose messages count against the
	// organization's monthly message quota (WhatsApp in the beta plan, ADR-018
	// §3.7). The dispatcher reserves one unit before sending and releases it if
	// the provider does not accept the message (CTO #70).
	MeteredMessages bool
}

// Destination holds the decrypted delivery target passed to a Sender adapter.
// Address MUST NEVER be written to logs or error messages.
type Destination struct {
	Channel        Channel
	DestinationID  string
	Address        string // Email address, Telegram chat_id, or E.164 phone number
	Label          string // Redacted/human-readable label for UI history
	VerifiedSender string // Optional verified sender binding (e.g. WhatsApp opt-in)
}

// OutboundMessage is the provider-agnostic message rendered by the domain
// renderer (ADR-020 §3.4). Adapters only translate this into their wire format.
type OutboundMessage struct {
	IdempotencyKey  string
	TemplateID      string
	TemplateVersion string
	Subject         string
	TextBody        string
	HTMLBody        string
	TriggeredAt     time.Time
	Metadata        map[string]string
	// Actions are questions to the person, as buttons. Only adapters that are
	// also a Responder can bring the answer back; the others ignore them.
	Actions []Action
}

// Action is one button. Its ID comes back as the Token of an EventAction.
type Action struct {
	ID      string // at most 100 characters
	Label   string
	Primary bool
}

// SendResult captures the provider-neutral outcome of a successful Send call.
type SendResult struct {
	ProviderMessageID string
}

// SanitizeHeaderValue strips CR, LF, and NUL bytes to prevent header injection.
func SanitizeHeaderValue(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	return strings.TrimSpace(r.Replace(s))
}
