package port

import "time"

// InboundEventType enumerates normalized inbound webhook events across all
// providers (ADR-020 §3.2). Provider-specific payloads never leave the adapter.
type InboundEventType string

const (
	EventDelivered      InboundEventType = "delivered"
	EventBouncedHard    InboundEventType = "bounced_hard"
	EventBouncedSoft    InboundEventType = "bounced_soft"
	EventComplaint      InboundEventType = "complaint"
	EventUnsubscribed   InboundEventType = "unsubscribed"
	EventOptInReply     InboundEventType = "opt_in_reply"
	EventOptOut         InboundEventType = "opt_out"
	EventLinkAccount    InboundEventType = "link_account"
	EventConnectionUp   InboundEventType = "connection_up"
	EventConnectionDown InboundEventType = "connection_down"
)

// InboundEvent is the provider-neutral event produced by an InboundHandler.
type InboundEvent struct {
	Type              InboundEventType
	Channel           Channel
	Provider          string
	Address           string // Chat ID, email, or E.164 phone (never logged)
	Token             string // Single-use link or opt-in token if applicable
	ChatTitle         string // Optional human label (e.g. Telegram chat/group title)
	ProviderMessageID string // External message ID for delivery receipts
	Reason            string // Optional normalized reason code
	OccurredAt        time.Time
}
