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
	EventStatus         InboundEventType = "status" // the person asks what is linked
	EventAction         InboundEventType = "action" // the person pressed a button; see Action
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
	ChatTitle         string // Optional human label (e.g. name of the person in the chat)
	ProviderMessageID string // External message ID for delivery receipts
	Reason            string // Optional normalized reason code
	OccurredAt        time.Time
	// RequestID identifies the request of the provider. A second request with
	// the same one is refused.
	RequestID string
	// Room is set when the event comes from a place shared with other people.
	Room *Room
}

// Room is a shared place, such as a channel of a server. The adapter fills it
// only from authenticated data.
type Room struct {
	Address  string // never logged
	Title    string
	Managed  bool // the person may manage the place
	Writable bool // we may write there
}

// InboundReply is what the person who caused an event reads.
type InboundReply struct {
	Text   string
	Closes bool // the question was answered: take its buttons away
}
