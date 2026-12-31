package port

import (
	"context"
	"net/http"
)

// Sender is the required outbound delivery port implemented by every
// notification provider adapter (ADR-020 §3.2).
type Sender interface {
	Channel() Channel
	Provider() string
	Capabilities() Capabilities
	Send(ctx context.Context, dest Destination, msg OutboundMessage) (SendResult, error)
}

// HealthStatus reports an adapter's connectivity/readiness state.
type HealthStatus struct {
	Healthy bool
	Detail  string
}

// HealthChecker is an optional port for adapters that can verify upstream health
// (e.g. session-based WhatsApp gateways or API ping endpoints).
type HealthChecker interface {
	Health(ctx context.Context) (HealthStatus, error)
}

// InboundHandler is an optional port for adapters that receive provider webhooks
// (Discord interactions, email bounces/complaints, WhatsApp opt-in/out).
// Route MUST follow "/integrations/{channel}/{provider}/..." (ADR-020 §3.6).
type InboundHandler interface {
	Channel() Channel
	Provider() string
	Route() string
	Verify(r *http.Request, body []byte) error
	Parse(body []byte) ([]InboundEvent, error)
}

// Responder is an optional port for an InboundHandler whose provider shows the
// answer to the request to the person who caused it, and waits only a moment
// for it. All customers of such a provider arrive from its few addresses.
type Responder interface {
	// Respond encodes the answer. reply is nil when the request had no events.
	Respond(body []byte, reply *InboundReply) (json []byte, err error)
}
