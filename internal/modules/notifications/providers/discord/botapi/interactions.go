package botapi

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	interactionsRoute = "/integrations/discord/botapi/interactions"
	// maxClockSkew is how old, or how far ahead, a signed request may be.
	maxClockSkew = 5 * time.Minute

	interactionPing      = 1
	interactionCommand   = 2
	interactionComponent = 3

	responsePong          = 1
	responseMessage       = 4
	responseUpdateMessage = 7
)

var errUnsupported = errors.New("botapi: unsupported interaction")

// Inbound handles the signed interactions of Discord.
type Inbound struct {
	key ed25519.PublicKey
	now func() time.Time
}

// NewInbound constructs an Inbound. now is time.Now, except in tests.
func NewInbound(cfg Config, now func() time.Time) (*Inbound, error) {
	if len(cfg.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("botapi: public key is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Inbound{key: cfg.PublicKey, now: now}, nil
}

// Channel implements port.InboundHandler.
func (h *Inbound) Channel() port.Channel { return port.ChannelDiscord }

// Provider implements port.InboundHandler.
func (h *Inbound) Provider() string { return providerName }

// Route implements port.InboundHandler.
func (h *Inbound) Route() string { return interactionsRoute }

// Verify checks the signature over the timestamp and the body, and then the age.
func (h *Inbound) Verify(r *http.Request, body []byte) error {
	timestamp := r.Header.Get("X-Signature-Timestamp")
	signature, err := hex.DecodeString(r.Header.Get("X-Signature-Ed25519"))
	if err != nil || len(signature) != ed25519.SignatureSize || timestamp == "" || len(timestamp) > 20 {
		return errors.New("botapi: missing or malformed signature")
	}
	signed := make([]byte, 0, len(timestamp)+len(body))
	signed = append(append(signed, timestamp...), body...)
	if !ed25519.Verify(h.key, signed, signature) {
		return errors.New("botapi: invalid signature")
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return errors.New("botapi: invalid timestamp")
	}
	if age := h.now().Sub(time.Unix(seconds, 0)); age > maxClockSkew || age < -maxClockSkew {
		return errors.New("botapi: request too old")
	}
	return nil
}

type person struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	GlobalName string `json:"global_name"`
}

type interaction struct {
	ID        string  `json:"id"`
	Type      int     `json:"type"`
	GuildID   string  `json:"guild_id"`
	ChannelID string  `json:"channel_id"`
	User      *person `json:"user"` // in a private conversation
	Member    *struct {
		User        *person `json:"user"`
		Permissions string  `json:"permissions"`
	} `json:"member"` // in a server
	Channel struct {
		Name string `json:"name"`
	} `json:"channel"`
	AppPermissions string `json:"app_permissions"`
	Data           struct {
		Name     string   `json:"name"`
		CustomID string   `json:"custom_id"`
		Options  []option `json:"options"`
	} `json:"data"`
}

type option struct {
	Name    string          `json:"name"`
	Value   json.RawMessage `json:"value"`
	Options []option        `json:"options"`
}

// Parse implements port.InboundHandler. A ping has no events.
func (h *Inbound) Parse(body []byte) ([]port.InboundEvent, error) {
	var in interaction
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("botapi: malformed interaction")
	}
	if in.Type == interactionPing {
		return nil, nil
	}
	who := in.User
	if in.Member != nil {
		who = in.Member.User
	}
	if who == nil || !isSnowflake(who.ID) || !isSnowflake(in.ID) {
		return nil, errors.New("botapi: interaction without a person")
	}
	ev := port.InboundEvent{
		Channel: port.ChannelDiscord, Provider: providerName, RequestID: in.ID,
		Address: userPrefix + who.ID, ChatTitle: who.GlobalName, OccurredAt: h.now().UTC(),
	}
	if ev.ChatTitle == "" {
		ev.ChatTitle = who.Username
	}
	if in.GuildID != "" {
		if in.Member == nil || !isSnowflake(in.ChannelID) {
			return nil, errors.New("botapi: interaction without a member or a channel")
		}
		ev.Room = &port.Room{
			Address:  channelPrefix + in.ChannelID,
			Title:    "#" + in.Channel.Name,
			Managed:  hasAny(in.Member.Permissions, permAdmin|permManageServer),
			Writable: hasAny(in.AppPermissions, permAdmin) || hasAny(in.AppPermissions, permViewChannel) && hasAny(in.AppPermissions, permSendMessages),
		}
	}
	switch in.Type {
	case interactionComponent:
		ev.Type, ev.Token = port.EventAction, in.Data.CustomID
	case interactionCommand:
		if in.Data.Name != commandName || len(in.Data.Options) != 1 {
			return nil, errUnsupported
		}
		sub := in.Data.Options[0]
		switch sub.Name {
		case subLink:
			ev.Type = port.EventLinkAccount
			for _, o := range sub.Options {
				if o.Name == optionCode && json.Unmarshal(o.Value, &ev.Token) != nil {
					return nil, errUnsupported
				}
			}
			ev.Token = strings.TrimSpace(ev.Token)
		case subStop:
			ev.Type = port.EventOptOut
		case subStatus:
			ev.Type = port.EventStatus
		default:
			return nil, errUnsupported
		}
	default:
		return nil, errUnsupported
	}
	return []port.InboundEvent{ev}, nil
}

// hasAny reads a permission set, which comes as a decimal string.
func hasAny(set string, bits uint64) bool {
	n, err := strconv.ParseUint(set, 10, 64)
	return err == nil && n&bits != 0
}

// Respond implements port.Responder. Only the person who wrote sees the
// answer, except when it replaces the question they just answered.
func (h *Inbound) Respond(body []byte, reply *port.InboundReply) ([]byte, error) {
	var in interaction
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("botapi: malformed interaction")
	}
	if in.Type == interactionPing {
		return json.Marshal(map[string]int{"type": responsePong})
	}
	if reply == nil {
		return nil, errUnsupported
	}
	out := struct {
		Type int     `json:"type"`
		Data message `json:"data"`
	}{Type: responseMessage, Data: plainMessage(reply.Text)}
	if reply.Closes && in.Type == interactionComponent {
		out.Type = responseUpdateMessage
	} else {
		out.Data.Flags |= flagEphemeral
	}
	return json.Marshal(out)
}
