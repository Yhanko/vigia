// Package incomingwebhook delivers alerts to Slack incoming webhooks (ADR-041).
// The webhook URL is the credential: it never appears in errors or logs.
package incomingwebhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName  = "incomingwebhook"
	codePrefix    = "slack"
	slackHost     = "hooks.slack.com"
	maxPerMinute  = 60   // Slack allows about one message per second per webhook
	maxBodyRunes  = 2900 // section text is limited to 3000 characters
	maxTitleRunes = 150  // header block limit
	maxReplyBytes = 4 << 10
)

var webhookPath = regexp.MustCompile(`^/services/[A-Za-z0-9]{1,64}/[A-Za-z0-9]{1,64}/[A-Za-z0-9]{1,128}$`)

// invalidDestinationReplies are the Slack answers meaning the webhook or its
// channel no longer exists.
var invalidDestinationReplies = map[string]bool{
	"no_service": true, "no_service_id": true, "invalid_token": true, "no_team": true, "team_disabled": true,
	"channel_not_found": true, "channel_is_archived": true, "action_prohibited": true, "user_not_found": true,
}

// Doer sends HTTP requests. In production it is the ssrf client (ADR-012 §3.2).
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ErrInvalidURL reports a URL that is not a Slack incoming webhook.
var ErrInvalidURL = errors.New("incomingwebhook: not a Slack incoming webhook URL")

// ValidateURL accepts only https://hooks.slack.com/services/... URLs.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != slackHost || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !webhookPath.MatchString(u.EscapedPath()) {
		return ErrInvalidURL
	}
	return nil
}

// Sender implements port.Sender for Slack.
type Sender struct{ client Doer }

// New builds a Sender on top of client.
func New(client Doer) (*Sender, error) {
	if client == nil {
		return nil, errors.New("incomingwebhook: http client is required")
	}
	return &Sender{client: client}, nil
}

// Channel returns port.ChannelSlack.
func (*Sender) Channel() port.Channel { return port.ChannelSlack }

// Provider returns "incomingwebhook".
func (*Sender) Provider() string { return providerName }

// Capabilities declares the Slack limits.
func (*Sender) Capabilities() port.Capabilities {
	return port.Capabilities{OptInMode: port.OptInNone, MaxPerMinute: maxPerMinute, MaxBodyRunes: maxBodyRunes}
}

type text struct {
	Type  string `json:"type"`
	Text  string `json:"text"`
	Emoji *bool  `json:"emoji,omitempty"`
}

type block struct {
	Type string `json:"type"`
	Text text   `json:"text"`
}

type payload struct {
	Text        string  `json:"text"` // notification preview and screen readers
	Blocks      []block `json:"blocks"`
	UnfurlLinks bool    `json:"unfurl_links"`
	UnfurlMedia bool    `json:"unfurl_media"`
}

// Send posts msg as plain text blocks. Event data is never interpreted as mrkdwn,
// so it cannot mention a channel or disguise a link.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	if ValidateURL(dest.Address) != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "slack_invalid_url"}
	}
	noEmoji := false
	body, err := json.Marshal(payload{
		// The top-level text is always parsed as mrkdwn: escape it.
		Text: escape(truncate(msg.Subject, maxTitleRunes)),
		Blocks: []block{
			{Type: "header", Text: text{Type: "plain_text", Text: orDefault(truncate(msg.Subject, maxTitleRunes), "Vigia"), Emoji: &noEmoji}},
			{Type: "section", Text: text{Type: "plain_text", Text: orDefault(truncate(msg.TextBody, maxBodyRunes), "-"), Emoji: &noEmoji}},
		},
	})
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "marshal_error"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest.Address, bytes.NewReader(body))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "slack_invalid_url"}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := s.client.Do(req)
	if err != nil {
		return port.SendResult{}, port.ClassifyTransportError(ctx, codePrefix, err)
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if resp.StatusCode == http.StatusOK {
		// Slack returns no message ID; the idempotency key identifies the delivery.
		return port.SendResult{ProviderMessageID: msg.IdempotencyKey}, nil
	}
	if code := strings.TrimSpace(string(reply)); resp.StatusCode < 500 && invalidDestinationReplies[code] {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "slack_" + code}
	}
	return port.SendResult{}, port.ClassifyHTTPStatus(codePrefix, resp.StatusCode, resp.Header)
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
