// Package workflows delivers alerts to Microsoft Teams through Workflows
// webhooks (ADR-041). The webhook URL is the credential: it never appears in
// errors or logs.
package workflows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName  = "workflows"
	codePrefix    = "teams"
	maxPerMinute  = 60
	maxBodyRunes  = 4000 // well below the 28 KB card limit, even when escaped
	maxTitleRunes = 150
	maxReplyBytes = 4 << 10
	maxURLBytes   = 2048
)

// allowedHostSuffixes are the hosts Microsoft uses for Workflows webhooks. The
// retired webhook.office.com connectors are not accepted.
var allowedHostSuffixes = []string{".logic.azure.com", ".api.powerplatform.com"}

// Doer sends HTTP requests. In production it is the ssrf client (ADR-012 §3.2).
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ErrInvalidURL reports a URL that is not a Teams Workflows webhook.
var ErrInvalidURL = errors.New("workflows: not a Teams Workflows webhook URL")

// ValidateURL accepts only signed https URLs on the Microsoft Workflows hosts.
func ValidateURL(raw string) error {
	if len(raw) > maxURLBytes {
		return ErrInvalidURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return ErrInvalidURL
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && p != "443" {
		return ErrInvalidURL
	}
	if u.Query().Get("sig") == "" || !strings.Contains(u.Path, "/workflows/") {
		return ErrInvalidURL
	}
	for _, suffix := range allowedHostSuffixes {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return nil
		}
	}
	return ErrInvalidURL
}

// Sender implements port.Sender for Microsoft Teams.
type Sender struct{ client Doer }

// New builds a Sender on top of client.
func New(client Doer) (*Sender, error) {
	if client == nil {
		return nil, errors.New("workflows: http client is required")
	}
	return &Sender{client: client}, nil
}

// Channel returns port.ChannelTeams.
func (*Sender) Channel() port.Channel { return port.ChannelTeams }

// Provider returns "workflows".
func (*Sender) Provider() string { return providerName }

// Capabilities declares the Teams limits.
func (*Sender) Capabilities() port.Capabilities {
	return port.Capabilities{OptInMode: port.OptInNone, MaxPerMinute: maxPerMinute, MaxBodyRunes: maxBodyRunes}
}

type textBlock struct {
	Type   string `json:"type"`
	Text   string `json:"text"`
	Wrap   bool   `json:"wrap"`
	Weight string `json:"weight,omitempty"`
}

type card struct {
	Schema  string      `json:"$schema"`
	Type    string      `json:"type"`
	Version string      `json:"version"`
	Body    []textBlock `json:"body"`
}

type attachment struct {
	ContentType string `json:"contentType"`
	Content     card   `json:"content"`
}

type payload struct {
	Type        string       `json:"type"`
	Attachments []attachment `json:"attachments"`
}

// Send posts msg as an Adaptive Card. TextBlock interprets a subset of Markdown,
// so event data is escaped line by line.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	if ValidateURL(dest.Address) != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "teams_invalid_url"}
	}
	blocks := []textBlock{{Type: "TextBlock", Text: escape(truncate(msg.Subject, maxTitleRunes)), Wrap: true, Weight: "Bolder"}}
	for _, line := range strings.Split(truncate(msg.TextBody, maxBodyRunes), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			blocks = append(blocks, textBlock{Type: "TextBlock", Text: escape(line), Wrap: true})
		}
	}
	body, err := json.Marshal(payload{Type: "message", Attachments: []attachment{{
		ContentType: "application/vnd.microsoft.card.adaptive",
		Content:     card{Schema: "http://adaptivecards.io/schemas/adaptive-card.json", Type: "AdaptiveCard", Version: "1.4", Body: blocks},
	}}})
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "marshal_error"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest.Address, bytes.NewReader(body))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "teams_invalid_url"}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := s.client.Do(req)
	if err != nil {
		return port.SendResult{}, port.ClassifyTransportError(ctx, codePrefix, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReplyBytes))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		return port.SendResult{ProviderMessageID: msg.IdempotencyKey}, nil
	}
	return port.SendResult{}, port.ClassifyHTTPStatus(codePrefix, resp.StatusCode, resp.Header)
}

// escape neutralizes Markdown. A URL written as plain text stays readable and
// shows its real target.
func escape(s string) string {
	return strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`,
		"(", `\(`, ")", `\)`, "<", "&lt;", ">", "&gt;", "#", `\#`, "~", `\~`,
		"{", "\u200b{", // card templating and {{DATE()}} functions
	).Replace(s)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
