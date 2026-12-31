package botapi

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	// A message holds 2000 characters. The text gets 1600 and the link 300.
	maxTextUnits  = 1600
	maxLinkUnits  = 300
	maxCustomID   = 100
	maxButtonText = 80

	flagSuppressEmbeds = 1 << 2
	flagEphemeral      = 1 << 6

	componentRow    = 1
	componentButton = 2
	buttonPrimary   = 1
	buttonSecondary = 2
)

// message is a Create Message body, and the data of an interaction response.
type message struct {
	Content         string      `json:"content"`
	Nonce           string      `json:"nonce,omitempty"`
	EnforceNonce    bool        `json:"enforce_nonce,omitempty"`
	Flags           int         `json:"flags,omitempty"`
	AllowedMentions mentions    `json:"allowed_mentions"`
	Components      []component `json:"components"`
}

// mentions with an empty list: nobody is ever notified by the text.
type mentions struct {
	Parse []string `json:"parse"`
}

type component struct {
	Type       int         `json:"type"`
	Style      int         `json:"style,omitempty"`
	Label      string      `json:"label,omitempty"`
	CustomID   string      `json:"custom_id,omitempty"`
	Components []component `json:"components,omitempty"`
}

func plainMessage(text string) message {
	return message{
		Content:         codeBlock(text),
		Flags:           flagSuppressEmbeds,
		AllowedMentions: mentions{Parse: []string{}},
		Components:      []component{},
	}
}

func newMessage(msg port.OutboundMessage) message {
	link := msg.Metadata["url"]
	text := msg.TextBody
	if link != "" {
		// The neutral text ends with the link, which would be dead in the block.
		text = strings.Replace(text, "Abrir no Vigia: "+link, "", 1)
	}
	m := plainMessage(text)
	if safeLink(link) {
		m.Content += "\nAbrir no Vigia: <" + link + ">"
	}
	if m.Nonce = nonceOf(msg.IdempotencyKey); m.Nonce != "" {
		m.EnforceNonce = true
	}
	var buttons []component
	for _, a := range msg.Actions {
		if a.ID == "" || len(a.ID) > maxCustomID {
			continue
		}
		style := buttonSecondary
		if a.Primary {
			style = buttonPrimary
		}
		buttons = append(buttons, component{Type: componentButton, Style: style, Label: truncateUnits(a.Label, maxButtonText), CustomID: a.ID})
	}
	if len(buttons) > 0 {
		m.Components = []component{{Type: componentRow, Components: buttons}}
	}
	return m
}

// codeBlock shows text exactly as it is: inside a code block Discord reads no
// mention, no Markdown and no link. The only way out of the block is a
// backtick, so none is left. Invisible characters that could reorder the text
// are dropped too.
func codeBlock(text string) string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '`':
			b.WriteRune('ˋ')
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' || r == unicode.ReplacementChar:
		default:
			b.WriteRune(r)
		}
	}
	clean := truncateUnits(strings.TrimSpace(b.String()), maxTextUnits)
	if clean == "" {
		clean = "Vigia"
	}
	return "```\n" + clean + "\n```"
}

// truncateUnits cuts s to limit UTF-16 units, the strictest way to count.
func truncateUnits(s string, limit int) string {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	if n <= limit {
		return s
	}
	var b strings.Builder
	n = 1 // the ellipsis
	for _, r := range s {
		if n += utf16.RuneLen(r); n > limit {
			break
		}
		b.WriteRune(r)
	}
	return b.String() + "…"
}

func safeLink(raw string) bool {
	if raw == "" || len(raw) > maxLinkUnits || strings.ContainsAny(raw, "<> \r\n\t`") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}
