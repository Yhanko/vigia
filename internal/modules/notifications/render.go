package notifications

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

// TemplateVersionV1 identifies the versioned notification message templates (TASKS 2.6).
// Note (README §7.7): "sent" means accepted by the external provider,
// NOT guaranteed end-to-end receipt on the user's device.
const TemplateVersionV1 = "v1"

// AlertContent is the PII-free, stacktrace-free domain payload rendered by the
// domain renderer into a provider-neutral port.OutboundMessage (ADR-020 §3.4).
type AlertContent struct {
	IdempotencyKey  string
	TemplateID      string
	TemplateVersion string
	ProjectName     string
	Environment     string
	TriggerType     string
	Level           string
	Title           string
	EventCount      int64
	IssueURL        string // absolute link to the issue or incident
	Path            string // the same link, relative to the application
	TriggeredAt     time.Time
}

// TruncateText truncates s to at most maxRunes runes with an ellipsis.
func TruncateText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// RenderAlert produces a provider-neutral port.OutboundMessage for channel ch,
// respecting the adapter's declared port.Capabilities (such as MaxBodyRunes)
// without ever branching on provider names (ADR-020 §3.3, §3.4).
func RenderAlert(ch port.Channel, caps port.Capabilities, content AlertContent) port.OutboundMessage {
	tplID := content.TemplateID
	if tplID == "" {
		tplID = "alert"
	}
	tplVer := content.TemplateVersion
	if tplVer == "" {
		tplVer = TemplateVersionV1
	}

	subject := RenderEmailSubject(content)
	textBody := RenderEmailText(content)
	var htmlBody string

	switch ch {
	case port.ChannelTelegram:
		htmlBody = RenderTelegramHTML(content)
	case port.ChannelEmail:
		htmlBody = RenderEmailHTML(content)
	default:
		// Plain-text channels (e.g. WhatsApp) use TextBody only.
		htmlBody = ""
	}

	if caps.MaxBodyRunes > 0 {
		textBody = TruncateText(textBody, caps.MaxBodyRunes)
		if htmlBody != "" {
			htmlBody = TruncateText(htmlBody, caps.MaxBodyRunes)
		}
	}

	return port.OutboundMessage{
		IdempotencyKey:  content.IdempotencyKey,
		TemplateID:      tplID,
		TemplateVersion: tplVer,
		Subject:         subject,
		TextBody:        textBody,
		HTMLBody:        htmlBody,
		TriggeredAt:     content.TriggeredAt,
		// Rich channels (webhook, Web Push, Slack, Teams) build their own layout.
		Metadata: map[string]string{
			"project":      content.ProjectName,
			"environment":  content.Environment,
			"severity":     content.Level,
			"trigger":      content.TriggerType,
			"url":          content.IssueURL,
			"relative_url": content.Path,
		},
	}
}

// subjectLabel names what the alert is about: an error or an incident.
func (c AlertContent) subjectLabel() string {
	switch c.TriggerType {
	case alerts.TriggerMetric, alerts.TriggerMonitor, alerts.TriggerPlatform, alerts.TriggerRecovered, alerts.TriggerEscalation:
		return "Incidente"
	default:
		return "Erro"
	}
}

// RenderEmailSubject returns a header-injection-safe subject line without PII.
func RenderEmailSubject(msg AlertContent) string {
	proj := port.SanitizeHeaderValue(TruncateText(msg.ProjectName, 40))
	if proj == "" {
		proj = "Vigia"
	}
	env := port.SanitizeHeaderValue(TruncateText(msg.Environment, 24))
	if env == "" {
		env = "production"
	}
	title := port.SanitizeHeaderValue(TruncateText(msg.Title, 90))
	return fmt.Sprintf("[Vigia][%s/%s] %s: %s", proj, env, port.SanitizeHeaderValue(msg.TriggerType), title)
}

// RenderEmailText renders the plain-text v1 alert body (no PII, no full stack trace).
func RenderEmailText(msg AlertContent) string {
	title := TruncateText(msg.Title, 160)
	var b strings.Builder
	fmt.Fprintf(&b, "Alerta Vigia (%s)\n", msg.TriggerType)
	fmt.Fprintf(&b, "Projecto: %s\n", TruncateText(msg.ProjectName, 64))
	fmt.Fprintf(&b, "Ambiente: %s\n", TruncateText(msg.Environment, 32))
	fmt.Fprintf(&b, "Nível: %s\n", msg.Level)
	fmt.Fprintf(&b, "Ocorrências: %d\n", msg.EventCount)
	fmt.Fprintf(&b, "%s: %s\n", msg.subjectLabel(), title)
	if msg.IssueURL != "" {
		fmt.Fprintf(&b, "Abrir no Vigia: %s\n", msg.IssueURL)
	}
	return b.String()
}

// RenderEmailHTML renders the accessible, HTML-escaped v1 email body.
func RenderEmailHTML(msg AlertContent) string {
	title := html.EscapeString(TruncateText(msg.Title, 160))
	proj := html.EscapeString(TruncateText(msg.ProjectName, 64))
	env := html.EscapeString(TruncateText(msg.Environment, 32))
	lvl := html.EscapeString(msg.Level)
	trig := html.EscapeString(msg.TriggerType)
	linkHTML := ""
	if msg.IssueURL != "" {
		safeURL := html.EscapeString(msg.IssueURL)
		linkHTML = fmt.Sprintf(`<p><a href="%s">Abrir no Vigia</a></p>`, safeURL)
	}
	return fmt.Sprintf(
		`<!doctype html><html lang="pt"><body><h2>Alerta Vigia (%s)</h2><ul><li><strong>Projecto:</strong> %s</li><li><strong>Ambiente:</strong> %s</li><li><strong>Nível:</strong> %s</li><li><strong>Ocorrências:</strong> %d</li></ul><p><strong>%s:</strong> %s</p>%s</body></html>`,
		trig, proj, env, lvl, msg.EventCount, msg.subjectLabel(), title, linkHTML,
	)
}

// RenderTelegramHTML renders the Telegram parse_mode=HTML v1 message with strict
// HTML escaping (<, >, &) on all untrusted event fields (TASKS 2.7).
func RenderTelegramHTML(msg AlertContent) string {
	title := html.EscapeString(TruncateText(msg.Title, 160))
	proj := html.EscapeString(TruncateText(msg.ProjectName, 64))
	env := html.EscapeString(TruncateText(msg.Environment, 32))
	lvl := html.EscapeString(msg.Level)
	trig := html.EscapeString(msg.TriggerType)
	var b strings.Builder
	fmt.Fprintf(&b, "<b>Vigia · %s</b>\n", trig)
	fmt.Fprintf(&b, "<b>Projecto:</b> %s (%s)\n", proj, env)
	fmt.Fprintf(&b, "<b>Nível:</b> %s · <b>Ocorrências:</b> %d\n", lvl, msg.EventCount)
	fmt.Fprintf(&b, "<b>%s:</b> %s", msg.subjectLabel(), title)
	if msg.IssueURL != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Abrir no Vigia</a>", html.EscapeString(msg.IssueURL))
	}
	return b.String()
}
