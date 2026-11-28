package notifications

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strings"
	"time"
)

// TemplateVersionV1 identifies the versioned notification message templates (TASKS 2.6).
// Note (README §7.7): "sent" means accepted by the external provider (SMTP/Telegram),
// NOT guaranteed end-to-end receipt on the user's device.
const TemplateVersionV1 = "v1"

// Channel names.
const (
	ChannelEmail    = "email"
	ChannelTelegram = "telegram"
	ChannelWhatsApp = "whatsapp"
)

// ErrorClass classifies provider delivery failures for retry, circuit-breaker,
// and destination-deactivation decisions (TASKS 2.6).
type ErrorClass string

const (
	ErrClassRetryable          ErrorClass = "retryable"
	ErrClassPermanent          ErrorClass = "permanent"
	ErrClassInvalidDestination ErrorClass = "invalid_destination"
)

// DeliveryError wraps a provider send error with its classification and optional retry_after.
type DeliveryError struct {
	Class      ErrorClass
	Code       string
	RetryAfter time.Duration
	Cause      error
}

func (e *DeliveryError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("notifications[%s:%s]: %v", e.Class, e.Code, e.Cause)
	}
	return fmt.Sprintf("notifications[%s:%s]", e.Class, e.Code)
}

func (e *DeliveryError) Unwrap() error { return e.Cause }

// ClassifyError extracts ErrorClass, code, and retryAfter from err (defaults to retryable).
func ClassifyError(err error) (ErrorClass, string, time.Duration) {
	if err == nil {
		return "", "", 0
	}
	var de *DeliveryError
	if errors.As(err, &de) {
		code := de.Code
		if code == "" {
			code = string(de.Class)
		}
		return de.Class, code, de.RetryAfter
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrClassRetryable, "timeout", 0
	}
	return ErrClassRetryable, "provider_error", 0
}

// DestinationTarget holds the decrypted delivery target passed to a Channel adapter.
type DestinationTarget struct {
	Channel       string
	DestinationID string
	Address       string // Email address or Telegram chat_id (never logged)
	Label         string // Redacted/human-readable label for UI history
}

// Message is the PII-free, stacktrace-free alert payload rendered by channel templates.
type Message struct {
	IdempotencyKey  string
	TemplateVersion string
	ProjectName     string
	Environment     string
	TriggerType     string
	Level           string
	Title           string
	EventCount      int64
	IssueURL        string
	TriggeredAt     time.Time
}

// Channel is the single adapter interface implemented by Email (SMTP), Telegram,
// and future WhatsApp providers (TASKS 2.6).
type Channel interface {
	Name() string
	Send(ctx context.Context, destination DestinationTarget, msg Message) (providerMessageID string, err error)
}

// SanitizeHeaderValue strips CR, LF, and NUL bytes to prevent SMTP header injection (TASKS 2.7).
func SanitizeHeaderValue(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	return strings.TrimSpace(r.Replace(s))
}

// TruncateText truncates s to at most maxRunes runes with an ellipsis.
func TruncateText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// RenderEmailSubject returns a header-injection-safe subject line without PII.
func RenderEmailSubject(msg Message) string {
	proj := SanitizeHeaderValue(TruncateText(msg.ProjectName, 40))
	if proj == "" {
		proj = "Vigia"
	}
	env := SanitizeHeaderValue(TruncateText(msg.Environment, 24))
	if env == "" {
		env = "production"
	}
	title := SanitizeHeaderValue(TruncateText(msg.Title, 90))
	return fmt.Sprintf("[Vigia][%s/%s] %s: %s", proj, env, SanitizeHeaderValue(msg.TriggerType), title)
}

// RenderEmailText renders the plain-text v1 email body (no PII, no full stack trace).
func RenderEmailText(msg Message) string {
	title := TruncateText(msg.Title, 160)
	var b strings.Builder
	fmt.Fprintf(&b, "Alerta Vigia (%s)\n", msg.TriggerType)
	fmt.Fprintf(&b, "Projecto: %s\n", TruncateText(msg.ProjectName, 64))
	fmt.Fprintf(&b, "Ambiente: %s\n", TruncateText(msg.Environment, 32))
	fmt.Fprintf(&b, "Nível: %s\n", msg.Level)
	fmt.Fprintf(&b, "Ocorrências: %d\n", msg.EventCount)
	fmt.Fprintf(&b, "Erro: %s\n", title)
	if msg.IssueURL != "" {
		fmt.Fprintf(&b, "Abrir no Vigia: %s\n", msg.IssueURL)
	}
	return b.String()
}

// RenderEmailHTML renders the accessible, HTML-escaped v1 email body.
func RenderEmailHTML(msg Message) string {
	title := html.EscapeString(TruncateText(msg.Title, 160))
	proj := html.EscapeString(TruncateText(msg.ProjectName, 64))
	env := html.EscapeString(TruncateText(msg.Environment, 32))
	lvl := html.EscapeString(msg.Level)
	trig := html.EscapeString(msg.TriggerType)
	linkHTML := ""
	if msg.IssueURL != "" {
		safeURL := html.EscapeString(msg.IssueURL)
		linkHTML = fmt.Sprintf(`<p><a href="%s">Abrir issue no Vigia</a></p>`, safeURL)
	}
	return fmt.Sprintf(
		`<!doctype html><html lang="pt"><body><h2>Alerta Vigia (%s)</h2><ul><li><strong>Projecto:</strong> %s</li><li><strong>Ambiente:</strong> %s</li><li><strong>Nível:</strong> %s</li><li><strong>Ocorrências:</strong> %d</li></ul><p><strong>Erro:</strong> %s</p>%s</body></html>`,
		trig, proj, env, lvl, msg.EventCount, title, linkHTML,
	)
}

// RenderTelegramHTML renders the Telegram parse_mode=HTML v1 message with strict
// HTML escaping (<, >, &) on all untrusted event fields (TASKS 2.7).
func RenderTelegramHTML(msg Message) string {
	title := html.EscapeString(TruncateText(msg.Title, 160))
	proj := html.EscapeString(TruncateText(msg.ProjectName, 64))
	env := html.EscapeString(TruncateText(msg.Environment, 32))
	lvl := html.EscapeString(msg.Level)
	trig := html.EscapeString(msg.TriggerType)
	var b strings.Builder
	fmt.Fprintf(&b, "<b>Vigia · %s</b>\n", trig)
	fmt.Fprintf(&b, "<b>Projecto:</b> %s (%s)\n", proj, env)
	fmt.Fprintf(&b, "<b>Nível:</b> %s · <b>Ocorrências:</b> %d\n", lvl, msg.EventCount)
	fmt.Fprintf(&b, "<b>Erro:</b> %s", title)
	if msg.IssueURL != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Abrir no Vigia</a>", html.EscapeString(msg.IssueURL))
	}
	return b.String()
}
