package notifications

import (
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/platform/clock"
)

func TestSanitizeHeaderValueAndHTMLTemplates(t *testing.T) {
	subj := RenderEmailSubject(Message{
		ProjectName: "Payments\r\nBcc: evil@attacker.com",
		Environment: "production",
		TriggerType: "new_issue",
		Title:       "Panic\nX-Injected: 1",
	})
	if strings.ContainsAny(subj, "\r\n\x00") {
		t.Fatalf("SMTP header injection not stripped: %q", subj)
	}

	tg := RenderTelegramHTML(Message{
		ProjectName: "Shop <script>",
		Environment: "prod & stage",
		TriggerType: "spike",
		Level:       "error",
		Title:       "Error <b>untrusted</b> & \"quoted\"",
		EventCount:  42,
		IssueURL:    "https://app.vigia.ao/issues/1?a=1&b=2",
	})
	if strings.Contains(tg, "<script>") || strings.Contains(tg, "<b>untrusted</b>") {
		t.Fatalf("Telegram HTML failed to escape untrusted content: %s", tg)
	}
	if !strings.Contains(tg, "&lt;script&gt;") || !strings.Contains(tg, "&amp;") {
		t.Fatalf("expected escaped entities in Telegram HTML: %s", tg)
	}
}

func TestCircuitBreakerAndQuietHours(t *testing.T) {
	now := time.Date(2026, 11, 28, 23, 30, 0, 0, time.UTC)
	fc := clock.NewFake(now)
	cb := NewCircuitBreaker(3, 30*time.Second, fc)

	if !cb.Allow(ChannelEmail) {
		t.Fatalf("breaker should start closed")
	}
	cb.RecordFailure(ChannelEmail)
	cb.RecordFailure(ChannelEmail)
	if !cb.Allow(ChannelEmail) {
		t.Fatalf("breaker should stay closed below threshold")
	}
	cb.RecordFailure(ChannelEmail)
	if cb.Allow(ChannelEmail) {
		t.Fatalf("breaker should open after 3 failures")
	}
	fc.Advance(31 * time.Second)
	if !cb.Allow(ChannelEmail) {
		t.Fatalf("breaker should allow half-open probe after cooldown")
	}
	cb.RecordSuccess(ChannelEmail)
	if !cb.Allow(ChannelEmail) {
		t.Fatalf("breaker should close after success")
	}

	// Overnight quiet hours 22:00 -> 07:00 UTC.
	s, e := int16(22), int16(7)
	if !IsInQuietHours(now, &s, &e, "UTC") {
		t.Fatalf("23:30 should be inside 22..7 quiet hours")
	}
	daytime := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if IsInQuietHours(daytime, &s, &e, "UTC") {
		t.Fatalf("12:00 should be outside 22..7 quiet hours")
	}
}
