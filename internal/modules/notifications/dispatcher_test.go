package notifications

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/clock"
)

func TestRenderAlertHeaderSanitizationHTMLAndMaxBodyRunes(t *testing.T) {
	emailMsg := RenderAlert(port.ChannelEmail, port.Capabilities{}, AlertContent{
		ProjectName: "Payments\r\nBcc: evil@attacker.com",
		Environment: "production",
		TriggerType: "new_issue",
		Title:       "Panic\nX-Injected: 1",
		EventCount:  3,
	})
	if strings.ContainsAny(emailMsg.Subject, "\r\n\x00") {
		t.Fatalf("SMTP header injection not stripped: %q", emailMsg.Subject)
	}
	if emailMsg.TextBody == "" || emailMsg.HTMLBody == "" {
		t.Fatalf("expected both TextBody and HTMLBody for email")
	}

	discord := RenderAlert(port.ChannelDiscord, port.Capabilities{MaxBodyRunes: 120}, AlertContent{
		ProjectName: "Shop",
		Title:       strings.Repeat("x", 200),
		IssueURL:    "https://app.vigia.ao/issues/1",
	})
	if strings.Contains(discord.TextBody, "https://") || discord.Metadata["url"] != "https://app.vigia.ao/issues/1" {
		t.Fatalf("the link must go apart from the text: %q %v", discord.TextBody, discord.Metadata)
	}
	if utf8.RuneCountInString(discord.TextBody) > 120 {
		t.Fatalf("expected at most 120 runes, got %d", utf8.RuneCountInString(discord.TextBody))
	}
}

func TestCircuitBreakerAndQuietHours(t *testing.T) {
	now := time.Date(2026, 11, 28, 23, 30, 0, 0, time.UTC)
	fc := clock.NewFake(now)
	cb := NewCircuitBreaker(3, 30*time.Second, fc)

	if !cb.Allow(string(port.ChannelEmail)) {
		t.Fatalf("breaker should start closed")
	}
	cb.RecordFailure(string(port.ChannelEmail))
	cb.RecordFailure(string(port.ChannelEmail))
	if !cb.Allow(string(port.ChannelEmail)) {
		t.Fatalf("breaker should stay closed below threshold")
	}
	cb.RecordFailure(string(port.ChannelEmail))
	if cb.Allow(string(port.ChannelEmail)) {
		t.Fatalf("breaker should open after 3 failures")
	}
	fc.Advance(31 * time.Second)
	if !cb.Allow(string(port.ChannelEmail)) {
		t.Fatalf("breaker should allow half-open probe after cooldown")
	}
	cb.RecordSuccess(string(port.ChannelEmail))
	if !cb.Allow(string(port.ChannelEmail)) {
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
