package notifications

import (
	"crypto/hmac"
	"crypto/sha256"
	"strings"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

// NormalizeDestinationAddress produces a canonical representation per channel
// before computing its blind HMAC-SHA256 index (CTO #65).
func NormalizeDestinationAddress(ch port.Channel, raw string) string {
	s := strings.TrimSpace(raw)
	switch ch {
	case port.ChannelEmail:
		return strings.ToLower(s)
	case port.ChannelWhatsApp:
		// Canonical E.164: '+' followed by digits only.
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] >= '0' && s[i] <= '9' {
				b.WriteByte(s[i])
			}
		}
		if b.Len() == 0 {
			return ""
		}
		return "+" + b.String()
	default:
		return s
	}
}

// ComputeAddressHMAC computes the 32-byte blind index HMAC-SHA256(pepper, channel+":"+normalized)
// used for pre-tenant webhook lookup without storing plaintext addresses (CTO #65).
func ComputeAddressHMAC(pepper []byte, ch port.Channel, addr string) []byte {
	norm := NormalizeDestinationAddress(ch, addr)
	if len(pepper) == 0 || norm == "" {
		return nil
	}
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(string(ch) + ":" + norm))
	return mac.Sum(nil)
}

// MaskPhone masks an E.164 phone number for UI display (e.g. "+2449 ••• ••• 123").
func MaskPhone(e164 string) string {
	norm := NormalizeDestinationAddress(port.ChannelWhatsApp, e164)
	if len(norm) < 7 {
		return "***"
	}
	return norm[:5] + " ••• ••• " + norm[len(norm)-3:]
}
