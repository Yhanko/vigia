// Package textutil holds small text helpers shared by the modules.
package textutil

import (
	"strings"
	"unicode/utf8"
)

// Truncate shortens s to at most maxBytes bytes without splitting a character.
// PostgreSQL refuses text with half a character. Bytes that are not valid
// UTF-8 are removed for the same reason.
func Truncate(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= maxBytes {
		return s
	}
	cut := max(maxBytes, 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
