package textutil

import (
	"testing"
	"unicode/utf8"
)

func TestTruncate(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 3, "abc"},
		{"abcd", 3, "abc"},
		{"açã", 2, "a"},
		{"açã", 3, "aç"},
		{"ação", 0, ""},
		{"😀😀", 7, "😀"},
		{"ok\xff", 10, "ok"},
		{"", 5, ""},
	} {
		if got := Truncate(c.in, c.max); got != c.want || !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
