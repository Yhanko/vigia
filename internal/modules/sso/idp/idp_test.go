package idp

import (
	"errors"
	"strings"
	"testing"
)

func TestNewIdentity(t *testing.T) {
	got, err := NewIdentity("s", " Ana@Example.COM ", " Ana\u202e\n "+strings.Repeat("x", 200))
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "ana@example.com" || len([]rune(got.Name)) != maxNameRunes || strings.ContainsAny(got.Name, "\u202e\n") {
		t.Fatalf("got %+v", got)
	}
	for name, in := range map[string][2]string{
		"empty subject": {"", "a@b.test"}, "long subject": {strings.Repeat("s", 256), "a@b.test"},
		"control in subject": {"a\x00b", "a@b.test"}, "padded subject": {" a", "a@b.test"}, "invalid utf8": {"\xff", "a@b.test"},
		"no email": {"s", ""}, "no domain": {"s", "a"}, "display name": {"s", "A <a@b.test>"}, "two": {"s", "a@b.test,c@d.test"},
		"quoted": {"s", `"a@evil.test"@b.test`}, "unicode domain": {"s", "a@ex\u0430mple.com"}, "header injection": {"s", "a@b.test\r\nBcc: x"},
		"literal": {"s", "a@[127.0.0.1]"}, "long": {"s", strings.Repeat("a", 250) + "@b.test"},
	} {
		if got, err := NewIdentity(in[0], in[1], ""); !errors.Is(err, ErrRejected) || got != (Identity{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}
