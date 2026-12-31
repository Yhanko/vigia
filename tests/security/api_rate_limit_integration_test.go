//go:build integration

package security_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/tests/internal/apptest"
)

// TestAPIRateLimit: signed-in people are counted by session, so colleagues
// behind one address do not block each other (CTO #118).
func TestAPIRateLimit(t *testing.T) {
	app := apptest.Start(t)
	app.Run(t, "api")
	org := app.NewOrg(t, "limits")
	const perSession, perAddress = 120, 1200
	office := "203.0.113.7"
	// spend sends n requests and returns how many were refused by the limit.
	spend := func(c *apptest.Client, method, path string, n int) (refused int) {
		t.Helper()
		for range n {
			if status, _ := c.Do(t, method, path, nil); status == 429 {
				refused++
			}
		}
		return refused
	}

	ana, rui := app.NewUser(t, org, "owner"), app.NewUser(t, org, "viewer")
	ana.From, rui.From = office, office

	t.Run("colleagues at one address", func(t *testing.T) {
		// One minute may turn while the requests run: the window slides, so at
		// most a few more pass.
		if got := spend(ana, "GET", "/organizations", perSession+20); got == 0 {
			t.Fatal("a session must have a limit")
		}
		if status, body := rui.Do(t, "GET", "/organizations", nil); status != 200 {
			t.Fatalf("a colleague at the same address: %d %s", status, body)
		}
	})
	t.Run("another address does not start a new count", func(t *testing.T) {
		moved := *ana
		moved.From = "203.0.113.8"
		if got := spend(&moved, "GET", "/organizations", 1); got != 1 {
			t.Error("the count belongs to the session")
		}
	})
	t.Run("a refreshed session keeps its count", func(t *testing.T) {
		status, body := rui.Do(t, "POST", "/auth/refresh", nil)
		var session struct {
			CSRFToken string `json:"csrfToken"`
		}
		if err := json.Unmarshal(body, &session); err != nil || status != 200 {
			t.Fatalf("refresh: %d %s", status, body)
		}
		rui.UseCSRF(session.CSRFToken)
		spend(rui, "GET", "/organizations", perSession)
		if status, _ := rui.Do(t, "POST", "/auth/refresh", nil); status != 429 {
			t.Errorf("a session over its limit could refresh to get a new count: %d", status)
		}
	})
	t.Run("without a session", func(t *testing.T) {
		public := app.Anonymous()
		public.From = "203.0.113.9"
		if got := spend(public, "GET", "/status", perSession+20); got == 0 {
			t.Error("public routes keep the lower limit by address")
		}
	})
	t.Run("invented cookies share the count of the address", func(t *testing.T) {
		guess := app.Anonymous()
		guess.From = "203.0.113.10"
		for i := range perAddress + 100 {
			guess.SetSessionCookie(t, strings.Repeat("x", 30)+string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676)))
			status, body := guess.Do(t, "GET", "/organizations", nil)
			if status == 429 {
				return
			}
			if status != 401 {
				t.Fatalf("an invented cookie: %d %s", status, body)
			}
		}
		t.Error("invented cookies are never limited")
	})
}
