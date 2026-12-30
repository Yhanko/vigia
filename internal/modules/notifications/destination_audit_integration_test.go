//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webhook"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

type destAuthorizer struct{ err error }

func (a *destAuthorizer) Authorize(context.Context, database.TenantID, organizations.Actor, organizations.Permission) (string, error) {
	return "owner", a.err
}

type nativeOp struct{}

func (nativeOp) ValidateURL(port.Channel, string) error { return nil }
func (nativeOp) SendTest(context.Context, port.Channel, port.Destination, port.OutboundMessage) (port.SendResult, error) {
	return port.SendResult{}, nil
}

// TestDestinationChangesAreAudited covers CTO #110 and #112: webhooks, Slack,
// Teams and browsers, and the rotation of a webhook secret.
func TestDestinationChangesAreAudited(t *testing.T) {
	db := dbtest.Start(t)
	a, b := db.SeedOrg(t, "dest-a"), db.SeedOrg(t, "dest-b")
	clk := clock.NewFake(time.Now().UTC())
	var last struct {
		signature, timestamp string
		body                 []byte
	}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.body, _ = io.ReadAll(r.Body)
		last.signature, last.timestamp = r.Header.Get(webhook.HeaderSignature), r.Header.Get(webhook.HeaderTimestamp)
		var in struct{ Challenge string }
		_ = json.Unmarshal(last.body, &in)
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": in.Challenge})
	}))
	defer receiver.Close()
	signedWith := func(secret string) bool {
		return webhook.VerifySignature(last.signature, secret, last.timestamp, last.body)
	}

	client := must[*ssrf.Client](t)(ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true}))
	auth := &destAuthorizer{}
	hooks := must[*notifications.Phase5Handler](t)(notifications.NewPhase5Handler(notifications.Phase5HandlerConfig{
		Pool: db.App, Authorizer: auth, Cipher: dbtest.Encrypter(t), Clock: clk,
		WebhookOp: testWebhookOp{s: must[*webhook.Sender](t)(webhook.New(client, clk))},
	}))
	native := must[*notifications.Phase10Handler](t)(notifications.NewPhase10Handler(notifications.Phase10HandlerConfig{
		Pool: db.App, Authorizer: auth, Cipher: dbtest.Encrypter(t), Operator: nativeOp{}, Clock: clk,
	}))
	lastAuth := clk.Now()
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{UserID: a.Owner.String(), LastAuthAt: lastAuth})))
		})
	})
	hooks.Mount(router)
	native.Mount(router)
	type answer struct {
		ID     string `json:"id"`
		Secret string `json:"signing_secret"`
	}
	call := func(t *testing.T, org dbtest.Org, method, path string, body any, want int) (out answer) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/organizations/"+org.ID.String()+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.77:1234"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	audited := func(t *testing.T, action, id string, secrets ...string) {
		t.Helper()
		var n int
		var ip, changes string
		if err := db.Admin.QueryRow(context.Background(), `SELECT count(*), coalesce(max(ip_prefix::text), ''), coalesce(max(changes::text), '') FROM audit_logs
			WHERE organization_id = $1 AND action = $2 AND resource_type = 'notification_destination' AND resource_id = $3 AND actor_id = $4`,
			a.ID, action, id, a.Owner).Scan(&n, &ip, &changes); err != nil {
			t.Fatal(err)
		}
		if n != 1 || ip != "203.0.113.0/24" {
			t.Errorf("%s: %d audit entries with address %q, want 1 with 203.0.113.0/24", action, n, ip)
		}
		for _, s := range secrets {
			if strings.Contains(changes, s) {
				t.Errorf("%s: the audit log holds a secret", action)
			}
		}
	}

	hook := call(t, a, http.MethodPost, "/notification-destinations/webhook", map[string]string{"name": "Ops", "url": receiver.URL + "/hidden-path"}, http.StatusCreated)
	one := "/notification-destinations/" + hook.ID

	t.Run("webhook", func(t *testing.T) {
		audited(t, "notification_destination.created", hook.ID, hook.Secret, "hidden-path")
		call(t, a, http.MethodPost, one+"/verify", nil, http.StatusOK)
		audited(t, "notification_destination.verified", hook.ID)
	})
	t.Run("rotation needs a recent sign-in", func(t *testing.T) {
		lastAuth = clk.Now().Add(-organizations.ReauthWindow - time.Second)
		call(t, a, http.MethodPost, one+"/rotate-secret", nil, http.StatusUnauthorized)
		lastAuth = time.Time{}
		call(t, a, http.MethodPost, one+"/rotate-secret", nil, http.StatusUnauthorized)
		lastAuth = clk.Now()
		call(t, b, http.MethodPost, one+"/rotate-secret", nil, http.StatusNotFound)
	})
	t.Run("the previous secret expires", func(t *testing.T) {
		rotated := call(t, a, http.MethodPost, one+"/rotate-secret", nil, http.StatusOK)
		audited(t, "notification_destination.secret_rotated", hook.ID, hook.Secret, rotated.Secret)
		call(t, a, http.MethodPost, one+"/test", nil, http.StatusOK)
		if !signedWith(rotated.Secret) || !signedWith(hook.Secret) {
			t.Error("during the change both secrets must sign")
		}
		clk.Advance(24*time.Hour + time.Second)
		call(t, a, http.MethodPost, one+"/test", nil, http.StatusOK)
		if !signedWith(rotated.Secret) {
			t.Error("the current secret must sign")
		}
		if signedWith(hook.Secret) {
			t.Error("the previous secret still signs after a day")
		}
	})
	t.Run("Slack and Teams", func(t *testing.T) {
		for _, channel := range []string{"slack", "teams"} {
			d := call(t, a, http.MethodPost, "/notification-destinations/"+channel, map[string]string{"name": "Ops", "webhook_url": "https://hooks.example/hidden-token"}, http.StatusCreated)
			audited(t, "notification_destination.created", d.ID, "hidden-token")
		}
	})
	t.Run("browser", func(t *testing.T) {
		sub := map[string]any{"name": "Laptop", "endpoint": "https://push.example/hidden-token", "keys": map[string]string{"p256dh": "k", "auth": "s"}}
		d := call(t, a, http.MethodPost, "/webpush/subscriptions", sub, http.StatusCreated)
		audited(t, "notification_destination.created", d.ID, "hidden-token")
		call(t, a, http.MethodDelete, "/webpush/subscriptions/"+d.ID, nil, http.StatusNoContent)
		audited(t, "notification_destination.deleted", d.ID)
	})
	t.Run("authorization failures", func(t *testing.T) {
		defer func() { auth.err = nil }()
		for err, want := range map[error]int{
			organizations.ErrForbidden: http.StatusForbidden, organizations.ErrNotFound: http.StatusNotFound,
			organizations.ErrMFASetupRequired: http.StatusForbidden, errors.New("database is down"): http.StatusInternalServerError,
		} {
			auth.err = err
			call(t, a, http.MethodPost, one+"/rotate-secret", nil, want)
			call(t, a, http.MethodPost, "/notification-destinations/slack", map[string]string{"name": "Ops", "webhook_url": "https://hooks.example/x"}, want)
		}
	})
}
