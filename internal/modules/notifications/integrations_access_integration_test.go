//go:build integration

package notifications_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
)

// managerAuthorizer lets only managers change the organization.
type managerAuthorizer struct{ managers map[string]bool }

func (a managerAuthorizer) Authorize(_ context.Context, _ database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error) {
	if perm == organizations.PermProjectUpdate && !a.managers[actor.UserID] {
		return "", organizations.ErrForbidden
	}
	return "member", nil
}

// TestManagersSeeIntegrations: webhooks, Slack and Teams belong to the
// organization, so any manager handles them, whoever created them. The
// addresses of a person stay theirs.
func TestManagersSeeIntegrations(t *testing.T) {
	db := dbtest.Start(t)
	org, other := db.SeedOrg(t, "int-a"), db.SeedOrg(t, "int-b")
	admin, member := other.Owner, uuid.New() // owners of nothing in org
	db.Exec(t, `INSERT INTO users (id, email, password_hash, name) VALUES ($1, 'member@example.com', 'x', 'M')`, member)
	h, err := notifications.NewHandler(notifications.HandlerConfig{
		Pool: db.App, Authorizer: managerAuthorizer{map[string]bool{org.Owner.String(): true, admin.String(): true}}, Cipher: dbtest.Encrypter(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	add := func(o dbtest.Org, channel string) string {
		id := uuid.NewString()
		db.Exec(t, `INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, status)
			VALUES ($1, $2, $3, $4, $4, '\x00', 'active')`, id, o.ID, o.Owner, channel)
		return id
	}
	for _, c := range []string{"email", "webhook", "slack", "teams", "webpush"} {
		ids[c] = add(org, c)
	}
	foreign := add(other, "webhook")

	as := func(user uuid.UUID, f func(w http.ResponseWriter, r *http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		f(w, r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{UserID: user.String()})))
		return w
	}
	list := func(user uuid.UUID) string {
		var out api.NotificationDestinationListResponse
		w := as(user, func(w http.ResponseWriter, r *http.Request) { h.ListNotificationDestinations(w, r, org.ID.String()) })
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("status %d: %v", w.Code, err)
		}
		var channels []string
		for _, d := range out.Items {
			channels = append(channels, string(d.Channel))
		}
		return strings.Join(channels, " ")
	}
	remove := func(user uuid.UUID, id string) int {
		return as(user, func(w http.ResponseWriter, r *http.Request) {
			h.DeleteNotificationDestination(w, r, org.ID.String(), id, api.DeleteNotificationDestinationParams{})
		}).Code
	}

	if got := list(org.Owner); got != "email webhook slack teams webpush" {
		t.Errorf("the creator sees %q", got)
	}
	if got := list(admin); got != "webhook slack teams" {
		t.Errorf("another manager sees %q", got)
	}
	if got := list(member); got != "" {
		t.Errorf("a member sees %q", got)
	}
	for _, c := range []struct {
		who  string
		user uuid.UUID
		id   string
		want int
	}{
		{"member, webhook of the organization", member, ids["webhook"], http.StatusNotFound},
		{"manager, address of somebody else", admin, ids["email"], http.StatusNotFound},
		{"manager, webhook of another organization", admin, foreign, http.StatusNotFound},
		{"manager, webhook of the organization", admin, ids["webhook"], http.StatusNoContent},
	} {
		if got := remove(c.user, c.id); got != c.want {
			t.Errorf("%s: status %d, want %d", c.who, got, c.want)
		}
	}
}

// TestIntegrationsCountInThePlan covers README §17.1 for the channels of
// Phases 5 and 10.
func TestIntegrationsCountInThePlan(t *testing.T) {
	db := dbtest.Start(t)
	org := db.SeedOrg(t, "int-plan")
	hooks, err := notifications.NewPhase5Handler(notifications.Phase5HandlerConfig{
		Pool: db.App, Authorizer: &destAuthorizer{}, Cipher: dbtest.Encrypter(t), WebhookOp: testWebhookOp{}, Targets: fullLimiter{},
	})
	if err != nil {
		t.Fatal(err)
	}
	native, err := notifications.NewPhase10Handler(notifications.Phase10HandlerConfig{
		Pool: db.App, Authorizer: &destAuthorizer{}, Cipher: dbtest.Encrypter(t), Operator: nativeOp{}, Targets: fullLimiter{},
	})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	hooks.Mount(router)
	native.Mount(router)
	for path, body := range map[string]string{
		"/notification-destinations/webhook": `{"name":"a","url":"http://hooks.example/x"}`,
		"/notification-destinations/slack":   `{"name":"a","webhook_url":"https://hooks.example/x"}`,
		"/notification-destinations/teams":   `{"name":"a","webhook_url":"https://hooks.example/x"}`,
		"/webpush/subscriptions":             `{"endpoint":"https://push.example/x","keys":{"p256dh":"k","auth":"s"}}`,
	} {
		r := httptest.NewRequest(http.MethodPost, "/organizations/"+org.ID.String()+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{UserID: org.Owner.String()})))
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "QUOTA_EXCEEDED") {
			t.Errorf("%s: status %d %s", path, w.Code, w.Body)
		}
	}
	var n int
	if err := db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM notification_destinations`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d destinations saved over the limit (%v)", n, err)
	}
}
