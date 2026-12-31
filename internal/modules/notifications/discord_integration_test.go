//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/botapi"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/discordtest"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

// memLimiter counts forever: a window never ends during a test.
type memLimiter struct {
	mu   sync.Mutex
	hits map[string]int
	err  error
}

func (l *memLimiter) Allow(_ context.Context, key string, limit int, _ time.Duration) (ratelimit.Result, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return ratelimit.Result{}, l.err
	}
	if l.hits[key] >= limit {
		return ratelimit.Result{RetryAfter: time.Minute}, nil
	}
	l.hits[key]++
	return ratelimit.Result{Allowed: true}, nil
}

func (l *memLimiter) Peek(context.Context, string, int, time.Duration) (ratelimit.Result, error) {
	return ratelimit.Result{Allowed: true}, nil
}
func (l *memLimiter) Reset(context.Context, string) error { return nil }

func (l *memLimiter) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits = map[string]int{}
}

func (l *memLimiter) fail(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.err = err
}

type discordEnv struct {
	*dbtest.DB
	t       *testing.T
	discord *discordtest.Server
	enc     *crypto.EnvelopeEncrypter
	clk     *clock.Fake
	limiter *memLimiter
	orgs    *organizations.Service
	api     http.Handler
	inbound *notifications.InboundHTTPHandler
	pepper  []byte
}

func startDiscord(t *testing.T) *discordEnv {
	e := &discordEnv{
		DB: dbtest.Start(t), t: t, discord: discordtest.New(t), enc: dbtest.Encrypter(t), clk: clock.NewFake(time.Now().UTC()),
		limiter: &memLimiter{hits: map[string]int{}}, pepper: bytes.Repeat([]byte{7}, 32),
	}
	e.orgs = must[*organizations.Service](t)(organizations.NewService(organizations.ServiceConfig{Pool: e.App, Clock: e.clk}))
	h := must[*notifications.DiscordHandler](t)(notifications.NewDiscordHandler(notifications.DiscordHandlerConfig{
		Pool: e.App, Authorizer: e.orgs, Cipher: e.enc, Sender: discordSender(t, e.discord), InstallURL: discordConfig(e.discord).InstallURL(),
		Limiter: e.limiter, AddressPepper: e.pepper, Clock: e.clk,
	}))
	r := chi.NewRouter()
	h.Mount(r)
	generic := must[*notifications.Handler](t)(notifications.NewHandler(notifications.HandlerConfig{Pool: e.App, Authorizer: e.orgs, Cipher: e.enc, AddressPepper: e.pepper, Clock: e.clk}))
	r.Delete("/organizations/{orgId}/notification-destinations/{id}", func(w http.ResponseWriter, r *http.Request) {
		generic.DeleteNotificationDestination(w, r, chi.URLParam(r, "orgId"), chi.URLParam(r, "id"), api.DeleteNotificationDestinationParams{})
	})
	e.api = r
	adapter := must[*botapi.Inbound](t)(botapi.NewInbound(discordConfig(e.discord), e.clk.Now))
	e.inbound = must[*notifications.InboundHTTPHandler](t)(notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
		Handler: adapter, Pool: e.App, Cipher: e.enc, AddressPepper: e.pepper, Limiter: e.limiter, Authorizer: e.orgs, Clock: e.clk,
	}))
	return e
}

func (e *discordEnv) call(user uuid.UUID, method, path string, body any, want int) map[string]any {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{ID: uuid.NewString(), UserID: user.String(), LastAuthAt: time.Now()}))
	w := httptest.NewRecorder()
	e.api.ServeHTTP(w, r)
	if w.Code != want {
		e.t.Fatalf("%s %s: got %d %s, want %d", method, path, w.Code, w.Body, want)
	}
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func base(o dbtest.Org) string { return "/organizations/" + o.ID.String() + "/notifications/discord" }

func (e *discordEnv) code(o dbtest.Org, user uuid.UUID, body map[string]any) string {
	e.t.Helper()
	command, _ := e.call(user, "POST", base(o)+"/link", body, 201)["command"].(string)
	return strings.TrimPrefix(command, "/vigia ligar ")
}

func (e *discordEnv) post(body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.inbound.ServeHTTP(w, e.discord.Sign(e.inbound.Route(), body, e.clk.Now()))
	return w
}

type answer struct {
	Type int
	Data struct {
		Content string
		Flags   int
	}
}

// do sends an interaction and returns what the person reads.
func (e *discordEnv) do(i discordtest.Interaction) answer {
	e.t.Helper()
	w := e.post(e.discord.Body(i))
	if w.Code != 200 {
		e.t.Fatalf("%+v: %d %s", i, w.Code, w.Body)
	}
	var a answer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		e.t.Fatal(err)
	}
	if a.Type == 4 && a.Data.Flags&64 == 0 {
		e.t.Fatalf("%+v: everybody can read the answer", i)
	}
	return a
}

func (e *discordEnv) says(i discordtest.Interaction, want string) {
	e.t.Helper()
	if a := e.do(i); !strings.Contains(a.Data.Content, want) {
		e.t.Fatalf("%+v: got %q, want %q", i, a.Data.Content, want)
	}
}

// count counts the Discord destinations of an organization.
func (e *discordEnv) count(o dbtest.Org, status string) (n int) {
	e.t.Helper()
	if err := e.Admin.QueryRow(context.Background(), `SELECT count(*) FROM notification_destinations
		WHERE organization_id = $1 AND channel = 'discord' AND status = $2`, o.ID, status).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *discordEnv) audited(o dbtest.Org, action string) (n int) {
	e.t.Helper()
	if err := e.Admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_logs WHERE organization_id = $1 AND action = $2`,
		o.ID, "notification_destination."+action).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestDiscordLinks(t *testing.T) {
	const (
		ana, rui, ze = "100000000000000001", "100000000000000002", "100000000000000003"
		room         = "500000000000000001"
	)
	e := startDiscord(t)
	orgA, orgB := e.SeedOrg(t, "org-a"), e.SeedOrg(t, "org-b")
	person, channel := map[string]any{"purpose": "person"}, map[string]any{"purpose": "channel"}

	t.Run("only a fresh request signed by discord is read", func(t *testing.T) {
		code := e.code(orgA, orgA.Owner, person)
		body := e.discord.Body(discordtest.Interaction{User: ana, Command: "ligar", Code: code})
		for name, r := range map[string]*http.Request{
			"another key": discordtest.New(t).Sign("/", body, e.clk.Now()),
			"too old":     e.discord.Sign("/", body, e.clk.Now().Add(-6*time.Minute)),
		} {
			w := httptest.NewRecorder()
			e.inbound.ServeHTTP(w, r)
			if w.Code != 401 {
				t.Errorf("%s: %d", name, w.Code)
			}
		}
		// Refused before the JSON is read.
		w := httptest.NewRecorder()
		e.inbound.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader("{")))
		if w.Code != 401 {
			t.Errorf("unsigned and malformed: %d", w.Code)
		}
		if n := e.count(orgA, "active"); n != 0 {
			t.Fatalf("%d destinations were linked", n)
		}
		// Without the limiter, a repeated request cannot be told apart.
		e.limiter.fail(errors.New("redis is down"))
		e.says(discordtest.Interaction{User: ana, Command: "ligar", Code: code}, "Tenta de novo")
		e.limiter.fail(nil)
		if n := e.count(orgA, "active"); n != 0 {
			t.Fatalf("%d destinations were linked without redis", n)
		}

		if w := e.post(body); w.Code != 200 || !strings.Contains(w.Body.String(), "Conta ligada") {
			t.Fatalf("got %d %s", w.Code, w.Body)
		}
		if w := e.post(body); w.Code != 409 {
			t.Fatalf("the same request again: %d %s", w.Code, w.Body)
		}
		if e.count(orgA, "active") != 1 || e.audited(orgA, "linked") != 1 {
			t.Fatal("want one destination and one audit record")
		}
		var config, name string
		if err := e.Admin.QueryRow(context.Background(), `SELECT encode(config_encrypted, 'escape'), name FROM notification_destinations WHERE organization_id = $1`, orgA.ID).Scan(&config, &name); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(config+name, ana) {
			t.Fatal("the discord ID is stored in the clear")
		}
	})

	t.Run("a code works once, for ten minutes, for who created it", func(t *testing.T) {
		used := e.code(orgA, orgA.Owner, person)
		e.says(discordtest.Interaction{User: ana, Command: "ligar", Code: used}, "Conta ligada")
		e.says(discordtest.Interaction{User: rui, Command: "ligar", Code: used}, "não é válido")
		e.says(discordtest.Interaction{User: rui, Command: "ligar", Code: "nothing"}, "não é válido")
		if n := e.count(orgA, "active"); n != 1 {
			t.Fatalf("linking the same account again made %d destinations", n)
		}

		member := e.SeedMember(t, orgA, "left@org-a.example", "member")
		code := e.code(orgA, member, person)
		e.Exec(t, `DELETE FROM memberships WHERE user_id = $1`, member)
		e.says(discordtest.Interaction{User: rui, Command: "ligar", Code: code}, "já não tem permissão")

		late := e.code(orgA, orgA.Owner, person)
		e.Exec(t, `UPDATE notification_link_tokens SET expires_at = now() - interval '1 second' WHERE used_at IS NULL`)
		e.says(discordtest.Interaction{User: rui, Command: "ligar", Code: late}, "não é válido")

		// The code decides the organization, not the person who writes it.
		e.says(discordtest.Interaction{User: rui, Command: "ligar", Code: e.code(orgB, orgB.Owner, person)}, "org-b")
		if e.count(orgA, "active") != 1 || e.count(orgB, "active") != 1 {
			t.Fatal("the code of org B changed org A")
		}
	})

	t.Run("a channel needs who manages the server", func(t *testing.T) {
		viewer := e.SeedMember(t, orgA, "viewer@org-a.example", "viewer")
		e.call(viewer, "POST", base(orgA)+"/link", channel, 403)
		e.call(orgA.Owner, "POST", base(orgA)+"/link", map[string]any{"purpose": "channel", "projectId": orgB.Project}, 404)

		code := e.code(orgA, orgA.Owner, channel)
		link := discordtest.Interaction{User: ze, Channel: room, Permissions: discordtest.ManageServer, Command: "ligar", Code: code}
		private, writer, mute := link, link, link
		private.Channel = ""
		writer.Permissions = 1 << 11
		mute.NoWrite = true
		e.says(private, "no canal do servidor")
		e.says(writer, "Gerir servidor")
		e.says(mute, "não consegue escrever")
		if n := e.count(orgA, "active"); n != 1 {
			t.Fatalf("got %d destinations", n)
		}
		e.says(link, "Canal ligado")

		forProject := e.code(orgA, orgA.Owner, map[string]any{"purpose": "channel", "projectId": orgA.Project})
		link.Code = forProject
		e.says(link, "org-a-api")
		if n := e.count(orgA, "active"); n != 3 {
			t.Fatalf("got %d destinations, want the account and the channel twice", n)
		}

		status := discordtest.Interaction{User: ze, Channel: room, Permissions: discordtest.ManageServer, Command: "estado"}
		e.says(status, "org-a (projecto org-a-api): ligado")
		status.Permissions = 0
		e.says(status, "Gerir servidor")
		stop := status
		stop.Command = "parar"
		e.says(stop, "Gerir servidor")
		stop.Permissions = 1 << 3
		e.says(stop, "não envia mais")
		if n := e.count(orgA, "active"); n != 1 {
			t.Fatalf("got %d active destinations after stopping the channel", n)
		}
	})

	t.Run("the same account in two organizations", func(t *testing.T) {
		e.says(discordtest.Interaction{User: ana, Command: "ligar", Code: e.code(orgB, orgB.Owner, person)}, "org-b")
		a := e.do(discordtest.Interaction{User: ana, Command: "estado"})
		if !strings.Contains(a.Data.Content, "org-a") || !strings.Contains(a.Data.Content, "org-b") {
			t.Fatalf("the person must see both: %q", a.Data.Content)
		}
		for _, o := range []dbtest.Org{orgA, orgB} {
			raw, _ := json.Marshal(e.call(o.Owner, "GET", base(o), nil, 200))
			other := map[string]string{"org-a": orgB.ID.String(), "org-b": orgA.ID.String()}[strings.TrimSuffix(strings.TrimPrefix(o.OwnerEmail, "owner@"), ".example")]
			if strings.Contains(string(raw), other) || strings.Contains(string(raw), ana) || !strings.Contains(string(raw), "•••• 0001") {
				t.Fatalf("got %s", raw)
			}
		}
		e.call(orgA.Owner, "GET", base(orgB), nil, 404)
		e.says(discordtest.Interaction{User: ana, Command: "parar"}, "não envia mais")
		if e.audited(orgA, "stopped") == 0 || e.audited(orgB, "stopped") == 0 {
			t.Fatal("stopping must reach, and be audited in, both organizations")
		}
	})
}

func TestDiscordColleagues(t *testing.T) {
	const ana, rui, ze = "100000000000000011", "100000000000000012", "100000000000000013"
	e := startDiscord(t)
	orgA, orgB := e.SeedOrg(t, "org-a"), e.SeedOrg(t, "org-b")
	member := e.SeedMember(t, orgA, "rui@org-a.example", "viewer")
	dispatcher := must[*notifications.Dispatcher](t)(notifications.NewDispatcher(notifications.DispatcherConfig{
		Pool: e.App, Senders: []port.Sender{discordSender(t, e.discord)}, Cipher: e.enc, AppURL: "https://vigia.test", Clock: e.clk,
	}))
	invite := func(o dbtest.Org, id string, extra map[string]any, want int) string {
		t.Helper()
		body := map[string]any{"name": "Colega", "discordUserId": id}
		for k, v := range extra {
			body[k] = v
		}
		got, _ := e.call(o.Owner, "POST", base(o)+"/colleagues", body, want)["id"].(string)
		return got
	}
	last := func(id string) discordtest.Message {
		t.Helper()
		all := e.discord.Messages("user:" + id)
		if len(all) == 0 {
			t.Fatalf("%s received nothing", id)
		}
		return all[len(all)-1]
	}

	t.Run("who may invite, and whom", func(t *testing.T) {
		e.call(member, "POST", base(orgA)+"/colleagues", map[string]any{"name": "x", "discordUserId": ana}, 403)
		invite(orgA, "12345", nil, 400)
		invite(orgA, ana, map[string]any{"name": "a\u202eb"}, 400)
		invite(orgA, ana, map[string]any{"userId": orgB.Owner}, 404)
		if n := e.count(orgA, "pending_verification"); n != 0 {
			t.Fatalf("%d invitations were stored", n)
		}
	})

	t.Run("nothing is sent until that person accepts", func(t *testing.T) {
		id := invite(orgA, ana, nil, 201)
		msg := last(ana)
		if !strings.Contains(msg.Content, "org-a") || msg.Allowed == nil || len(msg.Allowed.Parse) != 0 {
			t.Fatalf("got %+v", msg)
		}
		alert := func() {
			if err := dispatcher.DeliverAlert(context.Background(), alerts.AlertNotificationArgs{
				DispatchID: uuid.NewString(), OrganizationID: orgA.ID.String(), ProjectID: orgA.Project.String(), TriggerType: "new_issue",
				IssueTitle: "Boom", DestinationKey: "dest:" + id + ":discord", TriggeredAt: e.clk.Now(),
			}, 1, 8); err != nil {
				t.Fatal(err)
			}
		}
		alert()
		if last(ana).Content != msg.Content {
			t.Fatal("an alert went out before the answer")
		}
		if a := e.do(discordtest.Interaction{User: rui, Press: msg.Button("Aceitar")}); a.Type != 4 || !strings.Contains(a.Data.Content, "não é para ti") {
			t.Fatalf("another person accepted: %+v", a)
		}
		forged := strings.Replace(msg.Button("Aceitar"), strings.ReplaceAll(orgA.ID.String(), "-", ""), strings.ReplaceAll(orgB.ID.String(), "-", ""), 1)
		e.says(discordtest.Interaction{User: ana, Press: forged}, "já não existe")
		if n := e.count(orgA, "active"); n != 0 {
			t.Fatal("the invitation was accepted by somebody else")
		}
		if a := e.do(discordtest.Interaction{User: ana, Press: msg.Button("Aceitar")}); a.Type != 7 || !strings.Contains(a.Data.Content, "Aceitaste") {
			t.Fatalf("got %+v", a)
		}
		e.says(discordtest.Interaction{User: ana, Press: msg.Button("Recusar")}, "já não existe")
		alert()
		if !strings.Contains(last(ana).Content, "Boom") {
			t.Fatalf("got %q", last(ana).Content)
		}
		invite(orgA, ana, nil, 409)

		// Without an account: only what is for the organization.
		var audience string
		if err := e.Admin.QueryRow(context.Background(), `SELECT audience FROM notification_destinations WHERE id = $1`, id).Scan(&audience); err != nil || audience != "organization" {
			t.Fatalf("audience %q (%v)", audience, err)
		}
		e.call(orgA.Owner, "POST", base(orgA)+"/destinations/"+id+"/test", nil, 200)
		e.call(member, "POST", base(orgA)+"/destinations/"+id+"/test", nil, 404)
		e.call(orgB.Owner, "POST", base(orgB)+"/destinations/"+id+"/test", nil, 404)
		e.call(orgB.Owner, "POST", base(orgB)+"/colleagues/"+id+"/invite", nil, 404)
		for _, action := range []string{"invited", "accepted", "tested"} {
			if e.audited(orgA, action) == 0 {
				t.Errorf("%s was not audited", action)
			}
		}
	})

	t.Run("a refusal lasts, in that organization only", func(t *testing.T) {
		id := invite(orgA, ze, nil, 201)
		e.says(discordtest.Interaction{User: ze, Press: last(ze).Button("Recusar")}, "Recusaste")
		e.call(orgA.Owner, "POST", base(orgA)+"/colleagues/"+id+"/invite", nil, 409)
		e.call(orgA.Owner, "DELETE", "/organizations/"+orgA.ID.String()+"/notification-destinations/"+id, nil, 204)
		invite(orgA, ze, nil, 409)
		invite(orgB, ze, nil, 201)
	})

	t.Run("invitations are limited per person and per organization", func(t *testing.T) {
		e.limiter.clear()
		const target = "100000000000000099"
		id := invite(orgA, target, nil, 201)
		for range 2 {
			e.clk.Advance(time.Second)
			e.call(orgA.Owner, "POST", base(orgA)+"/colleagues/"+id+"/invite", nil, 200)
		}
		e.call(orgA.Owner, "POST", base(orgA)+"/colleagues/"+id+"/invite", nil, 429)
		invite(orgB, target, nil, 429) // also from another organization
		if n := len(e.discord.Messages("user:" + target)); n != 3 {
			t.Fatalf("%d invitations arrived", n)
		}
		for i := range 40 {
			e.limiter.mu.Lock()
			full := e.limiter.hits["notif:discord:invite:org:"+orgA.ID.String()] >= 20
			e.limiter.mu.Unlock()
			digits := "1000000000000002" + string(rune('0'+i/10)) + string(rune('0'+i%10))
			if full {
				invite(orgA, digits, nil, 429)
				return
			}
			invite(orgA, digits, nil, 201)
		}
		t.Fatal("no limit for the organization")
	})

	t.Run("an invitation that cannot arrive says so", func(t *testing.T) {
		e.limiter.clear()
		const closed, busy = "100000000000000051", "100000000000000052"
		for id, tc := range map[string]struct {
			failure discordtest.Failure
			reason  string
		}{
			closed: {discordtest.Failure{Status: 403, Body: `{"code":50007}`}, "cannot_message"},
			busy:   {discordtest.Failure{Status: 500}, "provider_unavailable"},
		} {
			e.discord.Fail("user:"+id, tc.failure)
			got := e.call(orgA.Owner, "POST", base(orgA)+"/colleagues", map[string]any{"name": "Colega", "discordUserId": id}, 201)
			if got["delivered"] != false || got["reason"] != tc.reason {
				t.Fatalf("got %v", got)
			}
			e.discord.Recover("user:" + id)
			got = e.call(orgA.Owner, "POST", base(orgA)+"/colleagues/"+got["id"].(string)+"/invite", nil, 200)
			if got["delivered"] != true {
				t.Fatalf("again: %v", got)
			}
		}
	})

	t.Run("a member who leaves stops receiving", func(t *testing.T) {
		e.limiter.clear()
		id := invite(orgA, rui, map[string]any{"userId": member}, 201)
		e.says(discordtest.Interaction{User: rui, Press: last(rui).Button("Aceitar")}, "Aceitaste")
		before := len(e.discord.Messages("user:" + rui))
		args := alerts.AlertNotificationArgs{
			DispatchID: uuid.NewString(), OrganizationID: orgA.ID.String(), ProjectID: orgA.Project.String(), TriggerType: "new_issue",
			IssueTitle: "Boom", RecipientUserID: member.String(), DestinationKey: "dest:" + id + ":discord", TriggeredAt: e.clk.Now(),
		}
		// An alert that was already in the queue.
		e.Exec(t, `UPDATE memberships SET status = 'removed' WHERE user_id = $1`, member)
		if err := dispatcher.DeliverAlert(context.Background(), args, 1, 8); err != nil {
			t.Fatal(err)
		}
		e.Exec(t, `UPDATE memberships SET status = 'active' WHERE user_id = $1`, member)
		if n := len(e.discord.Messages("user:" + rui)); n != before {
			t.Fatal("somebody who left received an alert")
		}
		var membership string
		if err := e.Admin.QueryRow(context.Background(), `SELECT id::text FROM memberships WHERE user_id = $1`, member).Scan(&membership); err != nil {
			t.Fatal(err)
		}
		if err := e.orgs.RemoveMember(context.Background(), orgA.Tenant(), organizations.Actor{UserID: orgA.Owner.String(), LastAuthAt: e.clk.Now()}, membership); err != nil {
			t.Fatal(err)
		}
		var left int
		if err := e.Admin.QueryRow(context.Background(), `SELECT count(*) FROM notification_destinations WHERE id = $1`, id).Scan(&left); err != nil || left != 0 {
			t.Fatalf("%d destinations left (%v)", left, err)
		}
	})

	t.Run("another organization sees no row", func(t *testing.T) {
		if err := database.WithTenantTx(context.Background(), e.App, orgB.Tenant(), func(tx pgx.Tx) error {
			var n int
			err := tx.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM notification_link_tokens) + (SELECT count(*) FROM notification_refusals)
				+ (SELECT count(*) FROM notification_destinations WHERE organization_id = $1)`, orgA.ID).Scan(&n)
			if n != 0 {
				t.Errorf("org B sees %d rows of org A", n)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// ADR-045 §3.3: which failures stop a destination, and who is told.
func TestDiscordFailures(t *testing.T) {
	e := startDiscord(t)
	org := e.SeedOrg(t, "org-a")
	mail := &fakeSender{channel: port.ChannelEmail, provider: "fake-mail"}
	var warned []string
	mail.fn = func(_ context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
		warned = append(warned, dest.Address+" "+msg.TemplateID)
		return port.SendResult{ProviderMessageID: "1"}, nil
	}
	whatsapp := &fakeSender{channel: port.ChannelWhatsApp, provider: "fake-wa", caps: port.Capabilities{MeteredMessages: true}}
	dispatcher := must[*notifications.Dispatcher](t)(notifications.NewDispatcher(notifications.DispatcherConfig{
		Pool: e.App, Senders: []port.Sender{discordSender(t, e.discord), mail, whatsapp}, Quota: &fakeQuota{}, Cipher: e.enc, AppURL: "https://vigia.test", Clock: e.clk,
	}))
	send := func(id uuid.UUID, channel, title string) error {
		return dispatcher.DeliverAlert(context.Background(), alerts.AlertNotificationArgs{
			DispatchID: uuid.NewString(), OrganizationID: org.ID.String(), ProjectID: org.Project.String(), TriggerType: "new_issue",
			IssueTitle: title, DestinationKey: "dest:" + id.String() + ":" + channel, TriggeredAt: e.clk.Now(),
		}, 1, 8)
	}
	status := func(id uuid.UUID) (s string) {
		if err := e.Admin.QueryRow(context.Background(), `SELECT status FROM notification_destinations WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	const room = "500000000000000001"
	channel := func(id string, owner uuid.UUID) uuid.UUID {
		d := e.SeedDestination(t, e.enc, org, owner, "discord", `{"address":"channel:`+id+`"}`)
		e.Exec(t, `UPDATE notification_destinations SET audience = 'organization' WHERE id = $1`, d)
		return d
	}
	dest := channel(room, org.Owner)

	t.Run("a hostile title is only text", func(t *testing.T) {
		if err := send(dest, "discord", "@everyone ``` [ganha](https://mau.test)"); err != nil {
			t.Fatal(err)
		}
		m := e.discord.Messages("channel:" + room)[0]
		if m.Allowed == nil || len(m.Allowed.Parse) != 0 || strings.Count(m.Content, "```") != 2 || !strings.Contains(m.Content, "@everyone") {
			t.Fatalf("got %+v", m)
		}
	})

	t.Run("our problems never disable it", func(t *testing.T) {
		for name, f := range map[string]discordtest.Failure{
			"token refused": {Status: 401, Body: `{"code":0}`},
			"rate limited":  {Status: 429, Body: `{"retry_after":2.5,"global":false}`},
			"down":          {Status: 503},
		} {
			e.discord.Fail("channel:"+room, f)
			for range 6 {
				if err := send(dest, "discord", "x"); err == nil {
					t.Errorf("%s: delivered", name)
				}
			}
			if s := status(dest); s != "active" {
				t.Errorf("%s: %s", name, s)
			}
			e.discord.Recover("channel:" + room)
			if name != "down" { // a busy destination does not stop the others
				if err := send(channel("50000000000000001"+map[string]string{"token refused": "1", "rate limited": "2"}[name], org.Owner), "discord", "x"); err != nil {
					t.Errorf("after %s, another channel: %v", name, err)
				}
			}
			e.clk.Advance(time.Minute) // the circuit closes
		}
		if len(warned) != 0 {
			t.Fatalf("warned %v", warned)
		}
	})

	t.Run("a removed bot disables it and tells who answers for it, once", func(t *testing.T) {
		left := e.SeedMember(t, org, "left@org-a.example", "member")
		orphan := channel("500000000000000021", left)
		e.Exec(t, `DELETE FROM memberships WHERE user_id = $1`, left)
		for _, id := range []uuid.UUID{dest, orphan} {
			warned = nil
			e.discord.Fail("channel:"+map[uuid.UUID]string{dest: room, orphan: "500000000000000021"}[id], discordtest.Failure{Status: 403, Body: `{"code":50001}`})
			for range 2 {
				_ = send(id, "discord", "x")
			}
			if s := status(id); s != "disabled" || len(warned) != 1 || warned[0] != org.OwnerEmail+" discord_disabled" {
				t.Fatalf("status %s, warned %v", s, warned)
			}
		}
	})

	t.Run("without whatsapp quota the alert goes by discord and email, once each", func(t *testing.T) {
		const me = "100000000000000001"
		warned = nil
		wa := e.SeedDestination(t, e.enc, org, org.Owner, "whatsapp", `{"address":"+244923000001"}`)
		dc := e.SeedDestination(t, e.enc, org, org.Owner, "discord", `{"address":"user:`+me+`"}`)
		for id, ch := range map[uuid.UUID]string{wa: "whatsapp", dc: "discord"} {
			if err := send(id, ch, "Quota"); err != nil {
				t.Fatal(err)
			}
		}
		if n := len(e.discord.Messages("user:" + me)); n != 1 || len(warned) != 1 || !strings.HasPrefix(warned[0], org.OwnerEmail) || whatsapp.calls.Load() != 0 {
			t.Fatalf("discord %d, email %v, whatsapp %d", n, warned, whatsapp.calls.Load())
		}
	})
}

// discordConfig is the configuration of a bot of the simulated Discord.
func discordConfig(d *discordtest.Server) botapi.Config {
	return botapi.Config{ApplicationID: discordtest.AppID, BotToken: discordtest.Token, PublicKey: d.PublicKey()}
}

func discordSender(t *testing.T, d *discordtest.Server) *botapi.Sender {
	t.Helper()
	s, err := botapi.NewForTests(discordConfig(d), d.Client(t), d.URL)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
