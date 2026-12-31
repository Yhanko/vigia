//go:build integration

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/botapi"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/discordtest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/smtp"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/whatsapp/electrosoftware"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// e2eHTTP bounds every request the test makes.
var e2eHTTP = &http.Client{Timeout: 15 * time.Second}

// providerOutbox records what a fake provider API received.
type providerOutbox struct {
	mu   sync.Mutex
	msgs []sentMessage
}

type sentMessage struct{ To, Text string }

func (o *providerOutbox) add(to, text string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.msgs = append(o.msgs, sentMessage{To: to, Text: text})
}

// alerts returns the messages to `to` whose text contains marker.
func (o *providerOutbox) alerts(to, marker string) []sentMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []sentMessage
	for _, m := range o.msgs {
		if m.To == to && strings.Contains(m.Text, marker) {
			out = append(out, m)
		}
	}
	return out
}

// fakeWhatsAppSandbox stands in for the ElectroSoftware API (sendText only).
func fakeWhatsAppSandbox(t *testing.T, instance, apiKey string, out *providerOutbox) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apikey") != apiKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/message/sendText/"+instance:
			var body struct{ Number, Text string }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			out.add(body.Number, body.Text)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"key": map[string]string{"id": uuid.NewString()}})
		case r.Method == http.MethodGet && r.URL.Path == "/instance/connectionState/"+instance:
			_ = json.NewEncoder(w).Encode(map[string]any{"instance": map[string]string{"state": "open"}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// countMailpit returns how many messages to `to` contain marker in the subject.
func countMailpit(t *testing.T, apiURL, to, marker string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, apiURL+"/api/v1/messages?limit=200", nil)
	resp, err := e2eHTTP.Do(req)
	if err != nil {
		t.Fatalf("mailpit list: %v", err)
	}
	defer resp.Body.Close()
	var list struct {
		Messages []struct {
			Subject string `json:"Subject"`
			To      []struct {
				Address string `json:"Address"`
			} `json:"To"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("decode mailpit list: %v", err)
	}
	n := 0
	for _, m := range list.Messages {
		for _, rcpt := range m.To {
			if strings.EqualFold(rcpt.Address, to) && strings.Contains(m.Subject, marker) {
				n++
			}
		}
	}
	return n
}

// TestFase2AlertToThreeChannelsEndToEnd is the 2.9 E2E (README §15.2):
//
//	official SDK sends an error -> issue -> default "new issue" rule ->
//	notification by email (real SMTP into Mailpit), Discord (simulated: the
//	owner in private and a channel of a server) and WhatsApp (ElectroSoftware
//	sandbox) -> resolve -> the same error regresses -> a new notification on
//	each of them.
//
// The Discord account, the channel and the WhatsApp number are linked through
// the real flows (signed "/vigia ligar <code>" and opt-in "VIGIA <code>").
func TestFase2AlertToThreeChannelsEndToEnd(t *testing.T) {
	const (
		dcUser     = "100000000000000111"
		dcChannel  = "500000000000000111"
		waInstance = "vigia-e2e"
		waAPIKey   = "e2e-electrosoftware-key"
		waHookTok  = "e2e-whatsapp-webhook-token-0123456789"
		waPhone    = "+244923000111"
	)
	waOut := &providerOutbox{}
	discord := discordtest.New(t)
	waAPI := fakeWhatsAppSandbox(t, waInstance, waAPIKey, waOut)

	// Webhook routes are mounted before the handlers exist (they need the
	// database), so they delegate through these.
	var dcHook, waHook http.Handler
	p := platformtest.Start(t, platformtest.Options{
		Plan:        platformtest.PlanLimits{EventsPerDay: 10_000, OrgPerMinute: 1000, KeyPerMinute: 600, WhatsAppMonth: 100},
		WithMailpit: true,
		MountIntegrations: func(r chi.Router) {
			r.Post("/integrations/discord/botapi/interactions", func(w http.ResponseWriter, req *http.Request) { dcHook.ServeHTTP(w, req) })
			r.Post("/integrations/whatsapp/electrosoftware/webhook/{token}", func(w http.ResponseWriter, req *http.Request) { waHook.ServeHTTP(w, req) })
		},
	})
	ctx := p.Ctx
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Real adapters, pointed at Mailpit and at the provider fakes.
	emailSender, err := smtp.New(smtp.Config{URL: p.MailpitSMTP, From: "alertas@vigia.test"})
	if err != nil {
		t.Fatalf("smtp.New: %v", err)
	}
	dcSender := discordSender(t, discord)
	waCfg := electrosoftware.Config{
		AppEnv: "development", BaseURL: waAPI.URL, Instance: waInstance, APIKey: waAPIKey,
		WebhookToken: waHookTok, AllowLoopbackForTest: true, MinSendInterval: time.Millisecond,
	}
	waSender, err := electrosoftware.New(waCfg)
	if err != nil {
		t.Fatalf("electrosoftware.New: %v", err)
	}
	senders := []port.Sender{emailSender, dcSender, waSender}

	dcInbound, err := botapi.NewInbound(discordConfig(discord), nil)
	if err != nil {
		t.Fatalf("botapi.NewInbound: %v", err)
	}
	waInbound, err := electrosoftware.NewInbound(waCfg)
	if err != nil {
		t.Fatalf("electrosoftware.NewInbound: %v", err)
	}
	newInbound := func(h port.InboundHandler) http.Handler {
		ih, iErr := notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
			Handler: h, Pool: p.Pool, Cipher: p.Encrypter, AddressPepper: p.Pepper,
			Senders: senders, Limiter: p.Limiter, Authorizer: p.Orgs, Clock: clock.System{}, Logger: logger,
		})
		if iErr != nil {
			t.Fatalf("NewInboundHTTPHandler: %v", iErr)
		}
		return http.HandlerFunc(ih.ServeHTTP)
	}
	dcHook, waHook = newInbound(dcInbound), newInbound(waInbound)

	// The dispatcher role on the notifications queue.
	deliveries := &countingObserver{}
	disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
		Pool: p.Pool, Senders: senders, Cipher: p.Encrypter, AppURL: "https://app.vigia.test",
		Clock: clock.System{}, Logger: logger, Observer: deliveries,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, notifications.NewAlertNotificationWorker(disp))
	dispatcher, err := jobs.NewClient(jobs.ClientOptions{Pool: p.Pool, Role: jobs.RoleDispatcher, Workers: workers, Logger: logger})
	if err != nil {
		t.Fatalf("dispatcher client: %v", err)
	}
	if err := dispatcher.Start(ctx); err != nil {
		t.Fatalf("dispatcher start: %v", err)
	}
	t.Cleanup(func() { platformtest.StopRiver(dispatcher) })

	session := identity.WithActiveSession(ctx, identity.ActiveSession{ID: uuid.NewString(), UserID: p.Owner.UserID, LastAuthAt: time.Now()})

	// 1. The owner links their account and a channel: the app gives a command
	// for each, and Discord delivers it signed.
	dcAPI, err := notifications.NewDiscordHandler(notifications.DiscordHandlerConfig{
		Pool: p.Pool, Authorizer: p.Orgs, Cipher: p.Encrypter, Sender: dcSender, Limiter: p.Limiter, AddressPepper: p.Pepper, Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewDiscordHandler: %v", err)
	}
	screen := chi.NewRouter()
	dcAPI.Mount(screen)
	for purpose, from := range map[string]discordtest.Interaction{
		"person":  {User: dcUser},
		"channel": {User: dcUser, Channel: dcChannel, Permissions: discordtest.ManageServer},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/organizations/"+p.OrgID.String()+"/notifications/discord/link", strings.NewReader(`{"purpose":"`+purpose+`"}`))
		req.Header.Set("Content-Type", "application/json")
		screen.ServeHTTP(rec, req.WithContext(session))
		var link struct{ Command string }
		if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil || rec.Code != http.StatusCreated {
			t.Fatalf("link %s = %d %s", purpose, rec.Code, rec.Body)
		}
		from.Command, from.Code = "ligar", strings.TrimPrefix(link.Command, "/vigia ligar ")
		signed := discord.Sign(p.Server.URL+"/integrations/discord/botapi/interactions", discord.Body(from), time.Now())
		signed.RequestURI = ""
		resp, err := e2eHTTP.Do(signed)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(answer), "alertas de") {
			t.Fatalf("/vigia ligar (%s) = %d %s", purpose, resp.StatusCode, answer)
		}
	}
	dcAlerts := func(address, marker string) []sentMessage {
		var out []sentMessage
		for _, m := range discord.Messages(address) {
			if strings.Contains(m.Content, marker) {
				out = append(out, sentMessage{To: address, Text: m.Content})
			}
		}
		return out
	}

	// 2. The owner verifies a WhatsApp number: the API returns a code and the
	// user sends "VIGIA <code>" from that phone.
	notifAPI, err := notifications.NewHandler(notifications.HandlerConfig{
		Pool: p.Pool, Authorizer: p.Orgs, Cipher: p.Encrypter, AddressPepper: p.Pepper,
		WhatsAppSenderNumber: "+244900000000", Clock: clock.System{}, Logger: logger,
	})
	if err != nil {
		t.Fatalf("notifications.NewHandler: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/opt-in", strings.NewReader(`{"phone":"`+waPhone+`"}`)).WithContext(session)
	notifAPI.StartWhatsAppOptIn(rec, req, p.OrgID.String(), api.StartWhatsAppOptInParams{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("StartWhatsAppOptIn = %d %s", rec.Code, rec.Body.String())
	}
	var optIn api.StartWhatsAppOptInResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &optIn); err != nil {
		t.Fatalf("decode opt-in: %v", err)
	}
	postWebhook(t, p.Server.URL+"/integrations/whatsapp/electrosoftware/webhook/"+waHookTok, nil,
		fmt.Sprintf(`{"event":"messages.upsert","instance":%q,"data":{"key":{"id":"wamid-1","remoteJid":"%s@s.whatsapp.net","fromMe":false},"message":{"conversation":"VIGIA %s"}}}`,
			waInstance, strings.TrimPrefix(waPhone, "+"), optIn.Code))

	var activeDC, activeWA int
	if err := p.AdminPool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE channel = 'discord'), count(*) FILTER (WHERE channel = 'whatsapp')
		FROM notification_destinations WHERE organization_id = $1 AND status = 'active'`, p.OrgID).Scan(&activeDC, &activeWA); err != nil {
		t.Fatalf("count destinations: %v", err)
	}
	if activeDC != 2 || activeWA != 1 {
		t.Fatalf("after linking: active discord=%d whatsapp=%d, want 2 and 1", activeDC, activeWA)
	}

	// 3. The customer's service, using the official SDK, crashes in production.
	proj, dsn := p.NewProjectDSN(t, "Pagamentos")
	regEnv := "production"
	if _, err := p.Alerts.CreateRule(ctx, p.Tenant, p.Owner, alerts.CreateRuleInput{
		ProjectID: proj.ID, Name: "Regressões em produção", RuleType: alerts.RuleTypeRegression,
		Environment: &regEnv, MinLevel: "error", CooldownMinutes: 5,
	}); err != nil {
		t.Fatalf("CreateRule regression: %v", err)
	}
	client, err := sentry.NewClient(sentry.ClientOptions{Dsn: dsn, Environment: "production", Release: "pagamentos@1.0.0"})
	if err != nil {
		t.Fatalf("sentry.NewClient: %v", err)
	}
	sendCrash := func() {
		hub := sentry.NewHub(client, sentry.NewScope())
		hub.Scope().SetContext("db", sentry.Context{"password": "nunca-num-alerta-123"})
		hub.CaptureException(errors.New("CheckoutTimeout: gateway did not answer"))
		if !client.Flush(10 * time.Second) {
			t.Fatal("sentry Flush timed out")
		}
	}
	sendCrash()

	const marker = "CheckoutTimeout"
	expectAlerts := func(stage string, want int) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			mail := countMailpit(t, p.MailpitAPI, p.Owner.Email, "Pagamentos")
			dm, room := len(dcAlerts("user:"+dcUser, marker)), len(dcAlerts("channel:"+dcChannel, marker))
			wa := len(waOut.alerts(strings.TrimPrefix(waPhone, "+"), marker))
			if mail >= want && dm >= want && room >= want && wa >= want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: email=%d discord=%d channel=%d whatsapp=%d, want %d each\n%s", stage, mail, dm, room, wa, want, dumpDeliveryState(t, p))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	expectAlerts("new issue", 1)

	for _, m := range slices.Concat(dcAlerts("user:"+dcUser, marker), dcAlerts("channel:"+dcChannel, marker), waOut.alerts(strings.TrimPrefix(waPhone, "+"), marker)) {
		if strings.Contains(m.Text, "nunca-num-alerta-123") {
			t.Fatalf("a secret from the event reached a notification: %q", m.Text)
		}
	}

	// 4. The team resolves the issue; the same error comes back.
	list, err := p.Issues.ListIssues(ctx, p.Tenant, p.Owner, issues.ListIssuesFilter{ProjectID: proj.ID})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListIssues: len=%d err=%v", len(list), err)
	}
	if _, err := p.Issues.UpdateStatus(ctx, p.Tenant, p.Owner, list[0].ID, "resolved"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	sendCrash()
	expectAlerts("regression", 2)

	// Exactly one message per channel and per trigger: no duplicates on retry.
	dm, room := len(dcAlerts("user:"+dcUser, marker)), len(dcAlerts("channel:"+dcChannel, marker))
	if wa := len(waOut.alerts(strings.TrimPrefix(waPhone, "+"), marker)); dm != 2 || room != 2 || wa != 2 {
		t.Fatalf("discord=%d channel=%d whatsapp=%d alert messages, want exactly 2 each", dm, room, wa)
	}
	// The provider sees the message just before the row is marked sent.
	var sent, other int
	countRows := func() bool {
		if err := p.AdminPool.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE status = 'sent'), count(*) FILTER (WHERE status <> 'sent')
			FROM notifications WHERE organization_id = $1`, p.OrgID).Scan(&sent, &other); err != nil {
			t.Fatalf("count notifications: %v", err)
		}
		return sent == 8 && other == 0
	}
	deadline := time.Now().Add(15 * time.Second)
	for !countRows() {
		if time.Now().After(deadline) {
			t.Fatalf("notifications sent=%d other=%d, want 8 sent (4 destinations x 2 triggers)\n%s", sent, other, dumpDeliveryState(t, p))
		}
		time.Sleep(100 * time.Millisecond)
	}
	for ch, want := range map[port.Channel]int{port.ChannelEmail: 2, port.ChannelDiscord: 4, port.ChannelWhatsApp: 2} {
		if n := deliveries.get(ch, notifications.OutcomeSent); n != want {
			t.Errorf("delivery metric %s/sent = %d, want %d", ch, n, want)
		}
	}
}

// dumpDeliveryState explains a failed delivery: dispatches, notifications and
// the jobs still queued.
func dumpDeliveryState(t *testing.T, p *platformtest.Platform) string {
	t.Helper()
	var b strings.Builder
	dump := func(title, q string) {
		rows, err := p.AdminPool.Query(p.Ctx, q)
		if err != nil {
			fmt.Fprintf(&b, "%s: %v\n", title, err)
			return
		}
		defer rows.Close()
		fmt.Fprintf(&b, "%s:\n", title)
		for rows.Next() {
			vals, _ := rows.Values()
			fmt.Fprintf(&b, "  %v\n", vals)
		}
	}
	dump("alert_dispatches", `SELECT trigger_type, destination_key, status, suppression_reason FROM alert_dispatches ORDER BY created_at`)
	dump("notifications", `SELECT trigger_type, channel, status, last_error_code, suppression_reason FROM notifications ORDER BY created_at`)
	dump("river_job", `SELECT kind, queue, state, attempt, errors::text FROM river_job WHERE queue IN ('notifications','alerts') ORDER BY id`)
	return b.String()
}

type countingObserver struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *countingObserver) ObserveDelivery(ch port.Channel, o notifications.DeliveryOutcome, _ time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[string(ch)+"/"+string(o)]++
}

func (c *countingObserver) get(ch port.Channel, o notifications.DeliveryOutcome) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[string(ch)+"/"+string(o)]
}

func postWebhook(t *testing.T, url string, headers map[string]string, body string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e2eHTTP.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s = %d %s", url, resp.StatusCode, b)
	}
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
