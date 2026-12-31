//go:build integration

package notifications_test

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/incidents"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/discordtest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/smtp"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/slack"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/teams"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webhook"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webpush"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/whatsapp/electrosoftware"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// outbox keeps the jobs the alert modules enqueue, so the test can hand them to
// the real dispatcher.
type outbox struct {
	mu   sync.Mutex
	jobs []alerts.AlertNotificationArgs
}

func (o *outbox) InsertNotificationTx(_ context.Context, _ pgx.Tx, args alerts.AlertNotificationArgs) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.jobs = append(o.jobs, args)
	return nil
}

func (o *outbox) take() []alerts.AlertNotificationArgs {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.jobs
	o.jobs = nil
	return out
}

// inbox is what one external provider received.
type inbox struct {
	mu     sync.Mutex
	bodies []string
}

func (i *inbox) add(s string) { i.mu.Lock(); i.bodies = append(i.bodies, s); i.mu.Unlock() }
func (i *inbox) take() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := i.bodies
	i.bodies = nil
	return out
}

func httpInbox(t *testing.T, reply string) (*inbox, string) {
	t.Helper()
	in := &inbox{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		in.add(string(b))
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return in, srv.URL
}

func smtpInbox(t *testing.T) (*inbox, string) {
	t.Helper()
	in := &inbox{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
				say("220 test")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case cmd == "DATA":
						say("354 go")
						var msg strings.Builder
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if strings.TrimRight(l, "\r\n") == "." {
								break
							}
							msg.WriteString(l)
						}
						in.add(msg.String())
						say("250 queued")
					case cmd == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return in, "smtp://" + ln.Addr().String()
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// TestAlertReachesEveryChannel follows an alert from the rule that fires to the
// request each external provider receives (CTO #101, #102).
func TestAlertReachesEveryChannel(t *testing.T) {
	ctx := context.Background()
	db := dbtest.Start(t)
	enc := dbtest.Encrypter(t)
	orgA, orgB := db.SeedOrg(t, "org-a"), db.SeedOrg(t, "org-b")

	emailIn, smtpURL := smtpInbox(t)
	discord := discordtest.New(t)
	const me, room, projectRoom = "100000000000000001", "500000000000000001", "500000000000000002"
	whatsappIn, whatsappURL := httpInbox(t, `{"key":{"id":"wa-1"}}`)
	webhookIn, webhookURL := httpInbox(t, `{}`)
	pushIn, pushURL := httpInbox(t, ``)
	slackIn, slackURL := httpInbox(t, `ok`)
	teamsIn, teamsURL := httpInbox(t, `1`)
	inboxes := map[string]*inbox{
		"email": emailIn, "whatsapp": whatsappIn, "webhook": webhookIn,
		"webpush": pushIn, "slack": slackIn, "teams": teamsIn,
	}

	client := must[*ssrf.Client](t)(ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true}))
	vapidPriv, vapidPub, err := wp.GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	senders := []port.Sender{
		must[*smtp.Sender](t)(smtp.New(smtp.Config{URL: smtpURL, From: "Vigia <alerts@vigia.example>"})),
		discordSender(t, discord),
		must[*electrosoftware.Sender](t)(electrosoftware.New(electrosoftware.Config{BaseURL: whatsappURL, Instance: "test", APIKey: "test-key", MinSendInterval: time.Millisecond, AllowLoopbackForTest: true})),
		must[*webhook.Sender](t)(webhook.New(client, clock.System{})),
		must[*webpush.Sender](t)(webpush.New(webpush.Config{VAPIDPublicKey: vapidPub, VAPIDPrivateKey: vapidPriv, Subscriber: "mailto:test@vigia.example"}, client)),
		must[*slack.Sender](t)(slack.NewForTests(client)),
		must[*teams.Sender](t)(teams.NewForTests(client)),
	}
	dispatcher := must[*notifications.Dispatcher](t)(notifications.NewDispatcher(notifications.DispatcherConfig{
		Pool: db.App, Senders: senders, Cipher: enc, AppURL: "https://app.vigia.example",
	}))

	browser := must[*ecdh.PrivateKey](t)(ecdh.P256().GenerateKey(rand.Reader))
	b64 := base64.RawURLEncoding.EncodeToString
	pushConfig := fmt.Sprintf(`{"endpoint":%q,"keys":{"p256dh":%q,"auth":%q}}`, pushURL, b64(browser.PublicKey().Bytes()), b64([]byte("0123456789abcdef")))

	// The owner's own channels.
	db.SeedDestination(t, enc, orgA, orgA.Owner, "discord", `{"address":"user:`+me+`"}`)
	db.SeedDestination(t, enc, orgA, orgA.Owner, "whatsapp", `{"address":"+244923000001"}`)
	db.SeedDestination(t, enc, orgA, orgA.Owner, "webpush", pushConfig)
	// Integrations of the organization, created by somebody who is not an owner.
	dev := db.SeedMember(t, orgA, "dev@org-a.example", "member")
	db.SeedDestination(t, enc, orgA, dev, "webhook", fmt.Sprintf(`{"url":%q,"signing_key":"whsec_test"}`, webhookURL))
	db.SeedDestination(t, enc, orgA, dev, "slack", fmt.Sprintf(`{"webhook_url":%q}`, slackURL))
	db.SeedDestination(t, enc, orgA, dev, "teams", fmt.Sprintf(`{"webhook_url":%q}`, teamsURL))

	forOrg := db.SeedDestination(t, enc, orgA, dev, "discord", `{"address":"channel:`+room+`"}`)
	db.Exec(t, `UPDATE notification_destinations SET audience = 'organization', address_hmac = sha256('room') WHERE id = $1`, forOrg)
	// The same channel for one project too: it still gets each alert once.
	forBoth := db.SeedDestination(t, enc, orgA, dev, "discord", `{"address":"channel:`+room+`"}`)
	db.Exec(t, `UPDATE notification_destinations SET audience = 'organization', project_id = $2, address_hmac = sha256('room') WHERE id = $1`, forBoth, orgA.Project)
	// And a channel of another project.
	other := uuid.New()
	db.Exec(t, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform) VALUES ($1, $2, 7999, 'other', 'other', 'go')`, other, orgA.ID)
	forOther := db.SeedDestination(t, enc, orgA, dev, "discord", `{"address":"channel:`+projectRoom+`"}`)
	db.Exec(t, `UPDATE notification_destinations SET audience = 'organization', project_id = $2, address_hmac = sha256('other') WHERE id = $1`, forOther, other)
	discordSeen := map[string]int{}
	newDiscord := func(address string) []discordtest.Message {
		all := discord.Messages(address)
		fresh := all[discordSeen[address]:]
		discordSeen[address] = len(all)
		return fresh
	}

	jobs := &outbox{}
	deliver := func(t *testing.T) {
		t.Helper()
		for _, job := range jobs.take() {
			if err := dispatcher.DeliverAlert(ctx, job, 1, 8); err != nil {
				t.Errorf("deliver %s: %v", job.DestinationKey, err)
			}
		}
	}
	wantEveryChannel := func(t *testing.T, text string) {
		t.Helper()
		for address, want := range map[string]int{"user:" + me: 1, "channel:" + room: 1, "channel:" + projectRoom: 0} {
			if got := newDiscord(address); len(got) != want || want == 1 && !strings.Contains(got[0].Content, text) {
				t.Errorf("discord %s received %+v, want %d with %q", address, got, want, text)
			}
		}
		for channel, in := range inboxes {
			got := in.take()
			if len(got) != 1 {
				t.Errorf("%s received %d messages, want 1", channel, len(got))
				continue
			}
			if channel != "webpush" && !strings.Contains(got[0], text) { // Web Push is encrypted
				t.Errorf("%s message does not mention %q: %s", channel, text, got[0])
			}
		}
	}

	t.Run("error alert", func(t *testing.T) {
		svc := must[*alerts.Service](t)(alerts.NewService(alerts.ServiceConfig{Pool: db.App, Enqueuer: jobs}))
		rule, issue := uuid.New(), uuid.New()
		db.Exec(t, `INSERT INTO alert_rules (id, organization_id, project_id, name, rule_type, target_kind) VALUES ($1, $2, $3, 'New errors', 'new_issue', 'org_owners_email')`, rule, orgA.ID, orgA.Project)
		db.Exec(t, `INSERT INTO issues (id, organization_id, project_id, fingerprint, title, first_seen, last_seen) VALUES ($1, $2, $3, sha256('fp'), 'CheckoutError', now(), now())`, issue, orgA.ID, orgA.Project)
		if err := database.WithTenantTx(ctx, db.App, orgA.Tenant(), func(tx pgx.Tx) error {
			_, err := svc.EvaluateIssueEventTx(ctx, tx, alerts.IssueEventEvalInput{
				OrganizationID: pgtype.UUID{Bytes: orgA.ID, Valid: true},
				ProjectID:      pgtype.UUID{Bytes: orgA.Project, Valid: true},
				IssueID:        pgtype.UUID{Bytes: issue, Valid: true},
				IssueTitle:     "CheckoutError", IssueStatus: "unresolved", Environment: "production", Level: "error",
				IsNew: true, EventCount: 1, OccurredAt: time.Now(),
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		deliver(t)
		wantEveryChannel(t, "CheckoutError")
	})

	t.Run("metric alert", func(t *testing.T) {
		incSvc := must[*incidents.Service](t)(incidents.NewService(incidents.ServiceConfig{Pool: db.App}))
		evaluator := must[*alerts.MetricEvaluator](t)(alerts.NewMetricEvaluator(alerts.MetricEvaluatorConfig{Pool: db.App, Incidents: incSvc, Enqueuer: jobs}))
		for _, org := range []dbtest.Org{orgA, orgB} {
			rule := uuid.New()
			db.Exec(t, `INSERT INTO metric_alert_rules (id, organization_id, project_id, name, query_definition, operator, threshold_value, no_data_behavior)
				VALUES ($1, $2, $3, 'HeartbeatMissing', '{"version":1,"metric":"up","aggregation":"avg","window":"5m"}', '>', 1, 'alert')`, rule, org.ID, org.Project)
			if err := evaluator.EvaluateRule(ctx, org.Tenant(), rule); err != nil {
				t.Fatal(err)
			}
			deliver(t)
			if org == orgA {
				wantEveryChannel(t, "HeartbeatMissing")
				continue
			}
			// The other organization only has its owner's email: nothing of it
			// may reach the channels of the first one.
			if n := len(newDiscord("user:"+me)) + len(newDiscord("channel:"+room)); n != 0 {
				t.Errorf("alert of org B: discord received %d messages", n)
			}
			for channel, in := range inboxes {
				want := 0
				if channel == "email" {
					want = 1
				}
				if got := in.take(); len(got) != want {
					t.Errorf("alert of org B: %s received %d messages, want %d", channel, len(got), want)
				}
			}
		}

		var sent, linked int
		if err := db.Admin.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE n.status = 'sent'),
			       count(*) FILTER (WHERE r.id IS NOT NULL AND i.id IS NOT NULL)
			FROM notifications n
			LEFT JOIN metric_alert_rules r ON r.organization_id = n.organization_id AND r.id = n.metric_alert_rule_id
			LEFT JOIN incidents i ON i.organization_id = n.organization_id AND i.id = n.incident_id
			WHERE n.trigger_type = 'metric'`).Scan(&sent, &linked); err != nil {
			t.Fatal(err)
		}
		if sent != 9 || linked != 9 {
			t.Errorf("sent=%d linked to rule and incident=%d, want 9 and 9", sent, linked)
		}
	})

	t.Run("rule and incident of another organization are refused", func(t *testing.T) {
		for _, column := range []string{"metric_alert_rule_id", "incident_id"} {
			table := map[string]string{"metric_alert_rule_id": "metric_alert_rules", "incident_id": "incidents"}[column]
			var foreign uuid.UUID
			if err := db.Admin.QueryRow(ctx, `SELECT id FROM `+table+` WHERE organization_id = $1 LIMIT 1`, orgB.ID).Scan(&foreign); err != nil {
				t.Fatal(err)
			}
			err := database.WithTenantTx(ctx, db.App, orgA.Tenant(), func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO notifications (id, organization_id, idempotency_key, channel, trigger_type, status, `+column+`)
					VALUES ($1, $2, $3, 'email', 'metric', 'pending', $4)`, uuid.New(), orgA.ID, "x:"+column, foreign)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "23503") {
				t.Errorf("%s of another organization: err = %v, want 23503", column, err)
			}
		}
	})

	t.Run("unknown channel is a visible error and never an email", func(t *testing.T) {
		err := dispatcher.DeliverAlert(ctx, alerts.AlertNotificationArgs{
			DispatchID: uuid.NewString(), OrganizationID: orgA.ID.String(), ProjectID: orgA.Project.String(),
			TriggerType: "new_issue", IssueTitle: "x", RecipientUserID: orgA.Owner.String(),
			DestinationKey: "user:" + orgA.Owner.String() + ":pager", TriggeredAt: time.Now(),
		}, 1, 8)
		if err == nil {
			t.Error("unknown channel was accepted")
		}
		if got := emailIn.take(); len(got) != 0 {
			t.Errorf("unknown channel was sent by email: %v", got)
		}
	})

	t.Run("a network failure keeps the destination", func(t *testing.T) {
		down := httptest.NewServer(http.NotFoundHandler())
		downURL := down.URL
		down.Close()
		for channel, config := range map[string]string{
			"webhook": fmt.Sprintf(`{"url":%q,"signing_key":"whsec_test"}`, downURL),
			"webpush": strings.Replace(pushConfig, pushURL, downURL, 1),
		} {
			id := db.SeedDestination(t, enc, orgA, orgA.Owner, channel, config)
			// Enough failures to open a circuit: it must only stop this destination.
			for range 6 {
				if err := dispatcher.DeliverAlert(ctx, alerts.AlertNotificationArgs{
					DispatchID: uuid.NewString(), OrganizationID: orgA.ID.String(), ProjectID: orgA.Project.String(),
					TriggerType: "new_issue", IssueTitle: "x", DestinationKey: "dest:" + id.String() + ":" + channel, TriggeredAt: time.Now(),
				}, 1, 8); err == nil {
					t.Errorf("%s: delivery to a closed port succeeded", channel)
				}
			}
			var status string
			if err := db.Admin.QueryRow(ctx, `SELECT status FROM notification_destinations WHERE id = $1`, id).Scan(&status); err != nil || status != "active" {
				t.Errorf("%s: status = %q (%v), want active", channel, status, err)
			}
		}
		var id uuid.UUID
		if err := db.Admin.QueryRow(ctx, `SELECT id FROM notification_destinations WHERE channel = 'webhook' ORDER BY created_at LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := dispatcher.DeliverAlert(ctx, alerts.AlertNotificationArgs{
			DispatchID: uuid.NewString(), OrganizationID: orgA.ID.String(), ProjectID: orgA.Project.String(),
			TriggerType: "new_issue", IssueTitle: "x", DestinationKey: "dest:" + id.String() + ":webhook", TriggeredAt: time.Now(),
		}, 1, 8); err != nil {
			t.Errorf("another customer's broken webhook stopped this one: %v", err)
		}
	})
}
