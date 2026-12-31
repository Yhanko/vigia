package botapi_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/botapi"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/discordtest"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	someone     = "100000000000000001"
	someChannel = "500000000000000001"
)

func person() port.Destination {
	return port.Destination{Channel: port.ChannelDiscord, Address: "user:" + someone}
}

func room() port.Destination {
	return port.Destination{Channel: port.ChannelDiscord, Address: "channel:" + someChannel}
}

func TestSenderContract(t *testing.T) {
	failing := func(target string, f discordtest.Failure) func(*testing.T) (port.Sender, port.Destination) {
		return func(t *testing.T) (port.Sender, port.Destination) {
			d := discordtest.New(t)
			d.Fail(target, f)
			return discordSender(t, d), person()
		}
	}
	porttest.RunSenderContract(t, porttest.SenderFactory{
		NewOK: func(t *testing.T) (port.Sender, port.Destination) {
			return discordSender(t, discordtest.New(t)), person()
		},
		NewRateLimited: func(t *testing.T, wait time.Duration) (port.Sender, port.Destination) {
			body, _ := json.Marshal(map[string]any{"message": "You are being rate limited.", "retry_after": wait.Seconds(), "global": false})
			return failing("user:"+someone, discordtest.Failure{Status: 429, Body: string(body)})(t)
		},
		NewTransientError:     failing("*", discordtest.Failure{Status: 502, Body: "<html>"}),
		NewPermanentError:     failing("user:"+someone, discordtest.Failure{Status: 400, Body: `{"code":50035}`}),
		NewInvalidDestination: failing("user:"+someone, discordtest.Failure{Status: 403, Body: `{"code":50007}`}),
		NewSlow: func(t *testing.T, delay time.Duration) (port.Sender, port.Destination) {
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(srv.Close)
			client, err := ssrf.NewClientForTests(ssrf.Options{}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
			if err != nil {
				t.Fatal(err)
			}
			s, err := botapi.NewForTests(discordConfig(discordtest.New(t)), client, srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			return s, person()
		},
		SecretSubstrings: []string{discordtest.Token, someone},
	})
}

func TestInboundContract(t *testing.T) {
	d := discordtest.New(t)
	h := inbound(t, d, time.Now)
	body := d.Body(discordtest.Interaction{User: someone, Command: "ligar", Code: "abc"})
	porttest.RunInboundContract(t, porttest.InboundFactory{
		NewHandler:   func(*testing.T) port.InboundHandler { return h },
		ValidRequest: func(*testing.T) (*http.Request, []byte) { return d.Sign("/", body, time.Now()), body },
		InvalidAuthRequest: func(*testing.T) (*http.Request, []byte) {
			return httptest.NewRequest(http.MethodPost, "/", nil), body
		},
		MalformedBody: func(*testing.T) []byte { return []byte("{") },
	})
}

func inbound(t *testing.T, d *discordtest.Server, now func() time.Time) *botapi.Inbound {
	t.Helper()
	h, err := botapi.NewInbound(discordConfig(d), now)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// ADR-045 §3.3: only what is about the destination may invalidate it.
func TestErrorsAreClassified(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		header     map[string]string
		body       string
		class      port.ErrorClass
		code       string
		retryAfter time.Duration
	}{
		{"wrong person ID", 400, nil, `{"code":50033}`, port.ErrClassInvalidDestination, "discord_invalid_recipient", 0},
		{"closed private messages", 403, nil, `{"code":50007}`, port.ErrClassInvalidDestination, "discord_dm_closed", 0},
		{"no mutual server", 403, nil, `{"code":50278}`, port.ErrClassInvalidDestination, "discord_no_mutual_server", 0},
		{"unknown channel", 404, nil, `{"code":10003}`, port.ErrClassInvalidDestination, "discord_unknown_channel", 0},
		{"unknown user", 404, nil, `{"code":10013}`, port.ErrClassInvalidDestination, "discord_unknown_user", 0},
		{"bot removed", 403, nil, `{"code":50001}`, port.ErrClassInvalidDestination, "discord_missing_access", 0},
		{"no permission", 403, nil, `{"code":50013}`, port.ErrClassInvalidDestination, "discord_missing_permission", 0},
		{"our token", 401, nil, `{"code":0}`, port.ErrClassRetryable, "discord_token_refused", 5 * time.Minute},
		{"blocked address", 403, nil, `<html>`, port.ErrClassRetryable, "discord_403", 5 * time.Minute},
		{"conversations too fast", 400, nil, `{"code":40003}`, port.ErrClassRetryable, "discord_400_40003", 5 * time.Minute},
		{"not found without a code", 404, nil, `{"code":0}`, port.ErrClassPermanent, "discord_404", 0},
		{"rate limit, longest wait wins", 429, map[string]string{"Retry-After": "2"}, `{"retry_after":64.57}`, port.ErrClassRetryable, "discord_429", 64570 * time.Millisecond},
		{"rate limit, header only", 429, map[string]string{"Retry-After": "7"}, ``, port.ErrClassRetryable, "discord_429", 7 * time.Second},
		{"server error", 500, nil, ``, port.ErrClassRetryable, "discord_500", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := discordtest.New(t)
			d.Fail("channel:"+someChannel, discordtest.Failure{Status: tc.status, Header: tc.header, Body: tc.body})
			_, err := discordSender(t, d).Send(context.Background(), room(), porttest.SampleMessage())
			class, code, wait := port.ClassifyError(err)
			if class != tc.class || code != tc.code || wait != tc.retryAfter {
				t.Fatalf("got %s %s %v, want %s %s %v", class, code, wait, tc.class, tc.code, tc.retryAfter)
			}
		})
	}
}

func TestGlobalLimitStopsEveryDestination(t *testing.T) {
	d := discordtest.New(t)
	d.Fail("channel:"+someChannel, discordtest.Failure{Status: 429, Body: `{"retry_after":30,"global":true}`})
	s := discordSender(t, d)
	if _, err := s.Send(context.Background(), room(), porttest.SampleMessage()); err == nil {
		t.Fatal("expected a rate limit")
	}
	before := d.Requests()
	_, err := s.Send(context.Background(), person(), porttest.SampleMessage())
	class, code, wait := port.ClassifyError(err)
	if class != port.ErrClassRetryable || code != "discord_global_limit" || wait < 25*time.Second {
		t.Fatalf("got %s %s %v", class, code, wait)
	}
	if d.Requests() != before {
		t.Fatal("a request went out during the global limit")
	}
}

func TestMessageCannotMentionFormatOrLink(t *testing.T) {
	d := discordtest.New(t)
	msg := porttest.SampleMessage()
	msg.Metadata = map[string]string{"url": "https://vigia.test/organizations/o/issues/i"}
	msg.TextBody = "Erro: @everyone <@1> <@&2> [clica](https://mau.test)\n```\nhttps://mau.test **x** \u202e\u200b"
	if _, err := discordSender(t, d).Send(context.Background(), room(), msg); err != nil {
		t.Fatal(err)
	}
	got := d.Messages(room().Address)
	if len(got) != 1 {
		t.Fatalf("got %d messages", len(got))
	}
	m := got[0]
	if m.Allowed == nil || m.Allowed.Parse == nil || len(m.Allowed.Parse) != 0 {
		t.Fatalf("allowed_mentions must be an empty list: %+v", m.Allowed)
	}
	parts := strings.Split(m.Content, "```")
	if len(parts) != 3 || parts[0] != "" {
		t.Fatalf("the text escaped the code block: %q", m.Content)
	}
	if parts[2] != "\nAbrir no Vigia: <https://vigia.test/organizations/o/issues/i>" {
		t.Fatalf("outside the block: %q", parts[2])
	}
	if !strings.Contains(parts[1], "@everyone") || strings.ContainsAny(parts[1], "\u202e\u200b") {
		t.Fatalf("inside the block: %q", parts[1])
	}
}

func TestLongMessageFits(t *testing.T) {
	d := discordtest.New(t)
	msg := porttest.SampleMessage()
	msg.TextBody = strings.Repeat("😀", 3000)
	msg.Metadata = map[string]string{"url": "https://vigia.test/" + strings.Repeat("a", 250)}
	if _, err := discordSender(t, d).Send(context.Background(), room(), msg); err != nil {
		t.Fatal(err)
	}
}

func TestRepeatedSendIsOneMessage(t *testing.T) {
	d := discordtest.New(t)
	s := discordSender(t, d)
	msg := porttest.SampleMessage()
	first, err := s.Send(context.Background(), person(), msg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Send(context.Background(), person(), msg)
	if err != nil || first != second {
		t.Fatalf("got %v and %v (%v)", first, second, err)
	}
	msg.IdempotencyKey = "alert:another"
	if _, err := s.Send(context.Background(), person(), msg); err != nil {
		t.Fatal(err)
	}
	got := d.Messages(person().Address)
	if len(got) != 2 || !got[0].Enforce || got[0].Nonce == got[1].Nonce {
		t.Fatalf("got %+v", got)
	}
}

func TestInvalidAddressNeverLeaves(t *testing.T) {
	d := discordtest.New(t)
	s := discordSender(t, d)
	for _, address := range []string{"", someone, "user:", "user:1/../x", "channel:" + someone + "/x", "user:-10000000000000000", "user:99999999999999999999"} {
		_, err := s.Send(context.Background(), port.Destination{Address: address}, porttest.SampleMessage())
		if class, _, _ := port.ClassifyError(err); class != port.ErrClassInvalidDestination {
			t.Errorf("%q: got %v", address, err)
		}
	}
	if d.Requests() != 0 {
		t.Fatal("a request went out")
	}
}

func TestSignature(t *testing.T) {
	d, other := discordtest.New(t), discordtest.New(t)
	now := time.Now()
	h := inbound(t, d, func() time.Time { return now })
	body := []byte(`{"type":1}`)
	if err := h.Verify(d.Sign("/", body, now), body); err != nil {
		t.Fatal(err)
	}
	swapped := d.Sign("/", body, now)
	swapped.Header.Set("X-Signature-Timestamp", "1")
	short := d.Sign("/", body, now)
	short.Header.Set("X-Signature-Ed25519", "00")
	for name, r := range map[string]*http.Request{
		"another key":       other.Sign("/", body, now),
		"another timestamp": swapped,
		"short signature":   short,
		"too old":           d.Sign("/", body, now.Add(-6*time.Minute)),
		"in the future":     d.Sign("/", body, now.Add(6*time.Minute)),
	} {
		if h.Verify(r, body) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if h.Verify(d.Sign("/", body, now), []byte(`{"type":2}`)) == nil {
		t.Error("another body: accepted")
	}
}

func TestInteractionsAreParsed(t *testing.T) {
	d := discordtest.New(t)
	h := inbound(t, d, time.Now)
	parse := func(i discordtest.Interaction) port.InboundEvent {
		t.Helper()
		evs, err := h.Parse(d.Body(i))
		if err != nil || len(evs) != 1 {
			t.Fatalf("%+v: %v %v", i, evs, err)
		}
		return evs[0]
	}
	ev := parse(discordtest.Interaction{User: someone, Command: "ligar", Code: " abc "})
	if ev.Type != port.EventLinkAccount || ev.Token != "abc" || ev.Address != "user:"+someone || ev.Room != nil || ev.RequestID == "" {
		t.Fatalf("got %+v", ev)
	}
	ev = parse(discordtest.Interaction{User: someone, Channel: someChannel, Command: "parar", Permissions: 1 << 11, NoWrite: true})
	if ev.Type != port.EventOptOut || ev.Room == nil || ev.Room.Managed || ev.Room.Writable || ev.Room.Address != "channel:"+someChannel {
		t.Fatalf("got %+v %+v", ev, ev.Room)
	}
	for _, perm := range []uint64{discordtest.ManageServer, 1 << 3} {
		ev = parse(discordtest.Interaction{User: someone, Channel: someChannel, Command: "estado", Permissions: perm})
		if ev.Type != port.EventStatus || !ev.Room.Managed || !ev.Room.Writable {
			t.Fatalf("got %+v %+v", ev, ev.Room)
		}
	}
	ev = parse(discordtest.Interaction{User: someone, Press: "x:y"})
	if ev.Type != port.EventAction || ev.Token != "x:y" {
		t.Fatalf("got %+v", ev)
	}
	if evs, err := h.Parse([]byte(`{"type":1}`)); err != nil || len(evs) != 0 {
		t.Fatalf("ping: %v %v", evs, err)
	}
	for _, body := range []string{`{"type":2}`, `{"type":4,"id":"` + someone + `","user":{"id":"` + someone + `"}}`, `{"type":2,"id":"` + someone + `","guild_id":"1","user":{"id":"` + someone + `"}}`} {
		if _, err := h.Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", body)
		}
	}
}

func TestResponses(t *testing.T) {
	d := discordtest.New(t)
	h := inbound(t, d, time.Now)
	respond := func(body []byte, reply *port.InboundReply) (typ int, flags float64, data map[string]any) {
		t.Helper()
		raw, err := h.Respond(body, reply)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Type int
			Data map[string]any
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		flags, _ = out.Data["flags"].(float64)
		return out.Type, flags, out.Data
	}
	if typ, _, data := respond([]byte(`{"type":1}`), nil); typ != 1 || data != nil {
		t.Fatalf("ping: %d %v", typ, data)
	}
	command := d.Body(discordtest.Interaction{User: someone, Command: "estado"})
	typ, flags, data := respond(command, &port.InboundReply{Text: "Organização @everyone", Closes: true})
	if typ != 4 || int(flags)&64 == 0 || data["allowed_mentions"] == nil {
		t.Fatalf("command: %d %v", typ, data)
	}
	press := d.Body(discordtest.Interaction{User: someone, Press: "x"})
	if typ, flags, _ = respond(press, &port.InboundReply{Text: "não"}); typ != 4 || int(flags)&64 == 0 {
		t.Fatalf("press, still open: %d", typ)
	}
	typ, flags, data = respond(press, &port.InboundReply{Text: "sim", Closes: true})
	if buttons, ok := data["components"].([]any); typ != 7 || int(flags)&64 != 0 || !ok || len(buttons) != 0 {
		t.Fatalf("press, closed: %d %v", typ, data)
	}
}

func TestRegisterCommands(t *testing.T) {
	d := discordtest.New(t)
	s := discordSender(t, d)
	for range 2 {
		if err := s.RegisterCommands(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var got []struct {
		Name    string
		Options []struct{ Name string }
	}
	if err := json.Unmarshal(d.Commands(), &got); err != nil || len(got) != 1 || got[0].Name != "vigia" || len(got[0].Options) != 3 {
		t.Fatalf("got %s (%v)", d.Commands(), err)
	}
	d.Fail("*", discordtest.Failure{Status: 401, Body: `{}`})
	if err := s.RegisterCommands(context.Background()); err == nil || strings.Contains(err.Error(), discordtest.Token) {
		t.Fatalf("got %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	good := map[string]string{"DISCORD_APPLICATION_ID": discordtest.AppID, "DISCORD_PUBLIC_KEY": strings.Repeat("ab", 32)}
	load := func(change map[string]string, token string, tokenErr error) (botapi.Config, error) {
		env := map[string]string{}
		for k, v := range good {
			env[k] = v
		}
		for k, v := range change {
			env[k] = v
		}
		return botapi.LoadConfig(func(k string) string { return env[k] }, func(string) (string, error) { return token, tokenErr })
	}
	cfg, err := load(nil, " token\n", nil)
	if err != nil || cfg.BotToken != "token" || hex.EncodeToString(cfg.PublicKey) != good["DISCORD_PUBLIC_KEY"] {
		t.Fatalf("got %v", err)
	}
	u, err := url.Parse(cfg.InstallURL())
	if err != nil || u.Host != "discord.com" || u.Query().Get("permissions") != "3072" || u.Query().Get("client_id") != discordtest.AppID {
		t.Fatalf("got %v %v", u, err)
	}
	for name, change := range map[string]map[string]string{
		"no application":  {"DISCORD_APPLICATION_ID": ""},
		"bad application": {"DISCORD_APPLICATION_ID": "vigia"},
		"no key":          {"DISCORD_PUBLIC_KEY": ""},
		"short key":       {"DISCORD_PUBLIC_KEY": "abcd"},
	} {
		if _, err := load(change, "token", nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := load(nil, "", nil); err == nil {
		t.Error("no token: accepted")
	}
	if _, err := load(nil, "", errors.New("unreadable")); err == nil {
		t.Error("unreadable token: accepted")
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
