// Package discordtest simulates the part of Discord that Vigia uses, for tests.
package discordtest

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/botapi"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// Token is the bot token the server accepts.
const Token = "simulated-bot-token" //nolint:gosec // G101: not a credential

// AppID is the application ID of the bot.
const AppID = "900000000000000001"

// Message is one message the server accepted.
type Message struct {
	Channel string // the channel, or "user:<id>" in a private conversation
	Content string `json:"content"`
	Nonce   string `json:"nonce"`
	Enforce bool   `json:"enforce_nonce"`
	Flags   int    `json:"flags"`
	Allowed *struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
	Components []struct {
		Components []struct {
			Label    string `json:"label"`
			CustomID string `json:"custom_id"`
		} `json:"components"`
	} `json:"components"`
}

// Button returns the custom_id of the button with that label.
func (m Message) Button(label string) string {
	for _, row := range m.Components {
		for _, b := range row.Components {
			if b.Label == label {
				return b.CustomID
			}
		}
	}
	return ""
}

// Failure is an answer that replaces the normal one.
type Failure struct {
	Status int
	Header map[string]string
	Body   string
}

// Server is a simulated Discord.
type Server struct {
	URL string
	key ed25519.PrivateKey

	mu       sync.Mutex
	seq      uint64
	messages []Message
	nonces   map[string]string
	failures map[string]Failure
	commands json.RawMessage
	requests int
}

// New starts a simulated Discord that stops with the test.
func New(t testing.TB) *Server {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{key: key, seq: 700000000000000000, nonces: map[string]string{}, failures: map[string]Failure{}}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Config is the configuration of a bot of this server.
func (s *Server) Config() botapi.Config {
	return botapi.Config{ApplicationID: AppID, BotToken: Token, PublicKey: s.key.Public().(ed25519.PublicKey)}
}

// PublicKeyHex is DISCORD_PUBLIC_KEY.
func (s *Server) PublicKeyHex() string {
	return hex.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

// Sender returns the real adapter, pointed at this server.
func (s *Server) Sender(t testing.TB) *botapi.Sender {
	t.Helper()
	client, err := ssrf.NewClientForTests(ssrf.Options{Timeout: 10 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := botapi.NewForTests(s.Config(), client, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

// Fail makes every request about target fail: "channel:<id>", "user:<id>"
// (messages), "open:<user id>" (opening the conversation) or "*".
func (s *Server) Fail(target string, f Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[target] = f
}

// Recover undoes Fail.
func (s *Server) Recover(target string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, target)
}

// Messages returns what was accepted for "user:<id>" or "channel:<id>".
func (s *Server) Messages(target string) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Message
	for _, m := range s.messages {
		if m.Channel == target {
			out = append(out, m)
		}
	}
	return out
}

// Requests returns how many requests arrived.
func (s *Server) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// Commands returns the registered commands.
func (s *Server) Commands() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commands
}

const dmPrefix = "8" // a private channel is "8" and the person's ID without its first digit

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	w.Header().Set("Content-Type", "application/json")
	fail := func(f Failure) {
		for k, v := range f.Header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(f.Status)
		_, _ = io.WriteString(w, f.Body)
	}
	if f, ok := s.failures["*"]; ok {
		fail(f)
		return
	}
	if r.Header.Get("Authorization") != "Bot "+Token {
		fail(Failure{Status: 401, Body: `{"message":"401: Unauthorized","code":0}`})
		return
	}
	if !strings.HasPrefix(r.UserAgent(), "DiscordBot (") {
		fail(Failure{Status: 403, Body: "blocked"})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/users/@me/channels":
		var req struct {
			Recipient string `json:"recipient_id"`
		}
		_ = json.Unmarshal(body, &req)
		if f, ok := s.failures["open:"+req.Recipient]; ok {
			fail(f)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"type":1}`, dmPrefix+req.Recipient[1:])
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/channels/") && strings.HasSuffix(r.URL.Path, "/messages"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/channels/"), "/messages")
		target := "channel:" + id
		if strings.HasPrefix(id, dmPrefix) {
			target = "user:" + "1" + id[1:]
		}
		if f, ok := s.failures[target]; ok {
			fail(f)
			return
		}
		var m Message
		if err := json.Unmarshal(body, &m); err != nil || m.Content == "" || len([]rune(m.Content)) > 2000 || len(m.Nonce) > 25 {
			fail(Failure{Status: 400, Body: `{"message":"Invalid Form Body","code":50035}`})
			return
		}
		if m.Enforce {
			if sent, ok := s.nonces[target+m.Nonce]; ok {
				_, _ = fmt.Fprintf(w, `{"id":%q}`, sent)
				return
			}
		}
		s.seq++
		sent := strconv.FormatUint(s.seq, 10)
		s.nonces[target+m.Nonce] = sent
		m.Channel = target
		s.messages = append(s.messages, m)
		_, _ = fmt.Fprintf(w, `{"id":%q}`, sent)
	case r.Method == http.MethodPut && r.URL.Path == "/applications/"+AppID+"/commands":
		s.commands = body
		_, _ = w.Write(body)
	default:
		fail(Failure{Status: 404, Body: `{"message":"404: Not Found","code":0}`})
	}
}

// Interaction is something a person does in Discord. People have IDs that
// start with 1, and channels of servers start with 5.
type Interaction struct {
	User        string
	Channel     string // empty in a private conversation with the bot
	Permissions uint64 // of the person, in the server
	NoWrite     bool   // the bot cannot write in the channel
	Command     string // ligar, parar or estado
	Code        string
	Press       string // the custom_id of a button
}

// Body encodes the interaction as Discord does.
func (s *Server) Body(i Interaction) []byte {
	s.mu.Lock()
	s.seq++
	id := strconv.FormatUint(s.seq, 10)
	s.mu.Unlock()
	who := map[string]any{"id": i.User, "username": "pessoa", "global_name": "Pessoa " + i.User[len(i.User)-2:]}
	in := map[string]any{"id": id, "application_id": AppID, "token": "simulated", "version": 1, "type": 2}
	if i.Press != "" {
		in["type"] = 3
		in["data"] = map[string]any{"custom_id": i.Press, "component_type": 2}
	} else {
		sub := map[string]any{"type": 1, "name": i.Command}
		if i.Code != "" {
			sub["options"] = []any{map[string]any{"type": 3, "name": "codigo", "value": i.Code}}
		}
		in["data"] = map[string]any{"id": "1", "type": 1, "name": "vigia", "options": []any{sub}}
	}
	if i.Channel == "" {
		in["user"] = who
		in["channel_id"] = dmPrefix + i.User[1:]
	} else {
		in["guild_id"] = "600000000000000001"
		in["channel_id"] = i.Channel
		in["channel"] = map[string]any{"id": i.Channel, "name": "alertas"}
		in["member"] = map[string]any{"user": who, "permissions": strconv.FormatUint(i.Permissions, 10)}
		in["app_permissions"] = "3072"
		if i.NoWrite {
			in["app_permissions"] = "1024"
		}
	}
	raw, _ := json.Marshal(in)
	return raw
}

// ManageServer is the permission a person needs to link a channel.
const ManageServer uint64 = 1 << 5

// Sign builds the signed request for a body. The caller sets the host.
func (s *Server) Sign(url string, body []byte, at time.Time) *http.Request {
	timestamp := strconv.FormatInt(at.Unix(), 10)
	r := httptest.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	r.RequestURI = "" // so that a client can send it too
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Signature-Timestamp", timestamp)
	r.Header.Set("X-Signature-Ed25519", hex.EncodeToString(ed25519.Sign(s.key, append([]byte(timestamp), body...))))
	return r
}
