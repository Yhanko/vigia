package incomingwebhook_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/slack/incomingwebhook"
)

const (
	secretPart = "FAKEcontractvalue"
	hookURL    = "https://hooks.slack.com/services/T000/B000/" + secretPart
)

// redirectDoer keeps the real webhook URL visible to the adapter and sends the
// request to a local server instead.
type redirectDoer struct{ target *url.URL }

func (d redirectDoer) Do(req *http.Request) (*http.Response, error) {
	c := req.Clone(req.Context())
	c.URL.Scheme, c.URL.Host, c.Host = d.target.Scheme, d.target.Host, ""
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(c)
	if err != nil {
		// What net/http does with the real URL.
		return nil, &url.Error{Op: "Post", URL: req.URL.String(), Err: err}
	}
	return resp, nil
}

func newSender(t *testing.T, fn http.HandlerFunc) (port.Sender, port.Destination) {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := incomingwebhook.New(redirectDoer{target: target})
	if err != nil {
		t.Fatal(err)
	}
	return s, port.Destination{Channel: port.ChannelSlack, Address: hookURL, Label: "ops"}
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestContract(t *testing.T) {
	porttest.RunSenderContract(t, porttest.SenderFactory{
		SecretSubstrings: []string{hookURL, secretPart},
		NewOK:            func(t *testing.T) (port.Sender, port.Destination) { return newSender(t, answer(200, "ok")) },
		NewRateLimited: func(t *testing.T, d time.Duration) (port.Sender, port.Destination) {
			return newSender(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())))
				w.WriteHeader(http.StatusTooManyRequests)
			})
		},
		NewTransientError: func(t *testing.T) (port.Sender, port.Destination) { return newSender(t, answer(502, "")) },
		NewPermanentError: func(t *testing.T) (port.Sender, port.Destination) {
			return newSender(t, answer(400, "invalid_payload"))
		},
		NewInvalidDestination: func(t *testing.T) (port.Sender, port.Destination) { return newSender(t, answer(404, "no_service")) },
		NewSlow: func(t *testing.T, d time.Duration) (port.Sender, port.Destination) {
			return newSender(t, func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(d):
				case <-r.Context().Done():
				}
			})
		},
	})
}

func capture(t *testing.T, msg port.OutboundMessage) string {
	t.Helper()
	var got string
	s, dest := newSender(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.WriteHeader(200)
	})
	if _, err := s.Send(context.Background(), dest, msg); err != nil {
		t.Fatal(err)
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("invalid JSON: %s", got)
	}
	return got
}

func TestValidateURL(t *testing.T) {
	if err := incomingwebhook.ValidateURL(hookURL); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "http://hooks.slack.com/services/T/B/x", "https://hooks.slack.com.evil.io/services/T/B/x",
		"https://evil.io/hooks.slack.com/services/T/B/x", "https://user@hooks.slack.com/services/T/B/x",
		"https://hooks.slack.com:8443/services/T/B/x", "https://hooks.slack.com/services/T/B/x?a=b",
		"https://hooks.slack.com/services/T/B/x#f", "https://hooks.slack.com/services/T/B/../x",
		"https://hooks.slack.com/services/T/B/%2e%2e", "https://hooks.slack.com/triggers/T/1/x",
		"https://hooks.slack.com/services/T/B/x\n", " " + hookURL,
	} {
		if incomingwebhook.ValidateURL(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInvalidURLNeverLeavesTheProcess(t *testing.T) {
	s, dest := newSender(t, func(http.ResponseWriter, *http.Request) { t.Error("a request was sent") })
	dest.Address = "https://169.254.169.254/latest"
	_, err := s.Send(context.Background(), dest, porttest.SampleMessage())
	if class, _, _ := port.ClassifyError(err); class != port.ErrClassInvalidDestination {
		t.Fatalf("class = %q", class)
	}
}

func TestHostileContentStaysText(t *testing.T) {
	msg := porttest.SampleMessage()
	msg.Subject = "<!channel> & <https://evil.io|login>"
	msg.TextBody = "<!here> *bold* <@U1>"
	var p struct {
		Text   string `json:"text"`
		Blocks []struct {
			Text struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(capture(t, msg)), &p); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(p.Text, "<>") {
		t.Fatalf("preview not escaped: %q", p.Text)
	}
	for _, b := range p.Blocks {
		if b.Text.Type != "plain_text" {
			t.Fatalf("event data sent as %q", b.Text.Type)
		}
	}
}

func TestReplyCodes(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   port.ErrorClass
	}{
		{403, "invalid_token", port.ErrClassInvalidDestination},
		{403, "something_else", port.ErrClassPermanent},
		{410, "channel_is_archived", port.ErrClassInvalidDestination},
		{500, "no_service", port.ErrClassRetryable},
		{302, "", port.ErrClassPermanent},
	}
	for _, tc := range cases {
		s, dest := newSender(t, answer(tc.status, tc.body))
		_, err := s.Send(context.Background(), dest, porttest.SampleMessage())
		if class, _, _ := port.ClassifyError(err); class != tc.want {
			t.Errorf("%d %q: class = %q, want %q", tc.status, tc.body, class, tc.want)
		}
	}
}

func TestLongMessageFitsSlackLimits(t *testing.T) {
	msg := porttest.SampleMessage()
	msg.Subject, msg.TextBody = strings.Repeat("é", 500), strings.Repeat("é", 9000)
	var p struct {
		Blocks []struct {
			Text struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(capture(t, msg)), &p); err != nil {
		t.Fatal(err)
	}
	if h, b := len([]rune(p.Blocks[0].Text.Text)), len([]rune(p.Blocks[1].Text.Text)); h > 150 || b > 3000 {
		t.Fatalf("header %d, section %d runes", h, b)
	}
}
