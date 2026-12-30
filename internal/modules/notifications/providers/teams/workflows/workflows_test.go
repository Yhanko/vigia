package workflows_test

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
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/teams/workflows"
)

const (
	secretPart = "FAKEcontractvalue"
	hookURL    = "https://prod-01.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=" + secretPart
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
	s, err := workflows.New(redirectDoer{target: target})
	if err != nil {
		t.Fatal(err)
	}
	return s, port.Destination{Channel: port.ChannelTeams, Address: hookURL, Label: "ops"}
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
		NewOK:            func(t *testing.T) (port.Sender, port.Destination) { return newSender(t, answer(202, "ok")) },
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
		NewInvalidDestination: func(t *testing.T) (port.Sender, port.Destination) { return newSender(t, answer(404, "")) },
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
		w.WriteHeader(202)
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
	if err := workflows.ValidateURL(hookURL); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", strings.Replace(hookURL, "https", "http", 1), strings.Replace(hookURL, ":443", ":8443", 1),
		"https://logic.azure.com/workflows/a?sig=x", "https://.logic.azure.com/workflows/a?sig=x",
		"https://x.logic.azure.com.evil.io/workflows/a?sig=x", "https://evil.io/x.logic.azure.com/workflows/a?sig=x",
		"https://evillogic.azure.com/workflows/a?sig=x", "https://u@x.logic.azure.com/workflows/a?sig=x",
		"https://x.logic.azure.com/workflows/a", "https://x.logic.azure.com/other?sig=x",
		"https://acme.webhook.office.com/webhookb2/a?sig=x", hookURL + "#f", hookURL + strings.Repeat("a", 3000),
	} {
		if workflows.ValidateURL(bad) == nil {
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
	msg.Subject = "[login](https://evil.io) <at>everyone</at>"
	msg.TextBody = "**bold** {{DATE(2026)}}\n![x](https://evil.io/p.png)"
	got := capture(t, msg)
	for _, bad := range []string{"](https", "<at>", "\"**bold", "{{"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q reached the card: %s", bad, got)
		}
	}
}

func TestCardStaysBelowTeamsLimit(t *testing.T) {
	msg := porttest.SampleMessage()
	msg.TextBody = strings.Repeat("*", 20000)
	if got := capture(t, msg); len(got) > 28*1024 {
		t.Fatalf("card has %d bytes", len(got))
	}
}
