package monitors

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

func TestStateMachine(t *testing.T) {
	// Each case feeds checks (+ ok, - failed) to a monitor that needs 3
	// failures to go down and 2 successes to recover.
	cases := map[string]struct {
		start, checks, end string
		downs, recoveries  int
	}{
		"new monitor that works":                {StatePending, "+", StateUp, 0, 0},
		"new monitor that never worked":         {StatePending, "---", StateDown, 1, 0},
		"two failures are not downtime":         {StateUp, "--+", StateUp, 0, 0},
		"failures must be in a row":             {StateUp, "--+--+--", StateUp, 0, 0},
		"goes down once":                        {StateUp, "------", StateDown, 1, 0},
		"one success is not recovery":           {StateDown, "+-+-+-", StateDown, 0, 0},
		"recovers once":                         {StateDown, "++++", StateUp, 0, 1},
		"down, recovered and down again":        {StateUp, "---++---", StateDown, 2, 1},
		"a success while down restarts nothing": {StateUp, "---+---", StateDown, 1, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s, downs, recoveries := monitorState{name: tc.start}, 0, 0
			for _, c := range tc.checks {
				var change transition
				s, change = s.next(c == '+', 3, 2)
				switch change {
				case wentDown:
					downs++
				case recovered:
					recoveries++
				case noTransition:
				}
			}
			if s.name != tc.end || downs != tc.downs || recoveries != tc.recoveries {
				t.Fatalf("got %s, %d downs, %d recoveries; want %s, %d, %d", s.name, downs, recoveries, tc.end, tc.downs, tc.recoveries)
			}
		})
	}
}

func testProber(t *testing.T) *Prober {
	t.Helper()
	local := ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true}
	direct, err := ssrf.NewClientForTests(ssrf.Options{MaxResponseBytes: maxProbeBody}, local)
	if err != nil {
		t.Fatal(err)
	}
	following, err := ssrf.NewClientForTests(ssrf.Options{MaxResponseBytes: maxProbeBody, AllowRedirects: true}, local)
	if err != nil {
		t.Fatal(err)
	}
	return &Prober{direct: direct, following: following, pause: time.Millisecond}
}

func TestProbe(t *testing.T) {
	var flaky, seen atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != userAgent {
			t.Errorf("User-Agent = %q", r.UserAgent())
		}
		_, _ = w.Write([]byte("status: healthy"))
	})
	mux.HandleFunc("/500", func(w http.ResponseWriter, _ *http.Request) { seen.Add(1); w.WriteHeader(500) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	mux.HandleFunc("/huge", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxProbeBody+1)))
	})
	mux.HandleFunc("/flaky", func(w http.ResponseWriter, _ *http.Request) {
		if flaky.Add(1) < 3 {
			w.WriteHeader(503)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cases := map[string]struct {
		target   Target
		up       bool
		status   int
		code     string
		attempts int
	}{
		"any 2xx by default":     {Target{URL: "/ok"}, true, 200, "", 1},
		"HEAD":                   {Target{URL: "/ok", Method: "HEAD"}, true, 200, "", 1},
		"content found":          {Target{URL: "/ok", ExpectedContent: "healthy"}, true, 200, "", 1},
		"content missing":        {Target{URL: "/ok", ExpectedContent: "sick"}, false, 200, CodeContentMismatch, 1},
		"answer too large":       {Target{URL: "/huge", ExpectedContent: "y"}, false, 200, ssrf.CodeTooLarge, 1},
		"unexpected status":      {Target{URL: "/500", Retries: 2}, false, 500, CodeUnexpectedStatus, 3},
		"expected 500":           {Target{URL: "/500", ExpectedStatuses: []int32{500}}, true, 500, "", 1},
		"redirect not followed":  {Target{URL: "/moved"}, false, 302, CodeUnexpectedStatus, 1},
		"redirect expected":      {Target{URL: "/moved", ExpectedStatuses: []int32{302}}, true, 302, "", 1},
		"redirect followed":      {Target{URL: "/moved", FollowRedirects: true}, true, 200, "", 1},
		"timeout":                {Target{URL: "/slow", Timeout: 50 * time.Millisecond}, false, 0, ssrf.CodeTimeout, 1},
		"works on the third try": {Target{URL: "/flaky", Retries: 3}, true, 200, "", 3},
	}
	p := testProber(t)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.target.URL = srv.URL + tc.target.URL
			if tc.target.Method == "" {
				tc.target.Method = "GET"
			}
			if tc.target.Timeout == 0 {
				tc.target.Timeout = 5 * time.Second
			}
			out, err := p.Check(context.Background(), tc.target)
			if err != nil {
				t.Fatal(err)
			}
			if out.Up != tc.up || out.HTTPStatus != tc.status || out.ErrorCode != tc.code || out.Attempts != tc.attempts {
				t.Fatalf("got %+v", out)
			}
		})
	}

	t.Run("our own shutdown is not a failed check", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := p.Check(ctx, Target{URL: srv.URL + "/ok", Method: "GET", Timeout: time.Second}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// The production prober must refuse internal addresses, once and at once, also
// when they are reached through a redirect.
func TestProductionProberIsBlockedFromInternalAddresses(t *testing.T) {
	hit := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer srv.Close()
	p, err := NewProber()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{srv.URL, "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://[::1]/"} {
		out, err := p.Check(context.Background(), Target{URL: u, Method: "GET", Timeout: 2 * time.Second, FollowRedirects: true})
		if err != nil || out.Up || out.HTTPStatus != 0 || !strings.HasPrefix(out.ErrorCode, "BLOCKED_") {
			t.Errorf("%s: got %+v, err %v; want blocked", u, out, err)
		}
	}
	if hit.Load() {
		t.Fatal("the internal server received a request")
	}
}

func TestSettingsValidate(t *testing.T) {
	ok := DefaultSettings()
	ok.Name, ok.URL = "Site", "https://example.com/health"
	if err := ok.validate(); err != nil {
		t.Fatalf("defaults refused: %v", err)
	}
	for name, change := range map[string]func(*Settings){
		"no name":              func(s *Settings) { s.Name = "  " },
		"ftp":                  func(s *Settings) { s.URL = "ftp://example.com" },
		"password in url":      func(s *Settings) { s.URL = "https://user:pass@example.com" },
		"internal address":     func(s *Settings) { s.URL = "http://127.0.0.1/" },
		"database port":        func(s *Settings) { s.URL = "http://example.com:5432/" },
		"POST":                 func(s *Settings) { s.Method = "POST" },
		"too often":            func(s *Settings) { s.IntervalSeconds = 59 },
		"check over a minute":  func(s *Settings) { s.TimeoutMS, s.Retries = 30_000, 1 },
		"status 700":           func(s *Settings) { s.ExpectedStatuses = []int32{700} },
		"content with HEAD":    func(s *Settings) { s.Method, s.ExpectedContent = "HEAD", "ok" },
		"no failure threshold": func(s *Settings) { s.FailureThreshold = 0 },
		"unknown severity":     func(s *Settings) { s.Severity = "info" },
	} {
		s := ok
		change(&s)
		if err := s.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
}
