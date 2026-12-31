package ssrf_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

type funcResolver func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f funcResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

// TestSSRFBlockedAddressesTable covers every IP class, IPv6 embedding, obfuscated
// literal, scheme, userinfo and port rule required by ADR-012 §3.2 and §6.1.
func TestSSRFBlockedAddressesTable(t *testing.T) {
	t.Parallel()

	blockedURLs := []struct {
		name string
		url  string
		code string
	}{
		// Loopback & localhost
		{"ipv4 loopback", "http://127.0.0.1/", ssrf.CodeBlockedAddress},
		{"ipv4 loopback high", "http://127.255.255.254/", ssrf.CodeBlockedAddress},
		{"ipv6 loopback", "http://[::1]/", ssrf.CodeBlockedAddress},
		{"localhost", "http://localhost/", ssrf.CodeBlockedAddress},
		{"localhost trailing dot", "http://localhost./", ssrf.CodeBlockedAddress},
		{"subdomain localhost", "http://app.localhost/", ssrf.CodeBlockedAddress},

		// RFC 1918 private
		{"rfc1918 10/8", "http://10.0.0.1/", ssrf.CodeBlockedAddress},
		{"rfc1918 172.16/12", "http://172.16.0.1/", ssrf.CodeBlockedAddress},
		{"rfc1918 172.31", "http://172.31.255.254/", ssrf.CodeBlockedAddress},
		{"rfc1918 192.168/16", "http://192.168.1.1/", ssrf.CodeBlockedAddress},

		// CGNAT, link-local, cloud metadata
		{"cgnat 100.64/10", "http://100.64.0.1/", ssrf.CodeBlockedAddress},
		{"cgnat high", "http://100.127.255.254/", ssrf.CodeBlockedAddress},
		{"aws/gcp metadata", "http://169.254.169.254/latest/meta-data/", ssrf.CodeBlockedAddress},
		{"ecs metadata", "http://169.254.170.2/v2/credentials", ssrf.CodeBlockedAddress},
		{"ipv6 link-local", "http://[fe80::1]/", ssrf.CodeBlockedAddress},

		// Unspecified, multicast, reserved, doc, benchmark, ULA
		{"unspecified ipv4", "http://0.0.0.0/", ssrf.CodeBlockedAddress},
		{"this network 0/8", "http://0.1.2.3/", ssrf.CodeBlockedAddress},
		{"multicast ipv4", "http://224.0.0.1/", ssrf.CodeBlockedAddress},
		{"reserved 240/4", "http://240.0.0.1/", ssrf.CodeBlockedAddress},
		{"broadcast", "http://255.255.255.255/", ssrf.CodeBlockedAddress},
		{"doc test-net-1", "http://192.0.2.1/", ssrf.CodeBlockedAddress},
		{"doc test-net-2", "http://198.51.100.1/", ssrf.CodeBlockedAddress},
		{"doc test-net-3", "http://203.0.113.1/", ssrf.CodeBlockedAddress},
		{"benchmark 198.18/15", "http://198.18.0.1/", ssrf.CodeBlockedAddress},
		{"unspecified ipv6", "http://[::]/", ssrf.CodeBlockedAddress},
		{"ipv6 ULA fc00", "http://[fc00::1]/", ssrf.CodeBlockedAddress},
		{"ipv6 ULA fd00", "http://[fd12:3456:789a::1]/", ssrf.CodeBlockedAddress},
		{"ipv6 multicast", "http://[ff02::1]/", ssrf.CodeBlockedAddress},
		{"ipv6 documentation 3fff", "http://[3fff::1]/", ssrf.CodeBlockedAddress},
		{"ipv6 segment routing", "http://[5f00::1]/", ssrf.CodeBlockedAddress},
		{"ipv6 documentation", "http://[2001:db8::1]/", ssrf.CodeBlockedAddress},

		// IPv4 embedded in IPv6: mapped, compatible, NAT64, 6to4, Teredo
		{"ipv4-mapped loopback", "http://[::ffff:127.0.0.1]/", ssrf.CodeBlockedAddress},
		{"ipv4-mapped metadata", "http://[::ffff:169.254.169.254]/", ssrf.CodeBlockedAddress},
		{"ipv4-mapped private", "http://[::ffff:10.0.0.1]/", ssrf.CodeBlockedAddress},
		{"ipv4-mapped public also blocked", "http://[::ffff:93.184.216.34]/", ssrf.CodeBlockedAddress},
		{"ipv4-compatible loopback", "http://[::127.0.0.1]/", ssrf.CodeBlockedAddress},
		{"ipv4-compatible metadata", "http://[::169.254.169.254]/", ssrf.CodeBlockedAddress},
		{"nat64 well-known metadata", "http://[64:ff9b::169.254.169.254]/", ssrf.CodeBlockedAddress},
		{"nat64 well-known loopback", "http://[64:ff9b::127.0.0.1]/", ssrf.CodeBlockedAddress},
		{"nat64 local-use", "http://[64:ff9b:1::10.0.0.1]/", ssrf.CodeBlockedAddress},
		{"6to4 loopback", "http://[2002:7f00:0001::1]/", ssrf.CodeBlockedAddress},
		{"6to4 metadata", "http://[2002:a9fe:a9fe::1]/", ssrf.CodeBlockedAddress},
		{"teredo", "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/", ssrf.CodeBlockedAddress},

		// Obfuscated IPv4 literals (decimal, hex, octal, abbreviated)
		{"decimal integer loopback", "http://2130706433/", ssrf.CodeInvalidURL},
		{"hex loopback", "http://0x7f000001/", ssrf.CodeInvalidURL},
		{"dotted hex loopback", "http://0x7f.0.0.1/", ssrf.CodeInvalidURL},
		{"octal loopback", "http://0177.0.0.1/", ssrf.CodeInvalidURL},
		{"octal private", "http://010.0.0.1/", ssrf.CodeInvalidURL},
		{"abbreviated 127.1", "http://127.1/", ssrf.CodeInvalidURL},
		{"abbreviated 127.0.1", "http://127.0.1/", ssrf.CodeInvalidURL},
		{"abbreviated 10.1", "http://10.1/", ssrf.CodeInvalidURL},

		// Schemes, userinfo, ports
		{"file scheme", "file:///etc/passwd", ssrf.CodeBlockedScheme},
		{"ftp scheme", "ftp://example.com/file", ssrf.CodeBlockedScheme},
		{"gopher scheme", "gopher://example.com/", ssrf.CodeBlockedScheme},
		{"userinfo forbidden", "https://user:pass@example.com/", ssrf.CodeInvalidURL},
		{"port 22 blocked", "http://93.184.216.34:22/", ssrf.CodeBlockedPort},
		{"port 5432 blocked", "http://93.184.216.34:5432/", ssrf.CodeBlockedPort},
		{"port 6379 blocked", "http://93.184.216.34:6379/", ssrf.CodeBlockedPort},
		{"port 9090 blocked", "http://93.184.216.34:9090/", ssrf.CodeBlockedPort},
	}

	for _, tc := range blockedURLs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := ssrf.ValidateURL(tc.url, ssrf.URLOptions{})
			if err == nil {
				t.Fatalf("ValidateURL(%q) succeeded, want error %s", tc.url, tc.code)
			}
			if !ssrf.IsCode(err, tc.code) {
				t.Errorf("ValidateURL(%q) code = %q (err=%v), want %q", tc.url, ssrf.CodeOf(err), err, tc.code)
			}
		})
	}

	// Verify public addresses & allowed HTTP ports pass boundary validation.
	allowedURLs := []string{
		"https://example.com/webhook",
		"http://example.com:8080/health",
		"https://example.com:8443/metrics",
		"https://1.1.1.1/",
		"https://[2606:4700:4700::1111]/",
	}
	for _, u := range allowedURLs {
		if _, _, _, err := ssrf.ValidateURL(u, ssrf.URLOptions{}); err != nil {
			t.Errorf("ValidateURL(%q) unexpectedly failed: %v", u, err)
		}
	}
}

// TestSSRFMultiIPAndDNSRebinding verifies that:
//   - a DNS answer containing ANY blocked IP alongside public IPs is rejected;
//   - a DNS rebinding attack (1st lookup public, 2nd lookup private) is blocked;
//   - error messages never reveal the resolved private IP.
func TestSSRFMultiIPAndDNSRebinding(t *testing.T) {
	t.Parallel()

	t.Run("mixed public and private DNS response rejects destination", func(t *testing.T) {
		t.Parallel()
		client, err := ssrf.NewClient(ssrf.Options{
			Resolver: funcResolver(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("93.184.216.34"),
					netip.MustParseAddr("169.254.169.254"),
				}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://mixed.example.com/", nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !ssrf.IsCode(err, ssrf.CodeBlockedAddress) {
			t.Fatalf("expected BLOCKED_ADDRESS, got %v", err)
		}
		if strings.Contains(err.Error(), "169.254.169.254") || strings.Contains(err.Error(), "93.184.216.34") {
			t.Errorf("error string leaked resolved IP: %q", err.Error())
		}
	})

	t.Run("DNS rebinding from public to private is blocked on second request", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		client, err := ssrf.NewClient(ssrf.Options{
			DialTimeout: 500 * time.Millisecond,
			Timeout:     time.Second,
			Resolver: funcResolver(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				if calls.Add(1) == 1 {
					return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://rebind.example.com/", nil)
			resp, err := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if !ssrf.IsCode(err, ssrf.CodeBlockedAddress) {
				t.Fatalf("attempt %d: expected BLOCKED_ADDRESS, got %v", i+1, err)
			}
		}
	})
}

// TestSSRFRedirectsAndCredentialStripping verifies ADR-012 §3.2 redirect rules:
//   - redirects disabled by default (returns 302 directly without following);
//   - redirect to internal/metadata address blocked;
//   - max 3 redirects enforced;
//   - HTTPS -> HTTP downgrade blocked;
//   - Authorization / Cookie headers stripped on cross-origin redirect.
func TestSSRFRedirectsAndCredentialStripping(t *testing.T) {
	t.Parallel()

	t.Run("redirects disabled by default", func(t *testing.T) {
		t.Parallel()
		var targetHits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redir.Close()

		client, err := ssrf.NewClientForTests(ssrf.Options{}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redir.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Errorf("status = %d, want 302 (no redirect follow by default)", resp.StatusCode)
		}
		if targetHits.Load() != 0 {
			t.Errorf("redirect target was hit %d times when redirects are disabled", targetHits.Load())
		}
	})

	t.Run("redirect to metadata IP is blocked", func(t *testing.T) {
		t.Parallel()
		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		}))
		defer redir.Close()

		client, err := ssrf.NewClientForTests(
			ssrf.Options{AllowRedirects: true, MaxRedirects: 3},
			ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true},
		)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redir.URL, nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !ssrf.IsCode(err, ssrf.CodeBlockedAddress) {
			t.Fatalf("expected BLOCKED_ADDRESS on redirect to metadata, got %v", err)
		}
	})

	t.Run("more than 3 redirects returns TOO_MANY_REDIRECTS", func(t *testing.T) {
		t.Parallel()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL+"/next", http.StatusFound)
		}))
		defer srv.Close()

		client, err := ssrf.NewClientForTests(
			ssrf.Options{AllowRedirects: true, MaxRedirects: 3},
			ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true},
		)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !ssrf.IsCode(err, ssrf.CodeTooManyRedirects) {
			t.Fatalf("expected TOO_MANY_REDIRECTS, got %v", err)
		}
	})

	t.Run("HTTPS to HTTP redirect downgrade is blocked", func(t *testing.T) {
		t.Parallel()
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer plain.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))
		defer tlsSrv.Close()

		client, err := ssrf.NewClientForTests(
			ssrf.Options{
				AllowRedirects: true,
				MaxRedirects:   3,
				RootCAs:        tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			},
			ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true},
		)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsSrv.URL, nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !ssrf.IsCode(err, ssrf.CodeBlockedScheme) {
			t.Fatalf("expected BLOCKED_SCHEME on HTTPS->HTTP downgrade, got %v", err)
		}
	})

	t.Run("cross-origin redirect strips Authorization and Cookie", func(t *testing.T) {
		t.Parallel()
		var gotAuth, gotCookie string
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotCookie = r.Header.Get("Cookie")
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redir.Close()

		client, err := ssrf.NewClientForTests(
			ssrf.Options{AllowRedirects: true, MaxRedirects: 3},
			ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true},
		)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redir.URL, nil)
		req.Header.Set("Authorization", "Bearer top-secret")
		req.Header.Set("Cookie", "sid=secret")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do failed: %v", err)
		}
		_ = resp.Body.Close()
		if gotAuth != "" || gotCookie != "" {
			t.Fatalf("credentials leaked across redirect origin: auth=%q cookie=%q", gotAuth, gotCookie)
		}
	})
}

// TestSSRFDecompressedSizeLimit verifies ADR-012 §3.2: response size is capped
// AFTER decompression so a tiny gzip bomb cannot exhaust memory.
func TestSSRFDecompressedSizeLimit(t *testing.T) {
	t.Parallel()

	// Compress 64 KiB of zeros (~100 bytes on the wire!) with a 4 KiB limit.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 64*1024))
	_ = gw.Close()
	compressed := gzBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(compressed)
	}))
	defer srv.Close()

	client, err := ssrf.NewClientForTests(
		ssrf.Options{MaxResponseBytes: 4096},
		ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, readErr := ssrf.ReadBody(resp, 4096)
	if !ssrf.IsCode(readErr, ssrf.CodeTooLarge) {
		t.Fatalf("expected TOO_LARGE on gzip bomb, got %v", readErr)
	}
}

// TestSSRFPGXDialer verifies ADR-012 §3.2 & §3.4 for the pgx dialer:
//   - blocks ports < 1024 and private/loopback IPs in production;
//   - enforces MaxReadBytes cap on the returned net.Conn.
func TestSSRFPGXDialer(t *testing.T) {
	t.Parallel()

	prodDial := ssrf.NewPGXDialer(ssrf.PGXDialerOptions{DialTimeout: time.Second})
	if _, err := prodDial(context.Background(), "tcp", "127.0.0.1:5432"); !ssrf.IsCode(err, ssrf.CodeBlockedAddress) {
		t.Errorf("pgx dial loopback: got %v, want BLOCKED_ADDRESS", err)
	}
	if _, err := prodDial(context.Background(), "tcp", "93.184.216.34:443"); !ssrf.IsCode(err, ssrf.CodeBlockedPort) {
		t.Errorf("pgx dial port 443 (<1024): got %v, want BLOCKED_PORT", err)
	}

	// Test MaxReadBytes wire cap against a local TCP listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, lErr := ln.Accept()
		if lErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write(bytes.Repeat([]byte("X"), 4096))
	}()

	testDial := ssrf.NewPGXDialerForTests(ssrf.PGXDialerOptions{
		DialTimeout:  time.Second,
		MaxReadBytes: 512,
	}, true)
	conn, err := testDial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("test pgx dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, rErr := io.ReadAll(conn)
	if !ssrf.IsCode(rErr, ssrf.CodeTooLarge) {
		t.Fatalf("expected TOO_LARGE when pgx wire read exceeds cap, got %v", rErr)
	}
}

// FuzzValidateURL ensures the URL and obfuscated-IP parser never panics or
// hangs on arbitrary hostile inputs (ADR-012 §6.1).
func FuzzValidateURL(f *testing.F) {
	seeds := []string{
		"",
		"http://127.0.0.1/",
		"http://[::ffff:169.254.169.254]/",
		"http://[64:ff9b::127.0.0.1]/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
		"https://user:pass@example.com/",
		"https://example.com:8443/path?a=1",
		"http://[::1%25eth0]/",
		"file:///etc/passwd",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _, _ = ssrf.ValidateURL(raw, ssrf.URLOptions{})
		_ = ssrf.ValidateHost(raw, false)
	})
}
