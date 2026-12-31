package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/platform/redaction"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

func TestParseSafeJSONPath(t *testing.T) {
	t.Parallel()

	valid := []struct {
		expr string
		want int
	}{
		{"$", 0},
		{"$.items[*]", 2},
		{"$.data.rows[0].value", 4},
		{"$.metrics[12].cpu_pct", 3},
	}
	for _, tc := range valid {
		p, err := ParseSafeJSONPath(tc.expr)
		if err != nil {
			t.Fatalf("ParseSafeJSONPath(%q) unexpected error: %v", tc.expr, err)
		}
		if len(p.segments) != tc.want {
			t.Fatalf("ParseSafeJSONPath(%q) segments=%d want %d", tc.expr, len(p.segments), tc.want)
		}
	}

	invalid := []string{
		"",
		"items[*]",
		"$..password",
		"$.items[?(@.price > 10)]",
		"$.items[0:5]",
		"$.items.*",
		"$.a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q", // depth 17 > 16
		"$.items[-1]",
		"$.items[",
		"$.bad key",
	}
	for _, expr := range invalid {
		if _, err := ParseSafeJSONPath(expr); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ParseSafeJSONPath(%q) err=%v want ErrInvalidInput", expr, err)
		}
	}

	// Extraction verification.
	var doc any
	_ = json.Unmarshal([]byte(`{"data":{"items":[{"id":"1","val":42},{"id":"2","val":99}]}}`), &doc)
	p, err := ParseSafeJSONPath("$.data.items[*]")
	if err != nil {
		t.Fatal(err)
	}
	got := p.Extract(doc)
	if len(got) != 2 {
		t.Fatalf("Extract returned %d items, want 2", len(got))
	}
	idPath, _ := ParseSafeJSONPath("$.id")
	if idPath.ExtractOne(got[1]) != "2" {
		t.Fatalf("ExtractOne got %v want 2", idPath.ExtractOne(got[1]))
	}
}

func TestValidateHTTPHeader(t *testing.T) {
	t.Parallel()

	allowed := [][2]string{
		{"Accept", "application/json"},
		{"Authorization", "Bearer tok_123"},
		{"X-API-Key", "k_abc"},
		{"X-Tenant-Hint", "prod"},
	}
	for _, h := range allowed {
		if err := ValidateHTTPHeader(h[0], h[1]); err != nil {
			t.Fatalf("ValidateHTTPHeader(%q) unexpected err: %v", h[0], err)
		}
	}

	denied := [][2]string{
		{"Host", "evil.local"},
		{"Cookie", "sid=abc"},
		{"X-Forwarded-For", "127.0.0.1"},
		{"X-Forwarded-Host", "internal"},
		{"Metadata-Flavor", "Google"},
		{"X-aws-ec2-metadata-token", "abc"},
		{"X-Google-Metadata-Request", "True"},
		{"Content-Type", "application/json"}, // not in allowlist
		{"X-Bad\r\nInjected", "1"},
		{"X-Ok", "val\r\nEvil: 1"},
	}
	for _, h := range denied {
		if err := ValidateHTTPHeader(h[0], h[1]); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateHTTPHeader(%q, %q) err=%v want ErrInvalidInput", h[0], h[1], err)
		}
	}
}

func TestValidateHTTPGetJSONConfig(t *testing.T) {
	t.Parallel()

	base := HTTPGetJSONConfig{
		URL:         "https://api.example.com/v1/events",
		ItemsPath:   "$.items[*]",
		CursorField: "$.id",
		Mapping:     map[string]string{"title": "$.msg"},
	}
	if err := ValidateHTTPGetJSONConfig(base, true, true); err != nil {
		t.Fatalf("valid config failed: %v", err)
	}

	// HTTP forbidden when credentials are present.
	httpWithCreds := base
	httpWithCreds.URL = "http://api.example.com/v1/events"
	if err := ValidateHTTPGetJSONConfig(httpWithCreds, true, false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error for http with creds, got %v", err)
	}

	// Redirects forbidden when credentials are present (ADR-012 §3.3).
	redirWithCreds := base
	redirWithCreds.AllowRedirects = true
	if err := ValidateHTTPGetJSONConfig(redirWithCreds, true, true); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error for redirects with creds, got %v", err)
	}

	// Every member reads the configuration: secrets go in the credentials.
	for _, h := range []string{"Authorization", "authorization ", "X-API-Key", "X-Auth-Token"} {
		c := base
		c.Headers = map[string]string{h: "tok"}
		if err := ValidateHTTPGetJSONConfig(c, false, true); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("secret in header %q: %v", h, err)
		}
	}
	plain := base
	plain.Headers = map[string]string{"X-Tenant-Hint": "prod"}
	plain.URL += "?page_size=100"
	if err := ValidateHTTPGetJSONConfig(plain, false, true); err != nil {
		t.Errorf("header and parameter without secrets: %v", err)
	}
	inURL := base
	inURL.URL += "?api_key=tok"
	if err := ValidateHTTPGetJSONConfig(inURL, false, true); !errors.Is(err, ErrInvalidInput) || strings.Contains(err.Error(), "tok") {
		t.Errorf("secret in the url: %v", err)
	}
	s := &Service{}
	for kind, raw := range map[string]string{
		KindHTTPGetJSON: `{"url":"https://api.example.com","cursor_field":"$.id","mapping":{"title":"$.t"},"token":"x"}`,
		KindDBReadOnly:  `{"engine":"postgres","host":"db.example.com","port":5432,"database":"d","username":"u","schema":"s","view":"v","columns":["a"],"cursor_column":"a","tiebreaker_column":"a","password":"x"}`,
	} {
		if err := s.validateKindConfig(kind, []byte(raw), false); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s with a secret in an unknown field: %v", kind, err)
		}
	}

	// Userinfo in URL forbidden.
	userInfo := base
	userInfo.URL = "https://user:pass@api.example.com/v1/events"
	if err := ValidateHTTPGetJSONConfig(userInfo, false, true); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error for userinfo in url, got %v", err)
	}
}

func TestValidatePGIdentifierAndBuildSafeReadOnlyQuery(t *testing.T) {
	t.Parallel()

	hostile := []string{
		"",
		`users"; DROP TABLE collectors; --`,
		"a;b",
		"col--comment",
		"col/*x*/",
		"has space",
		"1starts_with_digit",
		"ação_unicode",
		strings.Repeat("a", 64),
	}
	for _, id := range hostile {
		if err := ValidatePGIdentifier(id); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidatePGIdentifier(%q) err=%v want ErrInvalidInput", id, err)
		}
	}

	cfg := DBReadOnlyConfig{
		Engine:           "postgres",
		Host:             "db.customer.example.com",
		Port:             5432,
		Database:         "analytics",
		Username:         "vigia_ro",
		Schema:           "vigia_views",
		View:             "v_orders",
		Columns:          []string{"order_status", "amount"},
		CursorColumn:     "updated_at",
		TiebreakerColumn: "id",
		Limit:            100,
	}

	qNoCur, cols, err := BuildSafeReadOnlyQuery(cfg, queryTypes{"timestamptz", "bigint"}, readFromStart)
	if err != nil {
		t.Fatalf("BuildSafeReadOnlyQuery(false) err: %v", err)
	}
	wantNoCur := `SELECT "order_status", "amount", "updated_at", "id" FROM "vigia_views"."v_orders" WHERE "updated_at" IS NOT NULL AND "id" IS NOT NULL AND "updated_at" <= now() + interval '24 hours' ORDER BY "updated_at" ASC, "id" ASC LIMIT $1`
	if qNoCur != wantNoCur {
		t.Fatalf("got SQL:\n%s\nwant:\n%s", qNoCur, wantNoCur)
	}
	if len(cols) != 4 {
		t.Fatalf("expected 4 columns, got %v", cols)
	}

	qWithCur, _, err := BuildSafeReadOnlyQuery(cfg, queryTypes{"timestamptz", "bigint"}, readAfter)
	if err != nil {
		t.Fatalf("BuildSafeReadOnlyQuery(true) err: %v", err)
	}
	wantWithCur := `SELECT "order_status", "amount", "updated_at", "id" FROM "vigia_views"."v_orders" WHERE "updated_at" IS NOT NULL AND "id" IS NOT NULL AND ("updated_at", "id") > ($1::text::timestamptz, $2::text::bigint) AND "updated_at" <= now() + interval '24 hours' ORDER BY "updated_at" ASC, "id" ASC LIMIT $3`
	if qWithCur != wantWithCur {
		t.Fatalf("got SQL:\n%s\nwant:\n%s", qWithCur, wantWithCur)
	}

	// Non-postgres engine rejected in V1 (ADR-012 §3.4).
	mysqlCfg := cfg
	mysqlCfg.Engine = "mysql"
	if err := ValidateDBReadOnlyConfig(mysqlCfg); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected mysql rejected in V1, got %v", err)
	}
	// Privileged port < 1024 rejected.
	lowPortCfg := cfg
	lowPortCfg.Port = 80
	if err := ValidateDBReadOnlyConfig(lowPortCfg); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected port 80 rejected, got %v", err)
	}
}

func TestDeterministicEventIDAndTargetChangeDetection(t *testing.T) {
	t.Parallel()

	id1 := DeterministicEventID("col-1", "src", "2026-12-30T10:00:00Z", "42")
	id2 := DeterministicEventID("col-1", "src", "2026-12-30T10:00:00Z", "42")
	id3 := DeterministicEventID("col-1", "src", "2026-12-30T10:00:00Z", "43")
	if id1 != id2 {
		t.Fatalf("DeterministicEventID not stable: %q != %q", id1, id2)
	}
	if id1 == id3 {
		t.Fatalf("DeterministicEventID collided on different tiebreakers")
	}

	oldHTTP := []byte(`{"url":"https://a.example.com:8443/v1/x","mapping":{"t":"$.t"}}`)
	sameHostHTTP := []byte(`{"url":"https://a.example.com:8443/v2/y","mapping":{"t":"$.t"}}`)
	newHostHTTP := []byte(`{"url":"https://evil.example.com:8443/v1/x","mapping":{"t":"$.t"}}`)
	newPortHTTP := []byte(`{"url":"https://a.example.com:9443/v1/x","mapping":{"t":"$.t"}}`)
	if targetHostOrPortChanged(KindHTTPGetJSON, oldHTTP, sameHostHTTP) {
		t.Fatal("same host/port reported changed")
	}
	if !targetHostOrPortChanged(KindHTTPGetJSON, oldHTTP, newHostHTTP) {
		t.Fatal("changed host not detected")
	}
	if !targetHostOrPortChanged(KindHTTPGetJSON, oldHTTP, newPortHTTP) {
		t.Fatal("changed port not detected")
	}

	oldDB := []byte(`{"host":"db1.example.com","port":5432}`)
	newDB := []byte(`{"host":"db2.example.com","port":5432}`)
	if !targetHostOrPortChanged(KindDBReadOnly, oldDB, newDB) {
		t.Fatal("changed db host not detected")
	}
}

func TestPullHTTPGetJSON_SSRFRedactionLimitsAndOverlap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Production SSRF client MUST block loopback & metadata addresses.
	prodClient, err := ssrf.NewClient(ssrf.Options{
		Timeout:          5 * time.Second,
		MaxResponseBytes: MaxHTTPResponseBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, blockedURL := range []string{
		"http://127.0.0.1/events",
		"http://169.254.169.254/latest/meta-data/",
	} {
		_, code, pErr := PullHTTPGetJSON(ctx, prodClient, "col-ssrf", HTTPGetJSONConfig{
			URL:     blockedURL,
			Mapping: map[string]string{"title": "$.t"},
		}, nil, "", "")
		if pErr == nil || code != "BLOCKED_ADDRESS" {
			t.Fatalf("url=%q expected BLOCKED_ADDRESS, got code=%q err=%v", blockedURL, code, pErr)
		}
	}

	// 2. Local httptest server via NewClientForTests: redaction, overlap, >5 MiB, depth >16.
	var seenSince string
	var seenAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			seenSince = r.URL.Query().Get("since")
			seenAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"items": [
					{
						"id": "e1",
						"ts": "2026-12-30T12:00:00Z",
						"title": "Failed connect postgres://admin:hunter2@db.internal:5432/prod",
						"password": "plain-secret-value"
					}
				]
			}`))
		case "/huge":
			w.Header().Set("Content-Type", "application/json")
			// > 5 MiB body
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("A", int(MaxHTTPResponseBytes)+1024) + `"}`))
		case "/many":
			_, _ = w.Write([]byte("[" + strings.Repeat("0,", int(MaxHTTPResponseBytes)/2-8) + "0]"))
		case "/deep":
			w.Header().Set("Content-Type", "application/json")
			// Depth 20 > 16
			_, _ = w.Write([]byte(strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20)))
		}
	}))
	defer ts.Close()

	tsURL, _ := url.Parse(ts.URL)
	tsPort, _ := strconv.Atoi(tsURL.Port())
	testClient, err := ssrf.NewClientForTests(ssrf.Options{
		Timeout:          5 * time.Second,
		MaxResponseBytes: MaxHTTPResponseBytes,
		AllowedPorts:     map[uint16]struct{}{uint16(tsPort): {}},
	}, ssrf.TestOptions{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}

	// 2a. Normal pull with temporal overlap & redaction.
	res, code, err := PullHTTPGetJSON(ctx, testClient, "col-1", HTTPGetJSONConfig{
		URL:              ts.URL + "/events",
		ItemsPath:        "$.items[*]",
		CursorField:      "$.ts",
		TiebreakerField:  "$.id",
		CursorIsTemporal: true,
		CursorQueryParam: "since",
		Mapping: map[string]string{
			"title":    "$.title",
			"password": "$.password",
		},
	}, &CredentialsPayload{AuthHeader: "Bearer super-secret-token"}, "2026-12-30T12:00:00Z", "e0")
	if err != nil || code != "" {
		t.Fatalf("PullHTTPGetJSON err=%v code=%q", err, code)
	}
	if seenSince != "2026-12-30T11:59:00Z" {
		t.Fatalf("expected 60s temporal overlap since=2026-12-30T11:59:00Z, got %q", seenSince)
	}
	if seenAuth != "Bearer super-secret-token" {
		t.Fatalf("expected Authorization header forwarded, got %q", seenAuth)
	}
	if len(res.Items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(res.Items))
	}
	titleStr, _ := res.Items[0]["title"].(string)
	if strings.Contains(titleStr, "hunter2") {
		t.Fatalf("credential leaked into pulled item title: %q", titleStr)
	}
	if res.Items[0]["password"] != redaction.FilteredValue {
		t.Fatalf("sensitive key password not redacted: %v", res.Items[0]["password"])
	}
	if res.NextCursor != "2026-12-30T12:00:00Z" || res.NextTiebreaker != "e1" {
		t.Fatalf("unexpected cursor advance: %q / %q", res.NextCursor, res.NextTiebreaker)
	}

	// 2b. >5 MiB -> TOO_LARGE.
	_, code, err = PullHTTPGetJSON(ctx, testClient, "col-1", HTTPGetJSONConfig{
		URL:     ts.URL + "/huge",
		Mapping: map[string]string{"title": "$.data"},
	}, nil, "", "")
	if err == nil || code != "TOO_LARGE" {
		t.Fatalf("expected TOO_LARGE for >5 MiB response, got code=%q err=%v", code, err)
	}

	// A small body with millions of values would fill the memory of the fetcher.
	_, code, err = PullHTTPGetJSON(ctx, testClient, "col-1", HTTPGetJSONConfig{URL: ts.URL + "/many", Mapping: map[string]string{"title": "$.a"}}, nil, "", "")
	if err == nil || code != "TOO_LARGE" {
		t.Fatalf("millions of values: code=%q err=%v", code, err)
	}

	// 2c. Depth >16 -> JSON_INVALID.
	_, code, err = PullHTTPGetJSON(ctx, testClient, "col-1", HTTPGetJSONConfig{
		URL:     ts.URL + "/deep",
		Mapping: map[string]string{"title": "$.a"},
	}, nil, "", "")
	if err == nil || code != "JSON_INVALID" {
		t.Fatalf("expected JSON_INVALID for deep JSON, got code=%q err=%v", code, err)
	}
}
