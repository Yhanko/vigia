package redaction_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/platform/redaction"
)

func TestScrubStringPatterns(t *testing.T) {
	t.Parallel()

	// Build synthetic secrets at runtime (never literal keys in source).
	synKey := "vg_ing_" + hex.EncodeToString(bytes.Repeat([]byte{0xab}, 6)) + "_" + hex.EncodeToString(bytes.Repeat([]byte{0xcd}, 32))
	// Standard test Visa PAN (valid Luhn: 4111-1111-1111-1111).
	synCard := "4111" + "-1111" + "-1111" + "-1111"
	synBI := "001234567" + "LA042"
	synBearer := "Bearer " + hex.EncodeToString(bytes.Repeat([]byte{0x55}, 12))

	cases := []struct {
		name      string
		in        string
		forbidden string
		wantSame  bool
	}{
		{"credit card luhn", "charged " + synCard + " ok", synCard, false},
		{"non-luhn number preserved", "order 4111111111111112 ok", "", true},
		{"angolan BI", "user bi=" + synBI, synBI, false},
		{"vigia ingest key", "leak " + synKey, synKey, false},
		{"bearer token", "hdr " + synBearer, synBearer, false},
		{"url query secret", "https://api.example.ao/cb?token=supersecret123&page=2", "supersecret123", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redaction.ScrubString(tc.in)
			if tc.wantSame {
				if got != tc.in {
					t.Fatalf("ScrubString(%q) = %q, want unchanged", tc.in, got)
				}
				return
			}
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("ScrubString leaked sensitive value %q in %q", tc.forbidden, got)
			}
			if !strings.Contains(got, redaction.FilteredValue) && !strings.Contains(got, "%5BFiltered%5D") {
				t.Fatalf("expected %q marker in %q", redaction.FilteredValue, got)
			}
		})
	}
}

func TestScrubEventMapRemovesAllSensitiveFields(t *testing.T) {
	t.Parallel()

	synPass := "my-secret-pass-999"
	synCookie := "vigia_session=abc123xyz"
	synAuth := "Bearer " + hex.EncodeToString(bytes.Repeat([]byte{0x44}, 16))
	synBody := "raw-credit-card-body-payload"

	ev := map[string]any{
		"message": "failed for https://app.vigia.ao/reset?token=reset987&ok=1",
		"extra": map[string]any{
			"password":    synPass,
			"api_key":     "secret-api-key-val",
			"mysql_pwd":   "db-pwd-val",
			"private_key": "pem-data",
			"safe_field":  "hello",
		},
		"request": map[string]any{
			"url":          "https://app.vigia.ao/pay?access_token=tok123&item=5",
			"query_string": "api_key=k999&sort=asc",
			"data":         synBody,
			"cookies":      synCookie,
			"headers": map[string]any{
				"Authorization": synAuth,
				"Cookie":        synCookie,
				"User-Agent":    "Mozilla/5.0",
			},
		},
		"user": map[string]any{
			"id":         "u-42",
			"ip_address": "198.51.100.77",
		},
	}

	out := redaction.ScrubEventMap(ev, redaction.Options{
		AllowRequestBody: false,
		AllowUserIP:      false,
	})
	raw, _ := json.Marshal(out)
	s := string(raw)

	for _, forbidden := range []string{synPass, synCookie, synAuth, synBody, "secret-api-key-val", "db-pwd-val", "pem-data", "reset987", "tok123", "k999", "198.51.100.77"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("sensitive data %q survived ScrubEventMap: %s", forbidden, s)
		}
	}
	if !strings.Contains(s, "198.51.100.0/24") {
		t.Fatalf("expected truncated /24 IP prefix in %s", s)
	}
	if !strings.Contains(s, `"safe_field":"hello"`) {
		t.Fatalf("safe_field was unexpectedly altered: %s", s)
	}
}

// TestSharedRedactionCases_CTO85 verifies CTO #85 using the exact same case table
// as the Go SDK (CTO #83): DB connection URLs without query strings, free-text
// password=/passwd=/pwd=/token=/secret= assignments, relative ?token=... URLs,
// and word-boundary matching so benign keys (shipping_id, mapping, manifest,
// significant) are never over-redacted.
func TestSharedRedactionCases_CTO85(t *testing.T) {
	t.Parallel()

	textCases := []struct {
		name      string
		in        string
		forbidden []string
		preserved []string
	}{
		{
			name:      "postgres url without query string",
			in:        "dial tcp: postgres://vigia_app:s3cr3tDbPass@db.internal:5432/vigia failed",
			forbidden: []string{"s3cr3tDbPass"},
			preserved: []string{"db.internal:5432/vigia"},
		},
		{
			name:      "postgresql url with query string",
			in:        "connect postgresql://admin:pgAdminSecret9@10.0.0.5:5432/prod?sslmode=require",
			forbidden: []string{"pgAdminSecret9"},
			preserved: []string{"10.0.0.5:5432/prod", "sslmode=require"},
		},
		{
			name:      "redis url with password only",
			in:        "redis://:redisTopSecret77@redis:6379/0 timeout",
			forbidden: []string{"redisTopSecret77"},
			preserved: []string{"redis:6379/0"},
		},
		{
			name:      "mysql url without query string",
			in:        "mysql://root:mysqlRootPw42@127.0.0.1:3306/app",
			forbidden: []string{"mysqlRootPw42"},
			preserved: []string{"127.0.0.1:3306/app"},
		},
		{
			name:      "amqp url without query string",
			in:        "amqp://worker:rabbitPass88@broker:5672/",
			forbidden: []string{"rabbitPass88"},
			preserved: []string{"broker:5672"},
		},
		{
			name:      "free-text libpq password=",
			in:        "failed to connect: host=db port=5432 user=vigia password=superSecretDbPass99 sslmode=disable",
			forbidden: []string{"superSecretDbPass99"},
			preserved: []string{"host=db", "port=5432", "sslmode=disable"},
		},
		{
			name:      "free-text quoted passwd=",
			in:        `auth error: passwd="quoted-secret-pw" user=alice`,
			forbidden: []string{"quoted-secret-pw"},
			preserved: []string{"user=alice"},
		},
		{
			name:      "free-text pwd=",
			in:        "dial failed: pwd=short_pw_42 host=db",
			forbidden: []string{"short_pw_42"},
			preserved: []string{"host=db"},
		},
		{
			name:      "free-text relative query ?token=",
			in:        "callback failed on /reset?token=resetTok987&page=2",
			forbidden: []string{"resetTok987"},
			preserved: []string{"page=2"},
		},
		{
			name:      "free-text full url ?token=",
			in:        "GET https://api.example.ao/cb?token=urlTok456&page=2",
			forbidden: []string{"urlTok456"},
			preserved: []string{"page=2"},
		},
		{
			name:      "free-text api_key= and secret=",
			in:        "webhook failed api_key=rawKeyVal789 secret=rawSecVal321 status=500",
			forbidden: []string{"rawKeyVal789", "rawSecVal321"},
			preserved: []string{"status=500"},
		},
		{
			name:      "invalid postgres url with # in password (CTO #89)",
			in:        "connect error: postgres://user:p#ss@db:5432/x",
			forbidden: []string{"p#ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "invalid postgres url with invalid percent escape in password (CTO #89)",
			in:        "connect error: postgres://user:pa%ss@db/x",
			forbidden: []string{"pa%ss"},
			preserved: []string{"db/x"},
		},
		{
			name:      "postgres url with digits before # in password (CTO #89)",
			in:        "connect error: postgres://user:123#secret@db:5432/x",
			forbidden: []string{"123#secret"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "prefixed env keys DB_PASSWORD, POSTGRES_PASSWORD, APP_SECRET (CTO #89)",
			in:        "env dump DB_PASSWORD=dbPass123 POSTGRES_PASSWORD=pgPass456 APP_SECRET=appSec789 shipping_id=SHIP-1 mapping=m1 manifest=v2 significant=true",
			forbidden: []string{"dbPass123", "pgPass456", "appSec789"},
			preserved: []string{"shipping_id=SHIP-1", "mapping=m1", "manifest=v2", "significant=true"},
		},
		{
			name:      "benign @handle in URL path stays intact (CTO #93)",
			in:        "GET https://app.ao/@joao/posts failed",
			preserved: []string{"https://app.ao/@joao/posts"},
		},
		{
			name:      "benign npm scoped package URL stays intact (CTO #93)",
			in:        "fetch https://registry.npmjs.org/@scope/pkg?x=1 failed",
			preserved: []string{"https://registry.npmjs.org/@scope/pkg?x=1"},
		},
		{
			name:      "benign email query param preserves domain and path (CTO #93)",
			in:        "GET https://app.ao/perfil?email=a@b.com&id=5 failed",
			preserved: []string{"https://app.ao/perfil", "id=5"},
		},
		{
			name:      "postgres url with slash in base64 password (CTO #93)",
			in:        "dial failed: postgres://user:ab/cd@db:5432/x",
			forbidden: []string{"ab/cd"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "benign email query param with explicit port preserves domain and path (CTO #95)",
			in:        "GET https://app.ao:8443/x?email=a@b.com failed",
			preserved: []string{"https://app.ao:8443/x"},
		},
		{
			name:      "postgres url with question mark in password (CTO #95)",
			in:        "dial failed: postgres://user:p?ss@db:5432/x",
			forbidden: []string{"p?ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "encoded nested postgres url inside query param (CTO #93)",
			in:        "redirect https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx failed",
			forbidden: []string{"hunter2"},
			preserved: []string{"https://app.ao/go"},
		},
	}

	for _, tc := range textCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redaction.ScrubString(tc.in)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Errorf("ScrubString(%q) leaked %q -> %q", tc.in, f, got)
				}
			}
			for _, p := range tc.preserved {
				if !strings.Contains(got, p) {
					t.Errorf("ScrubString(%q) lost benign text %q -> %q", tc.in, p, got)
				}
			}
		})
	}

	// Direct ScrubURL checks for CTO #93 (e.g. request.url where there is no surrounding text).
	urlCases := []struct {
		name      string
		in        string
		wantExact string
		forbidden []string
		preserved []string
	}{
		{
			name:      "direct URL @handle path intact (CTO #93)",
			in:        "https://app.ao/@joao/posts",
			wantExact: "https://app.ao/@joao/posts",
		},
		{
			name:      "direct URL npm scope with query intact (CTO #93)",
			in:        "https://registry.npmjs.org/@scope/pkg?x=1",
			wantExact: "https://registry.npmjs.org/@scope/pkg?x=1",
		},
		{
			name:      "direct URL email in query preserves domain and path (CTO #93)",
			in:        "https://app.ao/perfil?email=a@b.com&id=5",
			preserved: []string{"https://app.ao/perfil", "id=5"},
		},
		{
			name:      "direct URL postgres password with slash (CTO #93)",
			in:        "postgres://user:ab/cd@db:5432/x",
			forbidden: []string{"ab/cd"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "direct URL email in query with port preserves domain and path (CTO #95)",
			in:        "https://app.ao:8443/x?email=a@b.com",
			preserved: []string{"https://app.ao:8443/x"},
		},
		{
			name:      "direct URL postgres password with question mark (CTO #95)",
			in:        "postgres://user:p?ss@db:5432/x",
			forbidden: []string{"p?ss"},
			preserved: []string{"db:5432/x"},
		},
		{
			name:      "direct URL encoded nested postgres credentials in query (CTO #93)",
			in:        "https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx",
			forbidden: []string{"hunter2"},
			preserved: []string{"https://app.ao/go"},
		},
	}
	for _, tc := range urlCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := redaction.ScrubURL(tc.in)
			if tc.wantExact != "" && got != tc.wantExact {
				t.Errorf("ScrubURL(%q) = %q, want %q", tc.in, got, tc.wantExact)
			}
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Errorf("ScrubURL(%q) leaked %q -> %q", tc.in, f, got)
				}
			}
			for _, p := range tc.preserved {
				if !strings.Contains(got, p) {
					t.Errorf("ScrubURL(%q) lost benign text %q -> %q", tc.in, p, got)
				}
			}
		})
	}

	// Word-boundary key checks: benign keys MUST NOT be redacted; sensitive keys MUST be redacted.
	benignKeys := []string{"shipping_id", "mapping", "manifest", "significant", "billing_cycle", "cabinet", "service"}
	for _, k := range benignKeys {
		if redaction.IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = true, want false (false positive)", k)
		}
	}
	sensitiveKeys := []string{"pin", "user_pin", "pin_code", "userPin", "nif", "tax_nif", "companyNIF", "bi", "user_bi", "password", "api_key", "refresh_token"}
	for _, k := range sensitiveKeys {
		if !redaction.IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", k)
		}
	}
}

// FuzzScrubText ensures server-side ScrubString and ScrubURL never panic,
// recurse infinitely, or hang on arbitrary hostile inputs (CTO #88).
func FuzzScrubText(f *testing.F) {
	seeds := []string{
		"",
		"postgres://user:p#ss@db:5432/x",
		"postgres://user:pa%ss@db/x",
		"postgres://user:123#pass@db:5432/x",
		"postgres://user:ab/cd@db:5432/x",
		"postgres://user:p?ss@db:5432/x",
		"https://app.ao/@joao/posts",
		"https://registry.npmjs.org/@scope/pkg?x=1",
		"https://app.ao/perfil?email=a@b.com&id=5",
		"https://app.ao:8443/x?email=a@b.com",
		"https://app.ao/go?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx",
		"https://app.ao/go?next=https%3A%2F%2Fapp.ao%2Fgo%3Fnext%3Dhttp%253A%252F%252Fx%252F%2525zz%253Fa%253D1",
		"http://example.com/%zz?x=1",
		"http://example.com/%zz?token=secret&x=1",
		"https://u:p@host/%zz?password=abc",
		"DB_PASSWORD=topsecret POSTGRES_PASSWORD=pgsec APP_SECRET=appsec",
		"Bearer abcdef1234567890",
		"vg_ing_0123456789ab_0123456789abcdef",
		"card 4111-1111-1111-1111",
		"://:@",
		"http://[::1]:bad/?token=1",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		_ = redaction.ScrubString(input)
		_ = redaction.ScrubURL(input)
	})
}

func TestScrubStringSecretAfterCard(t *testing.T) {
	got := redaction.ScrubString("card 4111 1111 1111 1111 password=hunter2")
	if want := "card [Filtered] password=[Filtered]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSecretsInOtherSpellings(t *testing.T) {
	for _, k := range []string{"x-api-key", "API-Key", "private-key", "privateKey", "senha", "senha_antiga", "palavra-passe", "passphrase", "credential"} {
		if !redaction.IsSensitiveKey(k) {
			t.Errorf("%q is not sensitive", k)
		}
	}
	for _, k := range []string{"desenhar", "key", "api", "passageiro", "crédito"} {
		if redaction.IsSensitiveKey(k) {
			t.Errorf("%q is sensitive", k)
		}
	}
	for in, want := range map[string]string{
		`body {"user":"ana","password":"a\"b, c"}`: `body {"user":"ana","password":"[Filtered]"}`,
		`{"accessToken" : "abc", "n": 1}`:          `{"accessToken" : "[Filtered]", "n": 1}`,
		`login senha=abc api-key=def`:              `login senha=[Filtered] api-key=[Filtered]`,
		`{"title":"token refused"}`:                `{"title":"token refused"}`,
	} {
		if got := redaction.ScrubString(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}
