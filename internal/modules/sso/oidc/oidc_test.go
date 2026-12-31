package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Yhanko/vigia/internal/modules/sso/idp"
)

const (
	testIssuer   = "https://idp.test/tenant"
	testClientID = "vigia"
	testSecret   = "client-secret-value"
	testVerifier = "verifier-0123456789-0123456789-0123456789-01"
)

var testNow = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

// fakeIDP answers in memory, so no test needs the network.
type fakeIDP struct {
	t          *testing.T
	key        *rsa.PrivateKey
	doc        map[string]any
	idToken    string
	tokenCode  int
	tokenForm  url.Values
	redirectTo string
	down       bool
}

func newIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeIDP{t: t, key: key, tokenCode: http.StatusOK, doc: map[string]any{
		"issuer": testIssuer, "authorization_endpoint": "https://idp.test/authorize",
		"token_endpoint": "https://idp.test/token", "jwks_uri": "https://idp.test/keys",
		"id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
	}}
}

func (f *fakeIDP) Do(req *http.Request) (*http.Response, error) {
	if f.down {
		return nil, errors.New("dial tcp 10.0.0.5:443: refused")
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	switch req.URL.Path {
	case "/tenant/.well-known/openid-configuration":
		if f.redirectTo != "" {
			rec.Header().Set("Location", f.redirectTo)
			rec.WriteHeader(http.StatusFound)
			break
		}
		f.encode(rec, f.doc)
	case "/keys":
		f.encode(rec, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	case "/token":
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		f.tokenForm, _ = url.ParseQuery(string(b))
		rec.WriteHeader(f.tokenCode)
		body := map[string]any{"access_token": "at", "token_type": "Bearer", "error_description": "leaky detail"}
		if f.idToken != "" {
			body["id_token"] = f.idToken
		}
		f.encode(rec, body)
	default:
		f.t.Errorf("unexpected request to %s", req.URL)
		rec.WriteHeader(http.StatusNotFound)
	}
	res := rec.Result()
	res.Request = req
	return res, nil
}

func (f *fakeIDP) encode(w io.Writer, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Error(err)
	}
}

func baseClaims() map[string]any {
	return map[string]any{
		"iss": testIssuer, "aud": testClientID, "sub": "user-42", "nonce": "nonce-1", "iat": testNow.Unix(),
		"exp": testNow.Add(5 * time.Minute).Unix(), "email": "Ana@Example.com", "email_verified": true, "name": "Ana Silva",
		"auth_time": testNow.Add(-time.Minute).Unix(),
	}
}

func sign(t *testing.T, alg jose.SignatureAlgorithm, key any, claims map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newClient(t *testing.T, f *fakeIDP) *Client {
	t.Helper()
	c, err := New(Config{Issuer: testIssuer, ClientID: testClientID, ClientSecret: testSecret, RedirectURL: "https://vigia.test/cb"},
		f, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func request() AuthRequest {
	return AuthRequest{State: "state-1", Nonce: "nonce-1", PKCEVerifier: testVerifier}
}

func TestAuthURLAndExchange(t *testing.T) {
	f := newIDP(t)
	c := newClient(t, f)
	loc, err := c.AuthURL(context.Background(), request(), true)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testVerifier))
	for k, want := range map[string]string{
		"state": "state-1", "nonce": "nonce-1", "code_challenge_method": "S256", "response_type": "code",
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "prompt": "login", "max_age": "0",
		"redirect_uri": "https://vigia.test/cb", "scope": "openid email profile",
	} {
		if got := u.Query().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if strings.Contains(loc, testVerifier) || strings.Contains(loc, testSecret) {
		t.Fatal("a secret is in the authorization URL")
	}

	f.idToken = sign(t, jose.RS256, f.key, baseClaims())
	got, err := c.Exchange(context.Background(), "code-1", request())
	if err != nil {
		t.Fatal(err)
	}
	if want := (idp.Identity{Subject: "user-42", Email: "ana@example.com", Name: "Ana Silva", AuthenticatedAt: testNow.Add(-time.Minute)}); got != want {
		t.Fatalf("got %+v", got)
	}
	if f.tokenForm.Get("code_verifier") != testVerifier || f.tokenForm.Get("code") != "code-1" {
		t.Fatalf("token request %v", f.tokenForm)
	}
}

func TestExchangeClaims(t *testing.T) {
	f := newIDP(t)
	c := newClient(t, f)
	unix := func(d time.Duration) int64 { return testNow.Add(d).Unix() }
	for name, tc := range map[string]struct {
		set map[string]any // nil value removes the claim
		ok  bool
	}{
		"email_verified absent":    {map[string]any{"email_verified": nil}, true},
		"email_verified string":    {map[string]any{"email_verified": "true"}, true},
		"azp with two audiences":   {map[string]any{"aud": []string{testClientID, "x"}, "azp": testClientID}, true},
		"expired within the skew":  {map[string]any{"exp": unix(-30 * time.Second)}, true},
		"email_verified false":     {map[string]any{"email_verified": false}, false},
		"email_verified false str": {map[string]any{"email_verified": "false"}, false},
		"wrong nonce":              {map[string]any{"nonce": "other"}, false},
		"no nonce":                 {map[string]any{"nonce": nil}, false},
		"wrong issuer":             {map[string]any{"iss": "https://evil.test"}, false},
		"wrong audience":           {map[string]any{"aud": "other"}, false},
		"two audiences, no azp":    {map[string]any{"aud": []string{testClientID, "x"}}, false},
		"wrong azp":                {map[string]any{"azp": "other"}, false},
		"expired":                  {map[string]any{"exp": unix(-2 * time.Minute)}, false},
		"issued long ago":          {map[string]any{"iat": unix(-time.Hour)}, false},
		"issued in the future":     {map[string]any{"iat": unix(5 * time.Minute)}, false},
		"no iat":                   {map[string]any{"iat": nil}, false},
		"no subject":               {map[string]any{"sub": nil}, false},
		"no email":                 {map[string]any{"email": nil}, false},
		"bad email":                {map[string]any{"email": "a@b.test, c@d.test"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cl := baseClaims()
			maps.Copy(cl, tc.set)
			maps.DeleteFunc(cl, func(_ string, v any) bool { return v == nil })
			f.idToken = sign(t, jose.RS256, f.key, cl)
			got, err := c.Exchange(context.Background(), "code", request())
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok && (!errors.Is(err, idp.ErrRejected) || got != (idp.Identity{})) {
				t.Fatalf("got %+v, %v; want ErrRejected", got, err)
			}
		})
	}
}

func TestExchangeRejectsBadSignatures(t *testing.T) {
	f := newIDP(t)
	c := newClient(t, f)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	payload, err := json.Marshal(baseClaims())
	if err != nil {
		t.Fatal(err)
	}
	good := strings.Split(sign(t, jose.RS256, f.key, baseClaims()), ".")
	evil := baseClaims()
	evil["sub"] = "admin"
	evilPayload, err := json.Marshal(evil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"alg none":         enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + ".",
		"hmac with secret": sign(t, jose.HS256, []byte(strings.Repeat(testSecret, 2)), baseClaims()),
		"hmac with key":    sign(t, jose.HS256, f.key.N.Bytes(), baseClaims()),
		"other key":        sign(t, jose.RS256, otherKey, baseClaims()),
		"payload changed":  good[0] + "." + enc(evilPayload) + "." + good[2],
		"garbage":          "x.y.z",
		"missing":          "",
	} {
		f.idToken = tok
		if _, err := c.Exchange(context.Background(), "code", request()); !errors.Is(err, idp.ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProviderFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(*fakeIDP)
		want error
	}{
		"issuer mismatch":     {func(f *fakeIDP) { f.doc["issuer"] = "https://evil.test" }, idp.ErrRejected},
		"token over http":     {func(f *fakeIDP) { f.doc["token_endpoint"] = "http://idp.test/token" }, idp.ErrRejected},
		"keys over http":      {func(f *fakeIDP) { f.doc["jwks_uri"] = "http://idp.test/keys" }, idp.ErrRejected},
		"code refused":        {func(f *fakeIDP) { f.tokenCode = http.StatusBadRequest }, idp.ErrRejected},
		"token endpoint down": {func(f *fakeIDP) { f.tokenCode = http.StatusBadGateway }, idp.ErrUnavailable},
		"network":             {func(f *fakeIDP) { f.down = true }, idp.ErrUnavailable},
		"redirect":            {func(f *fakeIDP) { f.redirectTo = "https://idp.test/elsewhere" }, idp.ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := newIDP(t)
			f.idToken = sign(t, jose.RS256, f.key, baseClaims())
			tc.mut(f)
			_, err := newClient(t, f).Exchange(context.Background(), "code", request())
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			for _, leak := range []string{"leaky detail", "10.0.0.5", testSecret} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestNewAndIncompleteRequests(t *testing.T) {
	f := newIDP(t)
	good := Config{Issuer: testIssuer, ClientID: "c", ClientSecret: "s", RedirectURL: "https://vigia.test/cb"}
	for name, mut := range map[string]func(*Config){
		"http":        func(c *Config) { c.Issuer = "http://idp.test" },
		"credentials": func(c *Config) { c.Issuer = "https://u:p@idp.test" },
		"query":       func(c *Config) { c.Issuer = "https://idp.test?x=1" },
		"fragment":    func(c *Config) { c.Issuer = "https://idp.test#x" },
		"no client":   func(c *Config) { c.ClientID = " " },
		"no secret":   func(c *Config) { c.ClientSecret = "" },
	} {
		cfg := good
		mut(&cfg)
		if _, err := New(cfg, f, time.Now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(good, nil, time.Now); err == nil {
		t.Error("nil client accepted")
	}
	c := newClient(t, f)
	if _, err := c.AuthURL(context.Background(), AuthRequest{State: "s", Nonce: "n"}, false); err == nil {
		t.Error("accepted without PKCE")
	}
	if _, err := c.Exchange(context.Background(), "", request()); !errors.Is(err, idp.ErrRejected) {
		t.Errorf("empty code: %v", err)
	}
}
