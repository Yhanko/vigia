//go:build integration

package sso_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/identity/password"
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	appURL   = "http://vigia.test"
	issuer   = "https://idp.test/tenant"
	clientID = "vigia"
	entityID = "https://idp.test/metadata"
)

// person is who the identity provider says is signing in.
type person struct{ subject, email string }

// provider is an identity provider for both protocols.
type provider struct {
	t    *testing.T
	key  *rsa.PrivateKey
	cert *x509.Certificate
	next map[string]any // claims of the next ID token
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &provider{t: t, key: key, cert: cert}
}

// Do answers the requests that Vigia makes.
func (p *provider) Do(req *http.Request) (*http.Response, error) {
	var body any
	switch req.URL.Path {
	case "/tenant/.well-known/openid-configuration":
		body = map[string]any{"issuer": issuer, "authorization_endpoint": "https://idp.test/authorize",
			"token_endpoint": "https://idp.test/token", "jwks_uri": "https://idp.test/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"}}
	case "/keys":
		body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	case "/token":
		body = map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": p.sign(p.next)}
	default:
		return nil, fmt.Errorf("unexpected request to %s", req.URL)
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(rec).Encode(body); err != nil {
		return nil, err
	}
	res := rec.Result()
	res.Request = req
	return res, nil
}

func (p *provider) sign(claims map[string]any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		p.t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		p.t.Fatal(err)
	}
	jws, err := s.Sign(payload)
	if err != nil {
		p.t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

// samlResponse answers the request in the address where Vigia sent the browser.
func (p *provider) samlResponse(location *url.URL, who person) string {
	raw, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	if err != nil {
		p.t.Fatal(err)
	}
	request := etree.NewDocument()
	if _, err := request.ReadFrom(flate.NewReader(bytes.NewReader(raw))); err != nil {
		p.t.Fatal(err)
	}
	reqID, acs := request.Root().SelectAttrValue("ID", ""), appURL+"/api/v1/auth/sso/saml/acs"
	var sp string
	for _, el := range request.Root().ChildElements() {
		if el.Tag == "Issuer" {
			sp = el.Text()
		}
	}
	now, end := time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Add(5*time.Minute).Format(time.RFC3339)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-%[1]s" Version="2.0" IssueInstant="%[2]s" Destination="%[4]s" InResponseTo="%[5]s">`+
		`<saml:Issuer>%[6]s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`+
		`<saml:Assertion ID="a-%[1]s" Version="2.0" IssueInstant="%[2]s"><saml:Issuer>%[6]s</saml:Issuer>`+
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">%[7]s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`+
		`<saml:SubjectConfirmationData InResponseTo="%[5]s" Recipient="%[4]s" NotOnOrAfter="%[3]s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%[2]s" NotOnOrAfter="%[3]s"><saml:AudienceRestriction><saml:Audience>%[8]s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`+
		`<saml:AuthnStatement AuthnInstant="%[2]s"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`+
		`<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>%[9]s</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		uuid.NewString(), now, end, acs, reqID, entityID, who.subject, sp, who.email)); err != nil {
		p.t.Fatal(err)
	}
	ctx, err := dsig.NewSigningContext(p.key, [][]byte{p.cert.Raw})
	if err != nil {
		p.t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(doc.Root())
	if err != nil {
		p.t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	b, err := out.WriteToBytes()
	if err != nil {
		p.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// zone is the DNS of the test.
type zone struct {
	records map[string]string
	down    bool
}

func (z *zone) LookupTXT(_ context.Context, name string) ([]string, error) {
	if z.down {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if v, ok := z.records[strings.TrimSuffix(name, ".")]; ok {
		return []string{"unrelated", v}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

type outbox struct{ to []string }

func (o *outbox) Send(_ context.Context, to, _, _ string) error {
	o.to = append(o.to, to)
	return nil
}

type world struct {
	db   *dbtest.DB
	rdb  *redis.Client
	svc  *sso.Service
	idp  *provider
	dns  *zone
	mail *outbox
	url  string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{db: dbtest.Start(t), rdb: dbtest.StartRedis(t), idp: newProvider(t), dns: &zone{records: map[string]string{}}, mail: &outbox{}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	logger, clk := slog.New(slog.DiscardHandler), clock.System{}
	secret := bytes.Repeat([]byte("s"), 32)
	store, err := identity.NewPostgresStore(w.db.App)
	must(err)
	hasher, err := password.NewHasher(password.Options{})
	must(err)
	codec, err := session.NewCodec(secret, "development")
	must(err)
	limiter, err := ratelimit.NewRedisLimiter(w.rdb, clk)
	must(err)
	encrypter := dbtest.Encrypter(t)
	ids, err := identity.NewService(identity.ServiceConfig{Store: store, Hasher: hasher, Sessions: codec, Limiter: limiter,
		RateLimitSecret: secret, Encrypter: encrypter, AppURL: appURL, Clock: clk, Logger: logger})
	must(err)
	login, err := identity.NewHandler(ids, codec, []string{appURL}, nil, logger)
	must(err)
	limits, err := quotas.NewService(quotas.ServiceConfig{Pool: w.db.App, Redis: w.rdb, Clock: clk, Logger: logger})
	must(err)
	orgs, err := organizations.NewService(organizations.ServiceConfig{Pool: w.db.App, QuotaChecker: limits, AppURL: appURL, Clock: clk})
	must(err)
	w.svc, err = sso.NewService(sso.Config{Pool: w.db.App, Redis: w.rdb, Authorizer: orgs, Sessions: ids, Hasher: hasher, Cipher: encrypter,
		Quota: limits, Limiter: limiter, HTTP: w.idp, DNS: w.dns, Mailer: w.mail, AppURL: appURL, Clock: clk, Logger: logger})
	must(err)
	h, err := sso.NewHandler(w.svc, login, nil, false, logger)
	must(err)
	r := chi.NewRouter()
	h.MountPublic(r)
	r.Post("/api/v1/auth/login", login.AuthLogin)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	w.url = srv.URL
	return w
}

func owner(o dbtest.Org) organizations.Actor {
	return organizations.Actor{UserID: o.Owner.String(), Email: o.OwnerEmail, MFAEnabled: true, LastAuthAt: time.Now(), RequestID: "test"}
}

// verify adds a domain to the organization and proves it.
func (w *world) verify(t *testing.T, o dbtest.Org, domain string) sso.Domain {
	t.Helper()
	d, err := w.svc.AddDomain(t.Context(), o.Tenant(), owner(o), domain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.VerifyDomain(t.Context(), o.Tenant(), owner(o), d.ID); !errors.Is(err, sso.ErrDNSRecordMissing) {
		t.Fatalf("verified without the record: %v", err)
	}
	w.dns.records[d.RecordName] = d.RecordValue
	if d, err = w.svc.VerifyDomain(t.Context(), o.Tenant(), owner(o), d.ID); err != nil || d.VerifiedAt == nil {
		t.Fatalf("verify: %+v, %v", d, err)
	}
	return d
}

func (w *world) input(protocol string) sso.ConnectionInput {
	if protocol == sso.ProtocolOIDC {
		return sso.ConnectionInput{Protocol: protocol, DefaultRole: "member", OIDCIssuer: issuer, OIDCClientID: clientID, OIDCClientSecret: "client-secret"}
	}
	return sso.ConnectionInput{Protocol: protocol, DefaultRole: "member", SAMLIDPEntityID: entityID, SAMLSSOURL: "https://idp.test/sso",
		SAMLCertificates: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.idp.cert.Raw}))}
}

// enable configures, tests and activates SSO, as an owner does.
func (w *world) enable(t *testing.T, o dbtest.Org, protocol, domain string) {
	t.Helper()
	if _, err := w.svc.SaveConnection(t.Context(), o.Tenant(), owner(o), w.input(protocol)); err != nil {
		t.Fatal(err)
	}
	w.verify(t, o, domain)
	if _, err := w.svc.SetActive(t.Context(), o.Tenant(), owner(o), true); !errors.Is(err, sso.ErrNotReady) {
		t.Fatalf("active without a test: %v", err)
	}
	location, err := w.svc.StartTest(t.Context(), o.Tenant(), owner(o))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.browser(t).answer(location, person{"tester", "tester@" + domain}); got.Get("test") != "ok" {
		t.Fatalf("test: %v", got)
	}
	if _, err := w.svc.SetActive(t.Context(), o.Tenant(), owner(o), true); err != nil {
		t.Fatal(err)
	}
}

type browser struct {
	t    *testing.T
	w    *world
	http *http.Client
}

func (w *world) browser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, w: w, http: &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) post(path, origin string, body any) (int, map[string]any) {
	b.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		b.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(b.t.Context(), http.MethodPost, b.w.url+"/api/v1/auth"+path, bytes.NewReader(raw))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	res, err := b.http.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	if e, ok := out["error"].(map[string]any); ok {
		return res.StatusCode, e
	}
	return res.StatusCode, out
}

// start asks for a login and returns where the browser is sent.
func (b *browser) start(email string) string {
	b.t.Helper()
	status, body := b.post("/sso/start", appURL, map[string]any{"email": email})
	location, _ := body["redirect_url"].(string)
	if status != http.StatusOK || location == "" {
		b.t.Fatalf("start: %d %v", status, body)
	}
	return location
}

// callback is what the browser sends to Vigia when it leaves the provider.
func (w *world) callback(t *testing.T, location string, who person) *http.Request {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path == "/authorize" {
		now := time.Now()
		w.idp.next = map[string]any{"iss": issuer, "aud": clientID, "sub": who.subject, "nonce": q.Get("nonce"), "iat": now.Unix(),
			"exp": now.Add(5 * time.Minute).Unix(), "auth_time": now.Unix(), "email": who.email, "email_verified": true}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			w.url+"/api/v1/auth/sso/oidc/callback?"+url.Values{"state": {q.Get("state")}, "code": {"c"}}.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	form := url.Values{"SAMLResponse": {w.idp.samlResponse(u, who)}, "RelayState": {q.Get("RelayState")}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, w.url+"/api/v1/auth/sso/saml/acs", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// follow sends the callback and returns the fragment given to the page.
func (b *browser) follow(req *http.Request) url.Values {
	b.t.Helper()
	res, err := b.http.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	_ = res.Body.Close()
	page, fragment, _ := strings.Cut(res.Header.Get("Location"), "#")
	if res.StatusCode != http.StatusSeeOther || page != appURL+"/sso/complete" {
		b.t.Fatalf("callback: %d to %q", res.StatusCode, page)
	}
	got, err := url.ParseQuery(fragment)
	if err != nil {
		b.t.Fatal(err)
	}
	return got
}

func (b *browser) answer(location string, who person) url.Values {
	b.t.Helper()
	return b.follow(b.w.callback(b.t, location, who))
}

func (b *browser) exchange(code string) (int, map[string]any) {
	b.t.Helper()
	return b.post("/sso/exchange", appURL, map[string]any{"code": code})
}

// login makes the whole journey. start is the address typed in Vigia.
func (b *browser) login(start string, who person) (int, map[string]any) {
	b.t.Helper()
	got := b.answer(b.start(start), who)
	if got.Get("code") == "" {
		b.t.Fatalf("callback refused: %v", got)
	}
	return b.exchange(got.Get("code"))
}

func (w *world) scan(t *testing.T, dst any, sql string, args ...any) {
	t.Helper()
	if err := w.db.Admin.QueryRow(t.Context(), sql, args...).Scan(dst); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func wantRefused(t *testing.T, code string, status int, body map[string]any) {
	t.Helper()
	if status < 400 || body["code"] != code {
		t.Fatalf("got %d %v, want %s", status, body, code)
	}
}

func TestSingleSignOn(t *testing.T) {
	w := newWorld(t)
	acme, saml, rival := w.db.SeedOrg(t, "acme"), w.db.SeedOrg(t, "samlorg"), w.db.SeedOrg(t, "rival")
	// The provider signs whatever it is told, as one run by an attacker would.
	w.enable(t, acme, sso.ProtocolOIDC, "acme.example")
	w.enable(t, saml, sso.ProtocolSAML, "samlorg.example")
	w.enable(t, rival, sso.ProtocolOIDC, "rival.example")

	for _, c := range []struct {
		protocol, domain string
		org              dbtest.Org
	}{{"oidc", "acme.example", acme}, {"saml", "samlorg.example", saml}} {
		t.Run(c.protocol, func(t *testing.T) {
			who := person{"s-ana", "ana@" + c.domain}
			for range 2 { // the second login finds the account of the first
				b := w.browser(t)
				status, body := b.login("ana@"+c.domain, who)
				if user, _ := body["user"].(map[string]any); status != 200 || user["email"] != who.email || body["csrfToken"] == "" {
					t.Fatalf("login: %d %v", status, body)
				}
			}
			var role string
			w.scan(t, &role, `SELECT string_agg(m.organization_id::text || ' ' || m.role, ',') FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.email = $1`, who.email)
			if role != c.org.ID.String()+" member" {
				t.Fatalf("memberships: %s", role)
			}

			// ADR-040 §6.1: domains that this organization has not proved.
			for _, email := range []string{"owner@rival.example", "somebody@unknown.example", "ana@" + c.domain + ".evil.example"} {
				status, body := w.browser(t).login("ana@"+c.domain, person{"s-" + email, email})
				wantRefused(t, "SSO_ACCESS_DENIED", status, body)
			}
			var links int
			w.scan(t, &links, `SELECT count(*) FROM sso_identities WHERE user_id = $1`, rival.Owner)
			if links != 0 {
				t.Fatal("the account of another organization was linked")
			}

			// The answer of the provider works once.
			b := w.browser(t)
			location := b.start(who.email)
			first, again := w.callback(t, location, who), w.callback(t, location, who)
			if got := b.follow(first); got.Get("code") == "" {
				t.Fatalf("callback: %v", got)
			}
			if got := b.follow(again); got.Get("error") != "expired" {
				t.Fatalf("repeated callback: %v", got)
			}
		})
	}

	t.Run("only the browser that started may finish", func(t *testing.T) {
		who := person{"s-ana", "ana@acme.example"}
		victim, attacker := w.browser(t), w.browser(t)
		code := func() string { return attacker.answer(attacker.start(who.email), who).Get("code") }

		status, body := victim.exchange(code())
		wantRefused(t, "SSO_LOGIN_EXPIRED", status, body)
		victim.start(who.email) // a cookie, but of another login
		status, body = victim.exchange(code())
		wantRefused(t, "SSO_LOGIN_EXPIRED", status, body)

		c := code()
		status, body = attacker.post("/sso/exchange", "https://evil.example", map[string]any{"code": c})
		wantRefused(t, "CSRF_INVALID", status, body)
		if status, body = attacker.exchange(c); status != 200 {
			t.Fatalf("exchange: %d %v", status, body)
		}
		status, body = attacker.exchange(c)
		wantRefused(t, "SSO_LOGIN_EXPIRED", status, body)

		for _, left := range w.rdb.Keys(t.Context(), "sso:code:*").Val() {
			w.rdb.Del(t.Context(), left)
		}
		c = code()
		keys, err := w.rdb.Keys(t.Context(), "sso:code:*").Result()
		if err != nil || len(keys) != 1 {
			t.Fatalf("codes: %v, %v", keys, err)
		}
		if strings.Contains(keys[0], c) {
			t.Fatal("the code is stored in clear")
		}
		if ttl := w.rdb.TTL(t.Context(), keys[0]).Val(); ttl <= 0 || ttl > time.Minute {
			t.Fatalf("the code lives for %v", ttl)
		}
		w.rdb.PExpire(t.Context(), keys[0], time.Millisecond)
		time.Sleep(20 * time.Millisecond)
		status, body = attacker.exchange(c)
		wantRefused(t, "SSO_LOGIN_EXPIRED", status, body)
	})

	t.Run("an account waiting for its owner is taken from who created it", func(t *testing.T) {
		const secret = "attacker-password-1"
		hasher, err := password.NewHasher(password.Options{})
		if err != nil {
			t.Fatal(err)
		}
		hash, err := hasher.Hash(t.Context(), secret)
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		w.db.Exec(t, `INSERT INTO users (id, email, name, password_hash, status, mfa_enabled, mfa_secret_encrypted) VALUES ($1, 'ceo@acme.example', 'x', $2, 'active', true, 'x')`, id, hash)
		w.db.Exec(t, `INSERT INTO sessions (id, user_id, token_hash, csrf_token_hash, last_auth_at, expires_at, absolute_expires_at)
			VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), decode(repeat('cd', 32), 'hex'), now(), now() + interval '1 day', now() + interval '1 day')`, uuid.New(), id)

		status, body := w.browser(t).login("ceo@acme.example", person{"s-ceo", "ceo@acme.example"})
		if status != 200 {
			t.Fatalf("login: %d %v", status, body)
		}
		status, body = w.browser(t).post("/login", appURL, map[string]any{"email": "ceo@acme.example", "password": secret})
		wantRefused(t, "INVALID_CREDENTIALS", status, body)
		var open int
		w.scan(t, &open, `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, id)
		if open != 1 {
			t.Fatalf("%d sessions open, want only the new one", open)
		}
	})

	t.Run("an existing member keeps role and second factor", func(t *testing.T) {
		id := w.db.SeedMember(t, acme, "admin@acme.example", "admin")
		w.db.Exec(t, `UPDATE users SET mfa_enabled = true, mfa_secret_encrypted = 'x' WHERE id = $1`, id)
		status, body := w.browser(t).login("admin@acme.example", person{"s-admin", "admin@acme.example"})
		if status != http.StatusAccepted || body["mfaRequired"] != true {
			t.Fatalf("login: %d %v", status, body)
		}
		var role string
		w.scan(t, &role, `SELECT role FROM memberships WHERE user_id = $1`, id)
		if role != "admin" || w.mail.to[len(w.mail.to)-1] != "admin@acme.example" {
			t.Fatalf("role %s, notices %v", role, w.mail.to)
		}
		// The address now belongs to somebody else at the provider.
		status, body = w.browser(t).login("admin@acme.example", person{"s-new-hire", "admin@acme.example"})
		wantRefused(t, "SSO_ACCESS_DENIED", status, body)
	})

	t.Run("a removed member does not come back", func(t *testing.T) {
		who := person{"s-bob", "bob@acme.example"}
		if status, body := w.browser(t).login(who.email, who); status != 200 {
			t.Fatalf("login: %d %v", status, body)
		}
		w.db.Exec(t, `UPDATE memberships SET status = 'removed' WHERE user_id = (SELECT id FROM users WHERE email = $1)`, who.email)
		status, body := w.browser(t).login(who.email, who)
		wantRefused(t, "SSO_ACCESS_DENIED", status, body)
	})

	t.Run("administration", func(t *testing.T) {
		ctx := t.Context()
		admin := organizations.Actor{UserID: w.db.SeedMember(t, rival, "admin@rival.example", "admin").String(), MFAEnabled: true, LastAuthAt: time.Now()}
		if _, err := w.svc.GetSettings(ctx, rival.Tenant(), admin); !errors.Is(err, organizations.ErrForbidden) {
			t.Errorf("an admin read the settings: %v", err)
		}
		if _, err := w.svc.GetSettings(ctx, acme.Tenant(), owner(rival)); !errors.Is(err, organizations.ErrNotFound) {
			t.Errorf("another organization read the settings: %v", err)
		}
		stale := owner(rival)
		stale.LastAuthAt = time.Now().Add(-time.Hour)
		if _, err := w.svc.AddDomain(ctx, rival.Tenant(), stale, "new.example"); !errors.Is(err, sso.ErrReauthRequired) {
			t.Errorf("changed without a recent login: %v", err)
		}
		for _, bad := range []string{"gmail.com", "co.ao", "localhost", "https://rival.example", ""} {
			var invalid *sso.ValidationError
			if _, err := w.svc.AddDomain(ctx, rival.Tenant(), owner(rival), bad); !errors.As(err, &invalid) {
				t.Errorf("domain %q: %v", bad, err)
			}
		}

		// A domain already proved by another organization, even with a valid record.
		d, err := w.svc.AddDomain(ctx, rival.Tenant(), owner(rival), "acme.example")
		if err != nil {
			t.Fatal(err)
		}
		before := w.dns.records[d.RecordName]
		w.dns.records[d.RecordName] = d.RecordValue
		if _, err := w.svc.VerifyDomain(ctx, rival.Tenant(), owner(rival), d.ID); !errors.Is(err, sso.ErrDomainTaken) {
			t.Errorf("the domain of another organization was verified: %v", err)
		}
		w.dns.records[d.RecordName] = before

		// Another provider: off until tested, and nobody stays linked.
		if status, body := w.browser(t).login("eve@rival.example", person{"s-eve", "eve@rival.example"}); status != 200 {
			t.Fatalf("login: %d %v", status, body)
		}
		in := w.input(sso.ProtocolOIDC)
		in.OIDCClientID, in.OIDCClientSecret = "other", ""
		var invalid *sso.ValidationError
		if _, err := w.svc.SaveConnection(ctx, rival.Tenant(), owner(rival), in); !errors.As(err, &invalid) {
			t.Errorf("the stored secret would go to another provider: %v", err)
		}
		in.OIDCClientSecret = "other-secret"
		c, err := w.svc.SaveConnection(ctx, rival.Tenant(), owner(rival), in)
		if err != nil || c.Status != sso.StatusDisabled || c.Tested {
			t.Errorf("after the change: %+v, %v", c, err)
		}
		var links, plain int
		w.scan(t, &links, `SELECT count(*) FROM sso_identities WHERE organization_id = $1`, rival.ID)
		w.scan(t, &plain, `SELECT count(*) FROM audit_logs WHERE changes::text LIKE '%secret%'`)
		if links != 0 || plain != 0 {
			t.Errorf("%d identities left, %d audit entries with a secret", links, plain)
		}
		status, body := w.browser(t).post("/sso/start", appURL, map[string]any{"email": "eve@rival.example"})
		wantRefused(t, "SSO_NOT_AVAILABLE", status, body)
	})

	t.Run("row security", func(t *testing.T) {
		err := database.WithTenantTx(t.Context(), w.db.App, rival.Tenant(), func(tx pgx.Tx) error {
			for _, table := range []string{"sso_connections", "sso_domains", "sso_identities"} {
				var n int
				if err := tx.QueryRow(t.Context(), "SELECT count(*) FROM "+table+" WHERE organization_id <> $1", rival.ID).Scan(&n); err != nil {
					return err
				}
				if n != 0 {
					t.Errorf("%s shows %d rows of other organizations", table, n)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a domain without its record stops counting after seven days", func(t *testing.T) {
		worker := &sso.RecheckDomainsWorker{Pool: w.db.App, DNS: w.dns, Clock: clock.System{}, Logger: slog.New(slog.DiscardHandler)}
		recheck := func() (verified, failing bool) {
			t.Helper()
			w.db.Exec(t, `UPDATE sso_domains SET last_checked_at = now() - interval '25 hours' WHERE domain = 'acme.example' AND verified_at IS NOT NULL`)
			if err := worker.Work(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			if err := w.db.Admin.QueryRow(t.Context(), `SELECT verified_at IS NOT NULL, failing_since IS NOT NULL FROM sso_domains
				WHERE domain = 'acme.example' AND organization_id = $1`, acme.ID).Scan(&verified, &failing); err != nil {
				t.Fatal(err)
			}
			return verified, failing
		}
		record := w.dns.records["_vigia-sso.acme.example"]
		delete(w.dns.records, "_vigia-sso.acme.example")
		w.dns.down = true
		if verified, failing := recheck(); !verified || failing {
			t.Fatal("a DNS failure counted as a missing record")
		}
		w.dns.down = false
		if verified, failing := recheck(); !verified || !failing {
			t.Fatal("the first miss must start the grace period")
		}
		w.dns.records["_vigia-sso.acme.example"] = record
		if verified, failing := recheck(); !verified || failing {
			t.Fatal("the record is back, so the domain must be healthy")
		}
		delete(w.dns.records, "_vigia-sso.acme.example")
		recheck()
		w.db.Exec(t, `UPDATE sso_domains SET failing_since = now() - interval '8 days' WHERE domain = 'acme.example' AND organization_id = $1`, acme.ID)
		if verified, _ := recheck(); verified {
			t.Fatal("still verified after seven days")
		}
		status, body := w.browser(t).post("/sso/start", appURL, map[string]any{"email": "ana@acme.example"})
		wantRefused(t, "SSO_NOT_AVAILABLE", status, body)
	})
}
