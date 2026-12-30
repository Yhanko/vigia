//go:build integration

package sso_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/go-chi/chi/v5"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/slack"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/teams"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/migrations"
)

type testRoleAuthz struct {
	allow map[string]bool
}

func (a testRoleAuthz) Authorize(_ context.Context, _ database.TenantID, actor organizations.Actor, _ organizations.Permission) (string, error) {
	if a.allow[actor.UserID] {
		return "owner", nil
	}
	return "", organizations.ErrForbidden
}

type testNativeOp struct {
	slackSender *slack.Sender
	teamsSender *teams.Sender
}

func (o testNativeOp) ValidateURL(ch port.Channel, rawURL string) error {
	if ch == port.ChannelSlack {
		return slack.ValidateWebhookURL(rawURL, true)
	}
	return teams.ValidateWebhookURL(rawURL, true)
}

func (o testNativeOp) SendTest(ctx context.Context, ch port.Channel, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	if ch == port.ChannelSlack {
		return o.slackSender.Send(ctx, dest, msg)
	}
	return o.teamsSender.Send(ctx, dest, msg)
}

func TestPhase10_SSOAndNativeIntegrations_Integration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	pgCtr, err := postgres.Run(ctx,
		"timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		postgres.WithDatabase("vigia_p10_test"),
		postgres.WithUsername("vigia"),
		postgres.WithPassword("vigia_test_pass"),
		testcontainers.WithEnv(map[string]string{"TIMESCALEDB_TELEMETRY": "off"}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(90*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	adminDSN, err := pgCtr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureRoles(ctx, adminDSN, "vigia_app_p10_pass"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatal(err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 6})
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()

	u, _ := url.Parse(adminDSN)
	uApp := *u
	uApp.User = url.UserPassword("vigia_app", "vigia_app_p10_pass")
	appPool, err := database.NewPool(ctx, uApp.String(), database.PoolOptions{MaxConns: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()

	// Seed Org A, Org B, Owner, Member.
	orgA, orgB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	ownerID, memberID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	tidB, _ := database.ParseTenantID(orgB.String())

	for _, st := range []string{
		fmt.Sprintf(`INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ('%s','owner@corp.ao','Owner','x','active',now()), ('%s','member@corp.ao','Member','x','active',now())`, ownerID, memberID),
		fmt.Sprintf(`INSERT INTO organizations (id, name, slug, plan) VALUES ('%s','Corp A','corp-a','beta'), ('%s','Corp B','corp-b','beta')`, orgA, orgB),
	} {
		if _, err := adminPool.Exec(ctx, st); err != nil {
			t.Fatalf("seed %q: %v", st, err)
		}
	}

	// Build encrypter & session codec.
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	kr, _ := crypto.ParseKeyring([]byte("v1:" + hex.EncodeToString(rawKey)))
	enc, _ := crypto.NewEnvelopeEncrypter(kr)
	sessSecret := make([]byte, 32)
	_, _ = rand.Read(sessSecret)
	sessCodec, _ := session.NewCodec(sessSecret, "development")

	// Start real mock OIDC IdP server.
	oidcKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var oidcNonce atomic.Value
	var oidcSrv *httptest.Server
	oidcMux := http.NewServeMux()
	oidcMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                oidcSrv.URL,
			"authorization_endpoint":                oidcSrv.URL + "/authorize",
			"token_endpoint":                        oidcSrv.URL + "/token",
			"jwks_uri":                              oidcSrv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	oidcMux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{Key: &oidcKey.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	oidcMux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: oidcKey}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		rawJWT, _ := jwt.Signed(signer).Claims(map[string]any{
			"iss":            oidcSrv.URL,
			"sub":            "oidc-jit-sub-99",
			"aud":            "vigia-corp-client",
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
			"nonce":          oidcNonce.Load().(string),
			"email":          "maria.jit@corp.ao",
			"email_verified": true,
			"name":           "Maria JIT",
		}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at_1",
			"token_type":   "Bearer",
			"id_token":     rawJWT,
		})
	})
	oidcSrv = httptest.NewServer(oidcMux)
	defer oidcSrv.Close()

	// Start mock Slack & Teams webhook receivers.
	var slackHits, teamsHits atomic.Int64
	chatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/services/") {
			slackHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		teamsHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer chatSrv.Close()

	oidcU, _ := url.Parse(oidcSrv.URL)
	oidcPort, _ := strconv.Atoi(oidcU.Port())
	chatU, _ := url.Parse(chatSrv.URL)
	chatPort, _ := strconv.Atoi(chatU.Port())

	testSSRF, _ := ssrf.NewClientForTests(ssrf.Options{
		Timeout: 5 * time.Second,
		AllowedPorts: map[uint16]struct{}{
			uint16(oidcPort): {},
			uint16(chatPort): {},
		},
	}, ssrf.TestOptions{AllowLoopback: true})

	authz := testRoleAuthz{allow: map[string]bool{ownerID.String(): true}}
	ssoSvc, err := sso.NewService(sso.ServiceConfig{
		Pool:         appPool,
		Authorizer:   authz,
		Cipher:       enc,
		StateStore:   sso.NewMemoryStateStore(),
		Sessions:     sessCodec,
		HTTPClient:   testSSRF,
		PublicAppURL: "https://vigia.example.ao",
		RequireHTTPS: false,
		Clock:        clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ssoH, err := sso.NewHandler(ssoSvc, sessCodec, nil, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	slackSender, _ := slack.NewForTests(testSSRF)
	teamsSender, _ := teams.NewForTests(testSSRF)
	p10NotifH, err := notifications.NewPhase10Handler(notifications.Phase10HandlerConfig{
		Pool:       appPool,
		Authorizer: authz,
		Cipher:     enc,
		Operator:   testNativeOp{slackSender: slackSender, teamsSender: teamsSender},
		Clock:      clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}

	var curUser atomic.Value
	curUser.Store(ownerID.String())
	var curLastAuth atomic.Value
	curLastAuth.Store(time.Now().UTC())

	router := chi.NewRouter()
	ssoH.MountPublic(router)
	router.Route("/api/v1", func(v1 chi.Router) {
		v1.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctxU := identity.WithActiveSession(r.Context(), identity.ActiveSession{
					UserID:     curUser.Load().(string),
					UserEmail:  "owner@corp.ao",
					LastAuthAt: curLastAuth.Load().(time.Time),
				})
				next.ServeHTTP(w, r.WithContext(ctxU))
			})
		})
		ssoH.MountAdmin(v1)
		p10NotifH.Mount(v1)
	})

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// ── 1. RBAC & Reauth checks ─────────────────────────────────────────────
	curUser.Store(memberID.String())
	if r := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/sso/providers", map[string]any{"name": "x"}); r.Code != http.StatusForbidden {
		t.Fatalf("member must get 403, got %d", r.Code)
	}
	curUser.Store(ownerID.String())
	curLastAuth.Store(time.Now().UTC().Add(-20 * time.Minute))
	if r := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/sso/providers", map[string]any{"name": "x"}); r.Code != http.StatusUnauthorized {
		t.Fatalf("stale auth must get 401 REAUTH_REQUIRED, got %d", r.Code)
	}
	curLastAuth.Store(time.Now().UTC())

	// ── 2. Create OIDC provider, verify secret encrypted & never returned ───
	oidcRec := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/sso/providers", map[string]any{
		"name":               "Corp OIDC",
		"kind":               "oidc",
		"domains":            []string{"corp.ao"},
		"oidc_issuer":        oidcSrv.URL,
		"oidc_client_id":     "vigia-corp-client",
		"oidc_client_secret": "oidc-super-secret-value",
		"default_role":       "member",
	})
	if oidcRec.Code != http.StatusCreated {
		t.Fatalf("create OIDC provider: %d %s", oidcRec.Code, oidcRec.Body.String())
	}
	if strings.Contains(oidcRec.Body.String(), "oidc-super-secret-value") {
		t.Fatal("OIDC client secret leaked in API response")
	}
	var oidcProv sso.Provider
	_ = json.Unmarshal(oidcRec.Body.Bytes(), &oidcProv)
	if !oidcProv.HasClientSecret {
		t.Fatal("expected has_client_secret=true")
	}
	var rawEncSecret []byte
	_ = adminPool.QueryRow(ctx, `SELECT oidc_client_secret_encrypted FROM sso_providers WHERE id = $1`, oidcProv.ID).Scan(&rawEncSecret)
	if bytes.Contains(rawEncSecret, []byte("oidc-super-secret-value")) {
		t.Fatal("plaintext OIDC secret stored in DB")
	}

	// ── 3. Pre-session domain discovery & full OIDC JIT login ───────────────
	discRec := doJSON(http.MethodPost, "/api/v1/auth/sso/discover", map[string]string{"email": "maria.jit@corp.ao"})
	if discRec.Code != http.StatusOK || !strings.Contains(discRec.Body.String(), oidcProv.ID) {
		t.Fatalf("discover failed: %d %s", discRec.Code, discRec.Body.String())
	}
	startRec := doJSON(http.MethodGet, "/api/v1/auth/sso/oidc/"+oidcProv.ID+"/start?mode=json", nil)
	if startRec.Code != http.StatusOK {
		t.Fatalf("oidc start: %d %s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		RedirectURL string `json:"redirect_url"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startResp)
	au, _ := url.Parse(startResp.RedirectURL)
	oidcNonce.Store(au.Query().Get("nonce"))
	state := au.Query().Get("state")

	cbRec := doJSON(http.MethodGet, "/api/v1/auth/sso/oidc/"+oidcProv.ID+"/callback?code=authcode1&state="+url.QueryEscape(state), nil)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("oidc callback failed: %d %s", cbRec.Code, cbRec.Body.String())
	}
	if len(cbRec.Result().Cookies()) == 0 {
		t.Fatal("expected Vigia session cookie after OIDC login")
	}
	var jitCount int
	_ = adminPool.QueryRow(ctx, `SELECT count(*) FROM sso_identities WHERE organization_id = $1 AND external_email = 'maria.jit@corp.ao'`, orgA).Scan(&jitCount)
	if jitCount != 1 {
		t.Fatalf("expected 1 JIT sso_identity row, got %d", jitCount)
	}

	// ── 4. Create SAML 2.0 provider, fetch metadata, run real XML-DSig ACS ──
	idpKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp.saml.ao"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &idpKey.PublicKey, idpKey)
	idpCert, _ := x509.ParseCertificate(der)
	idpCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	samlRec := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/sso/providers", map[string]any{
		"name":               "Corp SAML",
		"kind":               "saml",
		"domains":            []string{"saml.ao"},
		"saml_idp_entity_id": "https://idp.saml.ao/entity",
		"saml_idp_sso_url":   "https://idp.saml.ao/sso",
		"saml_idp_cert_pem":  idpCertPEM,
		"default_role":       "admin",
	})
	if samlRec.Code != http.StatusCreated {
		t.Fatalf("create SAML provider: %d %s", samlRec.Code, samlRec.Body.String())
	}
	var samlProv sso.Provider
	_ = json.Unmarshal(samlRec.Body.Bytes(), &samlProv)

	metaRec := doJSON(http.MethodGet, "/api/v1/auth/sso/saml/"+samlProv.ID+"/metadata", nil)
	if metaRec.Code != http.StatusOK || !strings.Contains(metaRec.Body.String(), "EntityDescriptor") {
		t.Fatalf("saml metadata failed: %d", metaRec.Code)
	}

	samlStartRec := doJSON(http.MethodGet, "/api/v1/auth/sso/saml/"+samlProv.ID+"/start?mode=json", nil)
	var samlStart struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(samlStartRec.Body.Bytes(), &samlStart)

	acsURL := "https://vigia.example.ao/api/v1/auth/sso/saml/" + samlProv.ID + "/acs"
	signedResp := signSAMLResp(t, idpKey, idpCert, "https://idp.saml.ao/entity", samlProv.SAMLSPEntityID, acsURL, samlStart.RequestID, "saml_assert_e2e_1", "joao.saml@saml.ao")

	form := url.Values{"SAMLResponse": {signedResp}}
	acsReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/saml/"+samlProv.ID+"/acs", strings.NewReader(form.Encode()))
	acsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	acsRec := httptest.NewRecorder()
	router.ServeHTTP(acsRec, acsReq)
	if acsRec.Code != http.StatusOK || len(acsRec.Result().Cookies()) == 0 {
		t.Fatalf("SAML ACS login failed: %d %s", acsRec.Code, acsRec.Body.String())
	}
	// Replay of the same ACS POST MUST fail with 401!
	acsReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/saml/"+samlProv.ID+"/acs", strings.NewReader(form.Encode()))
	acsReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	acsRec2 := httptest.NewRecorder()
	router.ServeHTTP(acsRec2, acsReq2)
	if acsRec2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed SAML ACS must fail 401, got %d", acsRec2.Code)
	}

	// ── 5. Cross-tenant RLS isolation on sso_providers & sso_identities ─────
	var orgBProviders, orgBIdentities int
	if err := database.WithTenantTx(ctx, appPool, tidB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_providers`).Scan(&orgBProviders); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM sso_identities`).Scan(&orgBIdentities)
	}); err != nil {
		t.Fatal(err)
	}
	if orgBProviders != 0 || orgBIdentities != 0 {
		t.Fatalf("RLS breach: Org B saw providers=%d identities=%d", orgBProviders, orgBIdentities)
	}

	// ── 6. Native Slack & Teams integrations (encrypted URL + test delivery) ─
	slackRec := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/slack", map[string]string{
		"name":        "Ops Slack",
		"webhook_url": chatSrv.URL + "/services/T1/B1/SECRET_TOKEN",
		"channel_tag": "#alerts",
	})
	if slackRec.Code != http.StatusCreated || strings.Contains(slackRec.Body.String(), "SECRET_TOKEN") {
		t.Fatalf("create slack failed or leaked URL: %d %s", slackRec.Code, slackRec.Body.String())
	}
	var slackDest struct{ ID string }
	_ = json.Unmarshal(slackRec.Body.Bytes(), &slackDest)

	teamsRec := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/teams", map[string]string{
		"name":        "Ops Teams",
		"webhook_url": chatSrv.URL + "/workflows/SECRET_TEAMS",
	})
	if teamsRec.Code != http.StatusCreated || strings.Contains(teamsRec.Body.String(), "SECRET_TEAMS") {
		t.Fatalf("create teams failed or leaked URL: %d %s", teamsRec.Code, teamsRec.Body.String())
	}
	var teamsDest struct{ ID string }
	_ = json.Unmarshal(teamsRec.Body.Bytes(), &teamsDest)

	if r := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/"+slackDest.ID+"/test-integration", nil); r.Code != http.StatusOK {
		t.Fatalf("test slack failed: %d %s", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/"+teamsDest.ID+"/test-integration", nil); r.Code != http.StatusOK {
		t.Fatalf("test teams failed: %d %s", r.Code, r.Body.String())
	}
	if slackHits.Load() != 1 || teamsHits.Load() != 1 {
		t.Fatalf("expected 1 slack & 1 teams test delivery, got slack=%d teams=%d", slackHits.Load(), teamsHits.Load())
	}
}

func signSAMLResp(t *testing.T, idpKey *rsa.PrivateKey, idpCert *x509.Certificate, idpEntityID, spEntityID, acsURL, inResponseTo, assertID, email string) string {
	t.Helper()
	now := time.Now().UTC()
	exp := now.Add(5 * time.Minute)
	resp := saml.Response{
		ID: "r_" + assertID, InResponseTo: inResponseTo, Version: "2.0", IssueInstant: now, Destination: acsURL,
		Issuer: &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: idpEntityID},
		Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		Assertion: &saml.Assertion{
			ID: assertID, IssueInstant: now, Version: "2.0",
			Issuer: saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: idpEntityID},
			Subject: &saml.Subject{
				NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: email},
				SubjectConfirmations: []saml.SubjectConfirmation{{
					Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
					SubjectConfirmationData: &saml.SubjectConfirmationData{
						InResponseTo: inResponseTo, NotOnOrAfter: exp, Recipient: acsURL,
					},
				}},
			},
			Conditions: &saml.Conditions{
				NotBefore: now.Add(-time.Minute), NotOnOrAfter: exp,
				AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: spEntityID}}},
			},
			AuthnStatements: []saml.AuthnStatement{
				{
					AuthnInstant: now,
					SessionIndex: "sess_" + assertID,
					AuthnContext: saml.AuthnContext{
						AuthnContextClassRef: &saml.AuthnContextClassRef{
							Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
						},
					},
				},
			},
		},
	}
	sc := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{
		PrivateKey:  idpKey,
		Certificate: [][]byte{idpCert.Raw},
		Leaf:        idpCert,
	}))
	sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := sc.SignEnveloped(resp.Assertion.Element())
	if err != nil {
		t.Fatal(err)
	}
	resp.Assertion.Signature = signed.ChildElements()[len(signed.ChildElements())-1]
	doc := etree.NewDocument()
	doc.SetRoot(resp.Element())
	out, _ := doc.WriteToBytes()
	return base64.StdEncoding.EncodeToString(out)
}
