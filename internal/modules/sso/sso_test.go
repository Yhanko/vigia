package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

type fakeOIDCIdP struct {
	srv           *httptest.Server
	key           *rsa.PrivateKey
	rogueKey      *rsa.PrivateKey
	nextClaims    func(nonce string) map[string]any
	signWithRogue bool
	lastVerifier  string
	lastNonce     string
}

func newFakeOIDCIdP(t *testing.T) *fakeOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeOIDCIdP{key: key, rogueKey: rogueKey}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.srv.URL,
			"authorization_endpoint":                idp.srv.URL + "/authorize",
			"token_endpoint":                        idp.srv.URL + "/token",
			"jwks_uri":                              idp.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{
			Key:       &idp.key.PublicKey,
			KeyID:     "k1",
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idp.lastVerifier = r.FormValue("code_verifier")
		signingKey := idp.key
		if idp.signWithRogue {
			signingKey = idp.rogueKey
		}
		signer, sErr := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		if sErr != nil {
			http.Error(w, sErr.Error(), http.StatusInternalServerError)
			return
		}
		claims := idp.nextClaims(idp.lastNonce)
		rawJWT, sErr := jwt.Signed(signer).Claims(claims).Serialize()
		if sErr != nil {
			http.Error(w, sErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at_dummy",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     rawJWT,
		})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func TestOIDC_HappyPathAndSecurityNegatives(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	idp := newFakeOIDCIdP(t)
	u, _ := url.Parse(idp.srv.URL)
	portNum, _ := strconv.Atoi(u.Port())

	testClient, err := ssrf.NewClientForTests(ssrf.Options{
		Timeout:      5 * time.Second,
		AllowedPorts: map[uint16]struct{}{uint16(portNum): {}},
	}, ssrf.TestOptions{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStateStore()

	const (
		provID      = "prov-oidc-1"
		orgID       = "org-1"
		clientID    = "vigia-client-1"
		clientCred  = "vigia-secret-1"
		callbackURL = "https://vigia.example.ao/api/v1/auth/sso/oidc/prov-oidc-1/callback"
	)

	startAndParse := func() (state, nonce, challenge string) {
		t.Helper()
		authURL, sErr := StartOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, nil, callbackURL)
		if sErr != nil {
			t.Fatalf("StartOIDC: %v", sErr)
		}
		au, _ := url.Parse(authURL)
		return au.Query().Get("state"), au.Query().Get("nonce"), au.Query().Get("code_challenge")
	}

	// 1. Happy path + PKCE S256 check.
	state, nonce, challenge := startAndParse()
	idp.lastNonce = nonce
	idp.signWithRogue = false
	idp.nextClaims = func(n string) map[string]any {
		return map[string]any{
			"iss":            idp.srv.URL,
			"sub":            "oidc-user-42",
			"aud":            clientID,
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
			"iat":            time.Now().Unix(),
			"nonce":          n,
			"email":          "ana@corp.ao",
			"email_verified": true,
			"name":           "Ana Silva",
		}
	}
	got, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-ok", state)
	if err != nil {
		t.Fatalf("CompleteOIDC happy path failed: %v", err)
	}
	if got.Subject != "oidc-user-42" || got.Email != "ana@corp.ao" || !got.EmailVerified {
		t.Fatalf("unexpected identity: %+v", got)
	}
	// Verify PKCE S256 code_verifier matches code_challenge sent to IdP!
	sum := sha256.Sum256([]byte(idp.lastVerifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if wantChallenge != challenge {
		t.Fatalf("PKCE S256 mismatch: computed=%q sent=%q", wantChallenge, challenge)
	}

	// 2. State replay MUST fail with ErrReplayDetected.
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-ok", state); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replayed state expected ErrReplayDetected, got %v", err)
	}

	// 3. Forged RSA signature MUST fail.
	state, nonce, _ = startAndParse()
	idp.lastNonce = nonce
	idp.signWithRogue = true
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-rogue", state); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("forged signature expected ErrAuthFailed, got %v", err)
	}
	idp.signWithRogue = false

	// 4. Nonce mismatch MUST fail.
	state, _, _ = startAndParse()
	idp.lastNonce = "wrong-nonce"
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-nonce", state); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("nonce mismatch expected ErrAuthFailed, got %v", err)
	}

	// 5. Wrong audience MUST fail.
	state, nonce, _ = startAndParse()
	idp.lastNonce = nonce
	idp.nextClaims = func(n string) map[string]any {
		return map[string]any{
			"iss": idp.srv.URL, "sub": "u1", "aud": "other-client",
			"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": n,
			"email": "a@corp.ao", "email_verified": true,
		}
	}
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-aud", state); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong aud expected ErrAuthFailed, got %v", err)
	}

	// 6. Expired token MUST fail.
	state, nonce, _ = startAndParse()
	idp.lastNonce = nonce
	idp.nextClaims = func(n string) map[string]any {
		return map[string]any{
			"iss": idp.srv.URL, "sub": "u1", "aud": clientID,
			"exp": time.Now().Add(-5 * time.Minute).Unix(), "nonce": n,
			"email": "a@corp.ao", "email_verified": true,
		}
	}
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-exp", state); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expired token expected ErrAuthFailed, got %v", err)
	}

	// 7. email_verified=false MUST fail with ErrEmailNotVerified.
	state, nonce, _ = startAndParse()
	idp.lastNonce = nonce
	idp.nextClaims = func(n string) map[string]any {
		return map[string]any{
			"iss": idp.srv.URL, "sub": "u1", "aud": clientID,
			"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": n,
			"email": "a@corp.ao", "email_verified": false,
		}
	}
	if _, err := CompleteOIDC(ctx, testClient, store, provID, orgID, idp.srv.URL, clientID, clientCred, callbackURL, "code-unverified", state); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("email_verified=false expected ErrEmailNotVerified, got %v", err)
	}

	// 8. Production SSRF client MUST block metadata/loopback issuer!
	prodClient, err := ssrf.NewClient(ssrf.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StartOIDC(ctx, prodClient, store, provID, orgID, "http://169.254.169.254", clientID, nil, callbackURL); err == nil {
		t.Fatal("production SSRF client allowed metadata OIDC issuer")
	}
}

func tlsCertFromKey(key *rsa.PrivateKey, cert *x509.Certificate) tls.Certificate {
	return tls.Certificate{
		PrivateKey:  key,
		Certificate: [][]byte{cert.Raw},
		Leaf:        cert,
	}
}

func generateTestCert(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return key, cert, certPEM
}

func buildSignedSAMLResponse(
	t *testing.T,
	idpKey *rsa.PrivateKey,
	idpCert *x509.Certificate,
	idpEntityID, spEntityID, acsURL, inResponseTo, assertionID, email string,
	notOnOrAfter time.Time,
	sign bool,
) string {
	t.Helper()
	now := time.Now().UTC()
	resp := saml.Response{
		ID:           "resp_" + assertionID,
		InResponseTo: inResponseTo,
		Version:      "2.0",
		IssueInstant: now,
		Destination:  acsURL,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  idpEntityID,
		},
		Status: saml.Status{
			StatusCode: saml.StatusCode{Value: saml.StatusSuccess},
		},
		Assertion: &saml.Assertion{
			ID:           assertionID,
			IssueInstant: now,
			Version:      "2.0",
			Issuer: saml.Issuer{
				Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
				Value:  idpEntityID,
			},
			Subject: &saml.Subject{
				NameID: &saml.NameID{
					Format: string(saml.EmailAddressNameIDFormat),
					Value:  email,
				},
				SubjectConfirmations: []saml.SubjectConfirmation{
					{
						Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
						SubjectConfirmationData: &saml.SubjectConfirmationData{
							InResponseTo: inResponseTo,
							NotOnOrAfter: notOnOrAfter,
							Recipient:    acsURL,
						},
					},
				},
			},
			Conditions: &saml.Conditions{
				NotBefore:    now.Add(-1 * time.Minute),
				NotOnOrAfter: notOnOrAfter,
				AudienceRestrictions: []saml.AudienceRestriction{
					{
						Audience: saml.Audience{Value: spEntityID},
					},
				},
			},
			AuthnStatements: []saml.AuthnStatement{
				{
					AuthnInstant: now,
					SessionIndex: "sess_" + assertionID,
					AuthnContext: saml.AuthnContext{
						AuthnContextClassRef: &saml.AuthnContextClassRef{
							Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
						},
					},
				},
			},
			AttributeStatements: []saml.AttributeStatement{
				{
					Attributes: []saml.Attribute{
						{Name: "email", Values: []saml.AttributeValue{{Value: email}}},
						{Name: "displayName", Values: []saml.AttributeValue{{Value: "Carlos Mendes"}}},
					},
				},
			},
		},
	}

	if sign {
		keyStore := dsig.TLSCertKeyStore(tlsCertFromKey(idpKey, idpCert))
		signingCtx := dsig.NewDefaultSigningContext(keyStore)
		signingCtx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		assertionEl := resp.Assertion.Element()
		signedAssertion, err := signingCtx.SignEnveloped(assertionEl)
		if err != nil {
			t.Fatalf("SignEnveloped: %v", err)
		}
		sigEl := signedAssertion.ChildElements()[len(signedAssertion.ChildElements())-1]
		resp.Assertion.Signature = sigEl
	}

	doc := etree.NewDocument()
	doc.SetRoot(resp.Element())
	outBytes, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(outBytes)
}

func TestSAML2_CryptoSignatureReplayAndSecurityNegatives(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	idpKey, idpCert, idpCertPEM := generateTestCert(t, "idp.corp.ao")
	rogueKey, rogueCert, _ := generateTestCert(t, "rogue.attacker.io")

	const (
		provID      = "prov-saml-1"
		orgID       = "org-saml-1"
		idpEntityID = "https://idp.corp.ao/metadata"
		idpSSOURL   = "https://idp.corp.ao/sso"
		spEntityID  = "https://vigia.example.ao/api/v1/auth/sso/saml/prov-saml-1/metadata"
		acsStr      = "https://vigia.example.ao/api/v1/auth/sso/saml/prov-saml-1/acs"
	)
	acsURL, _ := url.Parse(acsStr)
	spPriv, spCert, err := GenerateSPKeyAndCert(spEntityID)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := BuildSAMLServiceProvider(spEntityID, acsStr, spEntityID, spPriv, spCert, idpEntityID, idpSSOURL, idpCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStateStore()

	// 1. Happy path: valid XML-DSig signed SAML assertion.
	_, reqID, err := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	if err != nil {
		t.Fatalf("StartSAML: %v", err)
	}
	validB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, spEntityID, acsStr, reqID, "assert_001", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), true)
	ident, err := CompleteSAML(ctx, sp, store, provID, orgID, validB64, *acsURL, time.Now().UTC())
	if err != nil {
		rawDec, _ := base64.StdEncoding.DecodeString(validB64)
		_, pErr := sp.ParseXMLResponse(rawDec, []string{reqID}, *acsURL)
		var ire *saml.InvalidResponseError
		if errors.As(pErr, &ire) {
			t.Fatalf("CompleteSAML happy path failed: %v (privateErr=%v)", err, ire.PrivateErr)
		}
		t.Fatalf("CompleteSAML happy path failed: %v", err)
	}
	if ident.Email != "carlos@corp.ao" || ident.Name != "Carlos Mendes" || ident.AssertionID != "assert_001" {
		t.Fatalf("unexpected SAML identity: %+v", ident)
	}

	// 2. Replaying the exact same SAMLResponse MUST fail (InResponseTo already consumed).
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, validB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replayed SAMLResponse expected ErrReplayDetected, got %v", err)
	}

	// 3. Replaying the same Assertion.ID under a fresh AuthnRequest MUST fail with ErrReplayDetected.
	_, reqID2, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	replayedAssertionB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, spEntityID, acsStr, reqID2, "assert_001", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), true)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, replayedAssertionB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replayed Assertion.ID expected ErrReplayDetected, got %v", err)
	}

	// 4. Tampered XML after signing MUST fail XML-DSig verification!
	_, reqID3, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	goodB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, spEntityID, acsStr, reqID3, "assert_003", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), true)
	rawGood, _ := base64.StdEncoding.DecodeString(goodB64)
	tampered := strings.Replace(string(rawGood), "carlos@corp.ao", "admin1@corp.ao", 1)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, base64.StdEncoding.EncodeToString([]byte(tampered)), *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered XML expected ErrAuthFailed, got %v", err)
	}

	// 5. Unsigned assertion MUST fail.
	_, reqID4, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	unsignedB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, spEntityID, acsStr, reqID4, "assert_004", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), false)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, unsignedB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("unsigned assertion expected ErrAuthFailed, got %v", err)
	}

	// 6. Assertion signed by a DIFFERENT IdP certificate (cross-tenant/rogue) MUST fail.
	_, reqID5, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	rogueB64 := buildSignedSAMLResponse(t, rogueKey, rogueCert, idpEntityID, spEntityID, acsStr, reqID5, "assert_005", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), true)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, rogueB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("rogue IdP certificate expected ErrAuthFailed, got %v", err)
	}

	// 7. Wrong Audience MUST fail.
	_, reqID6, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	wrongAudB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, "https://other-sp.example.com", acsStr, reqID6, "assert_006", "carlos@corp.ao", time.Now().UTC().Add(5*time.Minute), true)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, wrongAudB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong audience expected ErrAuthFailed, got %v", err)
	}

	// 8. Expired NotOnOrAfter MUST fail.
	_, reqID7, _ := StartSAML(ctx, sp, store, provID, orgID, idpSSOURL)
	expiredB64 := buildSignedSAMLResponse(t, idpKey, idpCert, idpEntityID, spEntityID, acsStr, reqID7, "assert_007", "carlos@corp.ao", time.Now().UTC().Add(-10*time.Minute), true)
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, expiredB64, *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expired assertion expected ErrAuthFailed, got %v", err)
	}

	// 9. XXE / DOCTYPE declaration MUST be rejected immediately.
	xxeXML := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Response InResponseTo="x">&xxe;</Response>`
	if _, err := CompleteSAML(ctx, sp, store, provID, orgID, base64.StdEncoding.EncodeToString([]byte(xxeXML)), *acsURL, time.Now().UTC()); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("XXE payload expected ErrAuthFailed, got %v", err)
	}
}
