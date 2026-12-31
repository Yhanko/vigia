package saml

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Yhanko/vigia/internal/modules/sso/idp"
)

const (
	testSP    = "https://vigia.test/saml/sp"
	testACS   = "https://vigia.test/api/v1/auth/sso/saml/acs"
	testIDP   = "https://idp.test/metadata"
	testReqID = "id-request-1"
)

var testNow = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

type signer struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func newSigner(t *testing.T, bits int) signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return signer{key: key, cert: cert}
}

func (s signer) sign(t *testing.T, el *etree.Element, method string) *etree.Element {
	t.Helper()
	ctx, err := dsig.NewSigningContext(s.key, [][]byte{s.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	out, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	// SignEnveloped attaches the signature without setting its parent; parsing
	// again gives a tree that tests can rearrange.
	doc := etree.NewDocument()
	doc.SetRoot(out)
	raw, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, raw)
}

type fields struct {
	assertionID, issuer, audience, recipient, destination, inResponseTo string
	nameID, nameIDFormat, status                                        string
	attributes                                                          [][2]string
	issued                                                              time.Time
}

func defaults() fields {
	return fields{
		assertionID: "a-1", issuer: testIDP, audience: testSP, recipient: testACS, destination: testACS,
		inResponseTo: testReqID, nameID: "user-42", nameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
		status:     "urn:oasis:names:tc:SAML:2.0:status:Success",
		attributes: [][2]string{{"email", "Ana@Example.com"}, {"displayName", "Ana Silva"}}, issued: testNow,
	}
}

func parse(t *testing.T, s string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(s); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

func (f fields) assertion(t *testing.T) *etree.Element {
	t.Helper()
	ts := func(d time.Duration) string { return f.issued.Add(d).Format(time.RFC3339) }
	var attrs strings.Builder
	for _, a := range f.attributes {
		fmt.Fprintf(&attrs, `<saml:Attribute Name="%s"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>`, a[0], a[1])
	}
	return parse(t, fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer>`+
		`<saml:Subject><saml:NameID Format="%s">%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`+
		`<saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`+
		`<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`+
		`<saml:AttributeStatement>%s</saml:AttributeStatement></saml:Assertion>`,
		f.assertionID, ts(0), f.issuer, f.nameIDFormat, f.nameID, f.inResponseTo, f.recipient, ts(5*time.Minute),
		ts(0), ts(5*time.Minute), f.audience, ts(0), attrs.String()))
}

func (f fields) response(t *testing.T, children ...*etree.Element) *etree.Element {
	t.Helper()
	el := parse(t, fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">`+
		`<saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status></samlp:Response>`,
		f.issued.Format(time.RFC3339), f.destination, f.inResponseTo, f.issuer, f.status))
	for _, c := range children {
		el.AddChild(c)
	}
	return el
}

func encode(t *testing.T, el *etree.Element) string {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el)
	b, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newClient(t *testing.T, certs ...*x509.Certificate) *Client {
	t.Helper()
	c, err := New(Config{SPEntityID: testSP, ACSURL: testACS, IDPEntityID: testIDP, IDPSSOURL: "https://idp.test/sso?tenant=1", Certificates: certs},
		func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func accept(string, time.Time) error { return nil }

func TestVerifyAcceptsSignedAssertionOrResponse(t *testing.T) {
	old, s := newSigner(t, 2048), newSigner(t, 2048)
	c := newClient(t, old.cert, s.cert) // rotation: two certificates
	f := defaults()
	for name, el := range map[string]*etree.Element{
		"assertion": f.response(t, s.sign(t, f.assertion(t), dsig.RSASHA256SignatureMethod)),
		"response":  s.sign(t, f.response(t, f.assertion(t)), dsig.RSASHA256SignatureMethod),
	} {
		t.Run(name, func(t *testing.T) {
			var gotID string
			got, err := c.Verify(encode(t, el), testReqID, func(id string, exp time.Time) error {
				gotID = id
				if !exp.After(testNow) {
					t.Errorf("replay entry expires at %v", exp)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			want := idp.Identity{Subject: "user-42", Email: "ana@example.com", Name: "Ana Silva", AuthenticatedAt: testNow}
			if got != want || gotID != "a-1" {
				t.Fatalf("got %+v, assertion %q", got, gotID)
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	s, other := newSigner(t, 2048), newSigner(t, 2048)
	c := newClient(t, s.cert)
	const sha256 = dsig.RSASHA256SignatureMethod
	signed := func(mut func(*fields)) func(*testing.T) *etree.Element {
		return func(t *testing.T) *etree.Element {
			f := defaults()
			mut(&f)
			return f.response(t, s.sign(t, f.assertion(t), sha256))
		}
	}
	forged := func(t *testing.T) *etree.Element {
		f := defaults()
		f.assertionID, f.nameID = "a-evil", "admin"
		f.attributes = [][2]string{{"email", "admin@example.com"}}
		return f.assertion(t)
	}
	good := func(t *testing.T) *etree.Element { return s.sign(t, defaults().assertion(t), sha256) }

	tests := map[string]func(*testing.T) *etree.Element{
		"unsigned": func(t *testing.T) *etree.Element { f := defaults(); return f.response(t, f.assertion(t)) },
		"other key": func(t *testing.T) *etree.Element {
			f := defaults()
			return f.response(t, other.sign(t, f.assertion(t), sha256))
		},
		"sha1": func(t *testing.T) *etree.Element {
			f := defaults()
			return f.response(t, s.sign(t, f.assertion(t), dsig.RSASHA1SignatureMethod))
		},
		"changed after signing": func(t *testing.T) *etree.Element {
			a := good(t)
			a.FindElement(".//NameID").SetText("admin")
			return defaults().response(t, a)
		},
		"wrapping, forged first":  func(t *testing.T) *etree.Element { return defaults().response(t, forged(t), good(t)) },
		"wrapping, forged second": func(t *testing.T) *etree.Element { return defaults().response(t, good(t), forged(t)) },
		"wrapping, signed inside forged": func(t *testing.T) *etree.Element {
			evil := forged(t)
			evil.AddChild(good(t))
			return defaults().response(t, evil)
		},
		"wrapping, signature moved to forged": func(t *testing.T) *etree.Element {
			a, evil := good(t), forged(t)
			sig := a.FindElement("./Signature")
			a.RemoveChild(sig)
			sig.CreateElement("ds:Object").AddChild(a)
			evil.AddChild(sig)
			return defaults().response(t, evil)
		},
		"wrapping, same ID": func(t *testing.T) *etree.Element {
			evil := forged(t)
			evil.CreateAttr("ID", "a-1")
			return defaults().response(t, evil, good(t))
		},
		"two signed assertions": func(t *testing.T) *etree.Element {
			f := defaults()
			f.assertionID = "a-2"
			return s.sign(t, defaults().response(t, defaults().assertion(t), f.assertion(t)), sha256)
		},
		"other request":      signed(func(f *fields) { f.inResponseTo = "id-other" }),
		"idp initiated":      signed(func(f *fields) { f.inResponseTo = "" }),
		"other audience":     signed(func(f *fields) { f.audience = "https://other.test" }),
		"other recipient":    signed(func(f *fields) { f.recipient = "https://other.test/acs" }),
		"other destination":  signed(func(f *fields) { f.destination = "https://other.test/acs" }),
		"other issuer":       signed(func(f *fields) { f.issuer = "https://evil.test" }),
		"expired":            signed(func(f *fields) { f.issued = testNow.Add(-10 * time.Minute) }),
		"from the future":    signed(func(f *fields) { f.issued = testNow.Add(3 * time.Minute) }),
		"failure status":     signed(func(f *fields) { f.status = "urn:oasis:names:tc:SAML:2.0:status:Responder" }),
		"transient NameID":   signed(func(f *fields) { f.nameIDFormat = nameIDTransient }),
		"empty NameID":       signed(func(f *fields) { f.nameID = "" }),
		"no email":           signed(func(f *fields) { f.attributes = nil }),
		"two emails":         signed(func(f *fields) { f.attributes = append(f.attributes, [2]string{"email", "b@example.com"}) }),
		"email with display": signed(func(f *fields) { f.attributes = [][2]string{{"email", "Ana &lt;ana@example.com&gt;"}} }),
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := c.Verify(encode(t, build(t)), testReqID, accept)
			if !errors.Is(err, idp.ErrRejected) {
				t.Fatalf("got %+v, %v; want ErrRejected", got, err)
			}
			if got != (idp.Identity{}) {
				t.Fatalf("identity returned with an error: %+v", got)
			}
		})
	}
}

// A comment inside NameID must not truncate the value (CVE-2017-11427 family):
// it is not part of the canonical form, so the signature stays valid.
func TestVerifyCommentInNameID(t *testing.T) {
	s := newSigner(t, 2048)
	f := defaults()
	f.nameID = "admin@example.com.evil.test"
	a := s.sign(t, f.assertion(t), dsig.RSASHA256SignatureMethod)
	id := a.FindElement(".//NameID")
	id.SetText("admin@example.com")
	id.CreateComment("x")
	id.CreateText(".evil.test")
	got, err := newClient(t, s.cert).Verify(encode(t, f.response(t, a)), testReqID, accept)
	if err == nil && got.Subject != f.nameID {
		t.Fatalf("subject truncated to %q", got.Subject)
	}
}

func TestVerifyReplayAndMalformedInput(t *testing.T) {
	s := newSigner(t, 2048)
	c, f := newClient(t, s.cert), defaults()
	resp := encode(t, f.response(t, s.sign(t, f.assertion(t), dsig.RSASHA256SignatureMethod)))
	seen := map[string]bool{}
	consume := func(id string, _ time.Time) error {
		if seen[id] {
			return errors.New("seen")
		}
		seen[id] = true
		return nil
	}
	if _, err := c.Verify(resp, testReqID, consume); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(resp, testReqID, consume); !errors.Is(err, idp.ErrRejected) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := c.Verify(resp, "", accept); err == nil {
		t.Fatal("accepted without a request ID")
	}
	if _, err := c.Verify(resp, testReqID, nil); err == nil {
		t.Fatal("accepted without a replay store")
	}
	doctype := `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:Response>`
	for name, in := range map[string]string{
		"empty": "", "not base64": "%%%", "not xml": base64.StdEncoding.EncodeToString([]byte("hello")),
		"entity": base64.StdEncoding.EncodeToString([]byte(doctype)),
		"large":  strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxResponseBytes)+4),
	} {
		if _, err := c.Verify(in, testReqID, accept); !errors.Is(err, idp.ErrRejected) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "root:") {
			t.Errorf("%s: external entity was read", name)
		}
	}
}

func TestAuthURL(t *testing.T) {
	c := newClient(t, newSigner(t, 2048).cert)
	loc, id, err := c.AuthURL("relay-token", true)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if id == "" || u.Host != "idp.test" || q.Get("tenant") != "1" || q.Get("RelayState") != "relay-token" || q.Get("SAMLRequest") == "" {
		t.Fatalf("unexpected location %s (id %q)", loc, id)
	}
	if _, _, err := c.AuthURL(strings.Repeat("x", 81), false); err == nil {
		t.Fatal("accepted a RelayState over 80 bytes")
	}
}

func TestParseCertificatesAndNew(t *testing.T) {
	toPEM := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	strong := newSigner(t, 2048)
	good := toPEM("CERTIFICATE", strong.cert.Raw)
	weak := toPEM("CERTIFICATE", newSigner(t, 1024).cert.Raw)
	keyDER, err := x509.MarshalPKCS8PrivateKey(strong.key)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2)}
	ecDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		in   string
		want int
	}{
		"one": {good, 1}, "ec and rsa": {good + toPEM("CERTIFICATE", ecDER), 2}, "empty": {"", 0}, "weak RSA": {weak, 0},
		"private key": {toPEM("PRIVATE KEY", keyDER), 0}, "garbage after": {good + "junk", 0}, "too many": {strings.Repeat(good, 5), 0},
		"bad der": {toPEM("CERTIFICATE", []byte("x")), 0},
	} {
		got, err := ParseCertificates(tc.in)
		if len(got) != tc.want || (err == nil) != (tc.want > 0) {
			t.Errorf("%s: %d certificates, %v", name, len(got), err)
		}
	}
	base := Config{SPEntityID: testSP, ACSURL: testACS, IDPEntityID: testIDP, IDPSSOURL: "https://idp.test", Certificates: []*x509.Certificate{strong.cert}}
	for name, mut := range map[string]func(*Config){
		"http": func(c *Config) { c.IDPSSOURL = "http://idp.test" }, "no certs": func(c *Config) { c.Certificates = nil },
		"no issuer": func(c *Config) { c.IDPEntityID = "" }, "bad acs": func(c *Config) { c.ACSURL = "/acs" },
	} {
		cfg := base
		mut(&cfg)
		if _, err := New(cfg, time.Now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(base, nil); err == nil {
		t.Error("nil clock accepted")
	}
}
