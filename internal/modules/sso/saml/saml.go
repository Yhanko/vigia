// Package saml authenticates users with the SAML 2.0 web browser SSO profile,
// service provider initiated only (ADR-040 §3.5). XML signatures are verified
// by crewjam/saml.
package saml

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/url"
	"strings"
	"time"

	crewjam "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Yhanko/vigia/internal/modules/sso/idp"
)

const (
	// MaxResponseBytes bounds the decoded SAMLResponse.
	MaxResponseBytes = 256 << 10

	clockSkew       = time.Minute
	maxIssueDelay   = 5 * time.Minute
	maxCertificates = 4
	minRSABits      = 2048
	nameIDTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	nameIDEmail     = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
)

// Attribute names used by the common identity providers.
var (
	emailAttributes = []string{"email", "mail", "emailaddress", "urn:oid:0.9.2342.19200300.100.1.3",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"}
	nameAttributes = []string{"name", "displayname", "cn", "urn:oid:2.16.840.1.113730.3.1.241",
		"http://schemas.microsoft.com/identity/claims/displayname"}
)

// Config identifies one SAML connection. It is filled in by hand: metadata is
// never fetched from a URL.
type Config struct {
	SPEntityID   string
	ACSURL       string
	IDPEntityID  string
	IDPSSOURL    string
	Certificates []*x509.Certificate
}

// ConsumeFunc records an assertion ID until expiresAt. It returns an error if
// the ID was already recorded or cannot be recorded.
type ConsumeFunc func(assertionID string, expiresAt time.Time) error

// Client validates the responses of one identity provider.
type Client struct {
	cfg   Config
	acs   url.URL
	idpMD *crewjam.EntityDescriptor
	now   func() time.Time
}

// ParseCertificates reads up to four PEM certificates with a strong key.
func ParseCertificates(pemData string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("saml: only certificates are accepted")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("saml: invalid certificate")
		}
		switch k := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if k.N.BitLen() < minRSABits {
				return nil, errors.New("saml: RSA key must have at least 2048 bits")
			}
		case *ecdsa.PublicKey:
			if k.Curve.Params().BitSize < 256 {
				return nil, errors.New("saml: elliptic curve is too small")
			}
		default:
			return nil, errors.New("saml: unsupported key type")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 || len(certs) > maxCertificates || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("saml: between 1 and 4 PEM certificates are required")
	}
	return certs, nil
}

// New validates cfg and builds a Client.
func New(cfg Config, now func() time.Time) (*Client, error) {
	if now == nil {
		return nil, errors.New("saml: clock is required")
	}
	acs, err := url.Parse(cfg.ACSURL)
	if err != nil || !acs.IsAbs() || acs.Host == "" {
		return nil, errors.New("saml: invalid ACS URL")
	}
	if cfg.SPEntityID == "" || cfg.IDPEntityID == "" || len(cfg.IDPEntityID) > 1024 {
		return nil, errors.New("saml: entity IDs are required")
	}
	if _, err := idp.ValidateHTTPSURL(cfg.IDPSSOURL); err != nil {
		return nil, errors.New("saml: SSO URL must use https")
	}
	if len(cfg.Certificates) == 0 || len(cfg.Certificates) > maxCertificates {
		return nil, errors.New("saml: between 1 and 4 certificates are required")
	}
	keys := make([]crewjam.KeyDescriptor, 0, len(cfg.Certificates))
	for _, c := range cfg.Certificates {
		keys = append(keys, crewjam.KeyDescriptor{Use: "signing", KeyInfo: crewjam.KeyInfo{X509Data: crewjam.X509Data{
			X509Certificates: []crewjam.X509Certificate{{Data: base64.StdEncoding.EncodeToString(c.Raw)}},
		}}})
	}
	return &Client{cfg: cfg, acs: *acs, now: now, idpMD: &crewjam.EntityDescriptor{
		EntityID: cfg.IDPEntityID,
		IDPSSODescriptors: []crewjam.IDPSSODescriptor{{
			SSODescriptor: crewjam.SSODescriptor{RoleDescriptor: crewjam.RoleDescriptor{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol", KeyDescriptors: keys,
			}},
			SingleSignOnServices: []crewjam.Endpoint{{Binding: crewjam.HTTPRedirectBinding, Location: cfg.IDPSSOURL}},
		}},
	}}, nil
}

func (c *Client) provider() *crewjam.ServiceProvider {
	return &crewjam.ServiceProvider{
		EntityID:                c.cfg.SPEntityID,
		AcsURL:                  c.acs,
		IDPMetadata:             c.idpMD,
		AuthnNameIDFormat:       crewjam.UnspecifiedNameIDFormat,
		Clock:                   dsig.NewFakeClockAt(c.now()),
		MaxClockSkew:            clockSkew,
		MaxIssueDelay:           maxIssueDelay,
		RejectSHA1Signatures:    true,
		RejectUnknownConditions: true,
		RejectCBCEncryption:     true,
		LimitRelayStateLength:   true,
		AllowIDPInitiated:       false,
		// Customers pin the certificate itself, and many IdPs keep using it past
		// its end date; expiry is shown in the settings instead.
		IgnoreCertificateExpiry: true,
	}
}

// AuthURL returns where to send the browser and the request ID that the response
// must answer. relayState is an opaque token of at most 80 bytes.
func (c *Client) AuthURL(relayState string, forceLogin bool) (location, requestID string, err error) {
	sp := c.provider()
	if forceLogin {
		sp.ForceAuthn = &forceLogin
	}
	req, err := sp.MakeAuthenticationRequest(c.cfg.IDPSSOURL, crewjam.HTTPRedirectBinding, crewjam.HTTPPostBinding)
	if err != nil {
		return "", "", errors.New("saml: cannot build the authentication request")
	}
	u, err := req.Redirect(relayState, sp)
	if err != nil {
		return "", "", errors.New("saml: cannot encode the authentication request")
	}
	return u.String(), req.ID, nil
}

type replayCache struct {
	consume ConsumeFunc
	ids     []string
}

func (r *replayCache) Consume(id string, expiresAt time.Time) error {
	r.ids = append(r.ids, id)
	if len(r.ids) > 1 {
		return errors.New("more than one assertion")
	}
	return r.consume(id, expiresAt)
}

// Verify validates the SAMLResponse form value answering requestID.
func (c *Client) Verify(samlResponse, requestID string, consume ConsumeFunc) (idp.Identity, error) {
	if requestID == "" || consume == nil {
		return idp.Identity{}, errors.New("saml: request ID and replay store are required")
	}
	if len(samlResponse) > base64.StdEncoding.EncodedLen(MaxResponseBytes) {
		return idp.Identity{}, idp.Reject("response too large", nil)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(samlResponse), ""))
	if err != nil {
		return idp.Identity{}, idp.Reject("response is not base64", nil)
	}
	sp := c.provider()
	sp.ReplayCache = &replayCache{consume: consume}
	a, err := sp.ParseXMLResponse(raw, []string{requestID}, c.acs)
	if err != nil {
		var invalid *crewjam.InvalidResponseError
		if errors.As(err, &invalid) {
			err = invalid.PrivateErr // the outer error carries the whole response
		}
		return idp.Identity{}, idp.Reject("response verification", err)
	}
	if a.Subject == nil || a.Subject.NameID == nil {
		return idp.Identity{}, idp.Reject("no NameID", nil)
	}
	nameID := a.Subject.NameID
	if nameID.Format == nameIDTransient {
		// It changes at every login, so it cannot identify an account.
		return idp.Identity{}, idp.Reject("transient NameID", nil)
	}
	email, err := attribute(a, emailAttributes)
	if err != nil {
		return idp.Identity{}, err
	}
	if email == "" && (nameID.Format == nameIDEmail || strings.Contains(nameID.Value, "@")) {
		email = nameID.Value
	}
	name, err := attribute(a, nameAttributes)
	if err != nil {
		return idp.Identity{}, err
	}
	id, err := idp.NewIdentity(nameID.Value, email, name)
	if err == nil && len(a.AuthnStatements) == 1 {
		id.AuthenticatedAt = a.AuthnStatements[0].AuthnInstant.UTC()
	}
	return id, err
}

// attribute returns the value of the first known attribute. Several different
// values are refused instead of silently choosing one.
func attribute(a *crewjam.Assertion, names []string) (string, error) {
	for _, want := range names {
		var found string
		for _, st := range a.AttributeStatements {
			for _, at := range st.Attributes {
				if !strings.EqualFold(at.Name, want) && !strings.EqualFold(at.FriendlyName, want) {
					continue
				}
				for _, v := range at.Values {
					value := strings.TrimSpace(v.Value)
					if found != "" && value != "" && value != found {
						return "", idp.Reject("ambiguous attribute", nil)
					}
					if value != "" {
						found = value
					}
				}
			}
		}
		if found != "" {
			return found, nil
		}
	}
	return "", nil
}
