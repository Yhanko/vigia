package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

type samlPendingState struct {
	ProviderID string `json:"provider_id"`
	OrgID      string `json:"org_id"`
	RequestID  string `json:"request_id"`
}

// ValidateSAMLConfig validates the IdP EntityID, HTTPS SSO URL, and X.509 PEM
// signing certificate for a SAML 2.0 provider (ADR-023 §2.1).
func ValidateSAMLConfig(idpEntityID, idpSSOURL, idpCertPEM string, requireHTTPS bool) error {
	if strings.TrimSpace(idpEntityID) == "" || len(idpEntityID) > 512 {
		return fmt.Errorf("%w: saml_idp_entity_id is required", ErrInvalidInput)
	}
	u, err := url.Parse(strings.TrimSpace(idpSSOURL))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid saml_idp_sso_url", ErrInvalidInput)
	}
	if requireHTTPS && u.Scheme != "https" {
		return fmt.Errorf("%w: saml_idp_sso_url must use https", ErrInvalidInput)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%w: invalid saml_idp_sso_url scheme", ErrInvalidInput)
	}
	if _, err := parseX509CertPEM(idpCertPEM); err != nil {
		return fmt.Errorf("%w: invalid saml_idp_cert_pem: %w", ErrInvalidInput, err)
	}
	return nil
}

// GenerateSPKeyAndCert generates a dedicated RSA-2048 key pair and X.509
// certificate for a tenant's SAML 2.0 Service Provider.
func GenerateSPKeyAndCert(spEntityID string) (privKeyPEM []byte, certPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   spEntityID,
			Organization: []string{"Vigia SSO SP"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	privKeyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	return privKeyPEM, certPEM, nil
}

// BuildSAMLServiceProvider constructs a strictly hardened *saml.ServiceProvider
// pinned to the tenant's configured IdP X.509 certificate, with SP-initiated
// flow enforced (AllowIDPInitiated = false).
func BuildSAMLServiceProvider(
	spEntityID, acsURLStr, metadataURLStr string,
	spPrivKeyPEM, spCertPEM []byte,
	idpEntityID, idpSSOURL, idpCertPEM string,
) (*saml.ServiceProvider, error) {
	acsURL, err := url.Parse(acsURLStr)
	if err != nil {
		return nil, err
	}
	metaURL, err := url.Parse(metadataURLStr)
	if err != nil {
		return nil, err
	}
	idpCert, err := parseX509CertPEM(idpCertPEM)
	if err != nil {
		return nil, err
	}
	var (
		spKey  *rsa.PrivateKey
		spCert *x509.Certificate
	)
	if len(spPrivKeyPEM) > 0 && len(spCertPEM) > 0 {
		spKey, err = parseRSAPrivateKeyPEM(spPrivKeyPEM)
		if err != nil {
			return nil, err
		}
		spCert, err = parseX509CertPEM(string(spCertPEM))
		if err != nil {
			return nil, err
		}
	}

	idpCertB64 := base64.StdEncoding.EncodeToString(idpCert.Raw)
	idpMeta := &saml.EntityDescriptor{
		EntityID: idpEntityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{
			{
				SSODescriptor: saml.SSODescriptor{
					RoleDescriptor: saml.RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors: []saml.KeyDescriptor{
							{
								Use: "signing",
								KeyInfo: saml.KeyInfo{
									X509Data: saml.X509Data{
										X509Certificates: []saml.X509Certificate{
											{Data: idpCertB64},
										},
									},
								},
							},
						},
					},
				},
				SingleSignOnServices: []saml.Endpoint{
					{
						Binding:  saml.HTTPRedirectBinding,
						Location: idpSSOURL,
					},
					{
						Binding:  saml.HTTPPostBinding,
						Location: idpSSOURL,
					},
				},
			},
		},
	}

	return &saml.ServiceProvider{
		EntityID:          spEntityID,
		Key:               spKey,
		Certificate:       spCert,
		MetadataURL:       *metaURL,
		AcsURL:            *acsURL,
		IDPMetadata:       idpMeta,
		AllowIDPInitiated: false,
		AuthnNameIDFormat: saml.EmailAddressNameIDFormat,
	}, nil
}

// StartSAML generates a SAML 2.0 AuthnRequest, stores its ID as a single-use
// InResponseTo challenge in StateStore (TTL 5 min), and returns the IdP
// HTTP-Redirect URL and request ID.
func StartSAML(
	ctx context.Context,
	sp *saml.ServiceProvider,
	store StateStore,
	providerID, orgID, idpSSOURL string,
) (redirectURL string, requestID string, err error) {
	if sp == nil || store == nil {
		return "", "", ErrServiceUnavailable
	}
	authReq, err := sp.MakeAuthenticationRequest(idpSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", fmt.Errorf("%w: failed to build SAML AuthnRequest", ErrAuthFailed)
	}
	relayState, err := randomURLToken(24)
	if err != nil {
		return "", "", err
	}
	pendingBytes, _ := json.Marshal(samlPendingState{
		ProviderID: providerID,
		OrgID:      orgID,
		RequestID:  authReq.ID,
	})
	if err := store.SaveAuthState(ctx, "saml:"+authReq.ID, pendingBytes, AuthStateTTL); err != nil {
		return "", "", err
	}
	u, err := authReq.Redirect(relayState, sp)
	if err != nil {
		return "", "", fmt.Errorf("%w: failed to encode SAML redirect", ErrAuthFailed)
	}
	return u.String(), authReq.ID, nil
}

// CompleteSAML validates a Base64-encoded SAML 2.0 Response:
//  1. Enforces payload size cap and rejects XML DOCTYPE/ENTITY (anti-XXE).
//  2. Extracts InResponseTo and atomically consumes the pending AuthnRequest ID.
//  3. Delegates XML-DSig / C14N cryptographic signature, Audience, Recipient,
//     Destination, NotBefore, and NotOnOrAfter verification strictly to
//     crewjam/saml (goxmldsig) pinned to the tenant's IdP X.509 certificate.
//  4. Enforces SAML Assertion.ID anti-replay via StateStore.RecordAssertionID.
func CompleteSAML(
	ctx context.Context,
	sp *saml.ServiceProvider,
	store StateStore,
	providerID, orgID string,
	rawSAMLResponseB64 string,
	acsURL url.URL,
	now time.Time,
) (VerifiedIdentity, error) {
	if sp == nil || store == nil {
		return VerifiedIdentity{}, ErrServiceUnavailable
	}
	if len(rawSAMLResponseB64) == 0 || len(rawSAMLResponseB64) > MaxSAMLResponseB64 {
		return VerifiedIdentity{}, fmt.Errorf("%w: invalid SAMLResponse size", ErrAuthFailed)
	}

	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rawSAMLResponseB64))
	if err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: invalid base64 SAMLResponse", ErrAuthFailed)
	}
	if containsForbiddenXMLConstruct(rawXML) {
		return VerifiedIdentity{}, fmt.Errorf("%w: forbidden XML DOCTYPE or ENTITY declaration", ErrAuthFailed)
	}

	// Peek InResponseTo attribute from root Response element so we can consume
	// the exact single-use pending AuthnRequest ID before verifying.
	inResponseTo, err := extractInResponseTo(rawXML)
	if err != nil || inResponseTo == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: missing InResponseTo (SP-initiated SAML required)", ErrAuthFailed)
	}

	rawPending, ok, err := store.ConsumeAuthState(ctx, "saml:"+inResponseTo)
	if err != nil {
		return VerifiedIdentity{}, err
	}
	if !ok {
		return VerifiedIdentity{}, fmt.Errorf("%w: unknown or already used SAML InResponseTo", ErrReplayDetected)
	}
	var pending samlPendingState
	if err := json.Unmarshal(rawPending, &pending); err != nil {
		return VerifiedIdentity{}, ErrAuthFailed
	}
	if pending.ProviderID != providerID || pending.OrgID != orgID || pending.RequestID != inResponseTo {
		return VerifiedIdentity{}, fmt.Errorf("%w: SAML request state mismatch", ErrAuthFailed)
	}

	// Full cryptographic XML-DSig verification + conditions/audience/recipient/time validation.
	assertion, err := sp.ParseXMLResponse(rawXML, []string{pending.RequestID}, acsURL)
	if err != nil {
		return VerifiedIdentity{}, fmt.Errorf("%w: SAML response cryptographic or claim validation failed", ErrAuthFailed)
	}
	if assertion == nil || strings.TrimSpace(assertion.ID) == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: missing verified SAML assertion", ErrAuthFailed)
	}

	// Anti-replay: reject any reused Assertion.ID until NotOnOrAfter + 5m.
	var notOnOrAfter time.Time
	if assertion.Conditions != nil && !assertion.Conditions.NotOnOrAfter.IsZero() {
		notOnOrAfter = assertion.Conditions.NotOnOrAfter
	} else {
		notOnOrAfter = now.Add(10 * time.Minute)
	}
	replayTTL := time.Until(notOnOrAfter) + 5*time.Minute
	if replayTTL < 5*time.Minute {
		replayTTL = 5 * time.Minute
	}
	alreadySeen, err := store.RecordAssertionID(ctx, providerID+":"+assertion.ID, replayTTL)
	if err != nil {
		return VerifiedIdentity{}, err
	}
	if alreadySeen {
		return VerifiedIdentity{}, fmt.Errorf("%w: SAML assertion replay detected", ErrReplayDetected)
	}

	subject, email, name := extractSAMLIdentity(assertion)
	if subject == "" || email == "" {
		return VerifiedIdentity{}, fmt.Errorf("%w: SAML assertion missing NameID or email attribute", ErrAuthFailed)
	}

	return VerifiedIdentity{
		Subject:       subject,
		Email:         strings.ToLower(email),
		EmailVerified: true, // Enterprise SAML IdP asserts verified corporate email
		Name:          name,
		AssertionID:   assertion.ID,
		NotOnOrAfter:  notOnOrAfter,
	}, nil
}

func containsForbiddenXMLConstruct(raw []byte) bool {
	upper := bytes.ToUpper(raw)
	return bytes.Contains(upper, []byte("<!DOCTYPE")) || bytes.Contains(upper, []byte("<!ENTITY"))
}

func extractInResponseTo(rawXML []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(rawXML)) //nolint:gosec // G709: DOCTYPE/ENTITY already rejected, Entity map empty, size capped by MaxSAMLResponseB64
	dec.Strict = true
	dec.Entity = map[string]string{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		if se, ok := tok.(xml.StartElement); ok {
			for _, attr := range se.Attr {
				if attr.Name.Local == "InResponseTo" {
					return strings.TrimSpace(attr.Value), nil
				}
			}
			return "", nil
		}
	}
}

func extractSAMLIdentity(a *saml.Assertion) (subject, email, name string) {
	if a.Subject != nil && a.Subject.NameID != nil {
		subject = strings.TrimSpace(a.Subject.NameID.Value)
		if strings.Contains(subject, "@") {
			email = subject
		}
	}
	for _, stmt := range a.AttributeStatements {
		for _, attr := range stmt.Attributes {
			if len(attr.Values) == 0 {
				continue
			}
			val := strings.TrimSpace(attr.Values[0].Value)
			if val == "" {
				continue
			}
			lowerName := strings.ToLower(attr.Name)
			switch lowerName {
			case "email", "mail", "emailaddress",
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
				"urn:oid:0.9.2342.19200300.100.1.3":
				if email == "" {
					email = val
				}
			case "name", "displayname", "cn",
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
				"http://schemas.microsoft.com/identity/claims/displayname":
				if name == "" {
					name = val
				}
			}
		}
	}
	return subject, email, name
}

func parseX509CertPEM(rawPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(rawPEM)))
	if block == nil {
		return nil, fmt.Errorf("missing PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseRSAPrivateKeyPEM(rawPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(bytes.TrimSpace(rawPEM))
	if block == nil {
		return nil, fmt.Errorf("missing private key PEM block")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	kAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := kAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("SP key is not RSA")
	}
	return rsaKey, nil
}
