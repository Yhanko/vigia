package sso

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	dnsRecordPrefix = "_vigia-sso."
	dnsValuePrefix  = "vigia-sso="
	dnsTimeout      = 5 * time.Second
)

var domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// Anybody can have an address at these providers, so no organization may own them.
var publicEmailDomains = map[string]struct{}{
	"gmail.com": {}, "googlemail.com": {}, "outlook.com": {}, "outlook.pt": {}, "hotmail.com": {}, "hotmail.co.uk": {},
	"hotmail.fr": {}, "live.com": {}, "live.com.pt": {}, "msn.com": {}, "yahoo.com": {}, "yahoo.com.br": {}, "yahoo.co.uk": {},
	"yahoo.fr": {}, "ymail.com": {}, "rocketmail.com": {}, "icloud.com": {}, "me.com": {}, "mac.com": {}, "aol.com": {},
	"proton.me": {}, "protonmail.com": {}, "pm.me": {}, "gmx.com": {}, "gmx.net": {}, "gmx.de": {}, "web.de": {}, "mail.com": {},
	"mail.ru": {}, "yandex.com": {}, "yandex.ru": {}, "zoho.com": {}, "zohomail.com": {}, "tutanota.com": {}, "tuta.io": {},
	"fastmail.com": {}, "hey.com": {}, "sapo.pt": {}, "sapo.ao": {}, "clix.pt": {}, "iol.pt": {}, "uol.com.br": {}, "bol.com.br": {},
	"terra.com.br": {}, "qq.com": {}, "163.com": {}, "126.com": {}, "free.fr": {}, "orange.fr": {}, "libero.it": {},
	"mailinator.com": {}, "yopmail.com": {}, "guerrillamail.com": {},
}

// normalizeDomain accepts a registrable domain or a subdomain of one.
func normalizeDomain(raw string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(d) > 253-len(dnsRecordPrefix) || !domainPattern.MatchString(d) {
		return "", &ValidationError{Field: "domain", Message: "must be a valid domain name such as example.com"}
	}
	// EffectiveTLDPlusOne fails for public suffixes: "co.ao", "github.io".
	if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil {
		return "", &ValidationError{Field: "domain", Message: "must not be a public suffix"}
	}
	if _, public := publicEmailDomains[d]; public {
		return "", &ValidationError{Field: "domain", Message: "public email providers cannot be used"}
	}
	return d, nil
}

func emailDomain(email string) string {
	_, d, _ := strings.Cut(email, "@")
	return d
}

// TXTResolver looks up DNS TXT records. *net.Resolver implements it.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// checkDNS reports whether the record exists. An error means that DNS could not
// answer, which says nothing about the domain.
func checkDNS(ctx context.Context, r TXTResolver, domain, token string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	// The final dot prevents the search domains of the host from being tried.
	records, err := r.LookupTXT(ctx, dnsRecordPrefix+domain+".")
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return false, nil
		}
		return false, ErrServiceUnavailable
	}
	want := []byte(dnsValuePrefix + token)
	for _, rec := range records {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(rec)), want) == 1 {
			return true, nil
		}
	}
	return false, nil
}
