package ssrf

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// DefaultAllowedHTTPPorts lists the only HTTP(S) ports permitted by ADR-012 §3.2.
var DefaultAllowedHTTPPorts = map[uint16]struct{}{
	80:   {},
	443:  {},
	8080: {},
	8443: {},
}

// blockedPrefixes covers every non-public, special-purpose, private, link-local,
// metadata, CGNAT, documentation, benchmarking, multicast, reserved, and
// IPv4-embedded-in-IPv6 range required by ADR-012 §3.2.
var blockedPrefixes = mustParsePrefixes(
	// IPv4
	"0.0.0.0/8",       // "this network" / unspecified (RFC 1122)
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // RFC 6598 Shared Address Space (CGNAT)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1 documentation
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking (RFC 2544)
	"198.51.100.0/24", // TEST-NET-2 documentation
	"203.0.113.0/24",  // TEST-NET-3 documentation
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved (Class E + broadcast 255.255.255.255)

	// IPv6
	"::/128",         // Unspecified
	"::1/128",        // Loopback
	"::/96",          // Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
	"::ffff:0:0/96",  // IPv4-mapped IPv6 (also unmapped explicitly below)
	"64:ff9b::/96",   // RFC 6052 Well-Known NAT64
	"64:ff9b:1::/48", // RFC 8215 Local-Use NAT64
	"100::/64",       // Discard-Only (RFC 6666)
	"2001::/32",      // Teredo (RFC 4380)
	"2001:2::/48",    // Benchmarking (RFC 5180)
	"2001:10::/28",   // ORCHID
	"2001:20::/28",   // ORCHIDv2
	"2001:db8::/32",  // Documentation (RFC 3849)
	"2002::/16",      // 6to4 (RFC 3056)
	"3fff::/20",      // Documentation (RFC 9637)
	"5f00::/16",      // Segment routing (RFC 9602)
	"fc00::/7",       // Unique Local Addresses (ULA)
	"fe80::/10",      // Link-local
	"fec0::/10",      // Deprecated site-local
	"ff00::/8",       // Multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsBlockedAddr reports whether addr is disallowed as an outbound destination
// under ADR-012 §3.2. When allowLoopback is true (test-only constructor),
// 127.0.0.0/8 and ::1 are permitted while all other blocked ranges stay denied.
func IsBlockedAddr(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	// Strip any IPv6 zone identifier (e.g. fe80::1%eth0) before checking.
	if addr.Zone() != "" {
		return true
	}
	if addr.Is4In6() {
		unmapped := addr.Unmap()
		if allowLoopback && unmapped.IsLoopback() {
			return false
		}
		// Even for public IPv4 inside ::ffff:0:0/96, ADR-012 §3.2 blocks
		// IPv4-embedded-in-IPv6 forms outright.
		return true
	}
	if allowLoopback && addr.IsLoopback() {
		return false
	}
	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// URLOptions controls URL validation at the boundary.
type URLOptions struct {
	RequireHTTPS  bool
	AllowedPorts  map[uint16]struct{}
	allowLoopback bool
	allowAnyPort  bool
}

// ValidateURL parses and strictly validates rawURL per ADR-012 §3.2.
// Returns the parsed URL, normalized host (without brackets), and numeric port.
func ValidateURL(rawURL string, opts URLOptions) (*url.URL, string, uint16, error) {
	if rawURL == "" || len(rawURL) > 2048 {
		return nil, "", 0, &Error{Code: CodeInvalidURL, Message: "url is empty or exceeds maximum length"}
	}
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] <= 0x1f || rawURL[i] == 0x7f {
			return nil, "", 0, &Error{Code: CodeInvalidURL, Message: "url contains control characters"}
		}
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", 0, &Error{Code: CodeInvalidURL, Message: "malformed url", Err: err}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", 0, &Error{Code: CodeBlockedScheme, Message: "only http and https schemes are allowed"}
	}
	if opts.RequireHTTPS && scheme != "https" {
		return nil, "", 0, &Error{Code: CodeBlockedScheme, Message: "https is required"}
	}
	if u.User != nil {
		return nil, "", 0, &Error{Code: CodeInvalidURL, Message: "userinfo is not allowed in url"}
	}
	if u.Host == "" {
		return nil, "", 0, &Error{Code: CodeInvalidURL, Message: "url host is required"}
	}

	host := u.Hostname()
	if err := ValidateHost(host, opts.allowLoopback); err != nil {
		return nil, "", 0, err
	}

	var port uint16
	if ps := u.Port(); ps != "" {
		p64, pErr := strconv.ParseUint(ps, 10, 16)
		if pErr != nil || p64 == 0 {
			return nil, "", 0, &Error{Code: CodeBlockedPort, Message: "invalid port"}
		}
		port = uint16(p64)
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}

	if !opts.allowAnyPort {
		allowedPorts := opts.AllowedPorts
		if len(allowedPorts) == 0 {
			allowedPorts = DefaultAllowedHTTPPorts
		}
		if _, ok := allowedPorts[port]; !ok {
			return nil, "", 0, &Error{Code: CodeBlockedPort, Message: "destination port is not allowed"}
		}
	}

	return u, host, port, nil
}

// ValidateHost validates a hostname or IP literal before DNS resolution,
// rejecting obfuscated numeric IP encodings (decimal, octal, hex, abbreviated)
// and blocked IP literals/localhost names (ADR-012 §3.2).
func ValidateHost(host string, allowLoopback bool) error {
	if host == "" || len(host) > 253 {
		return &Error{Code: CodeInvalidURL, Message: "host is empty or too long"}
	}
	if strings.ContainsAny(host, " \t\r\n/@\\") {
		return &Error{Code: CodeInvalidURL, Message: "host contains invalid characters"}
	}
	// Strip IPv6 zone suffixes if any leaked past Hostname().
	if strings.Contains(host, "%") {
		return &Error{Code: CodeInvalidURL, Message: "host contains zone or percent encoding"}
	}

	trimmed := strings.TrimSuffix(strings.ToLower(host), ".")
	if trimmed == "" {
		return &Error{Code: CodeInvalidURL, Message: "host is empty"}
	}

	// Block localhost names explicitly unless test loopback is enabled.
	if trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost") || trimmed == "localhost.localdomain" {
		if allowLoopback {
			return nil
		}
		return &Error{Code: CodeBlockedAddress, Message: "localhost destination is blocked"}
	}

	// Reject obfuscated IPv4 literals (decimal 2130706433, hex 0x7f000001,
	// octal 0177.0.0.1, abbreviated 127.1 / 127.0.1) before DNS sees them.
	if isObfuscatedIPLiteral(trimmed) {
		return &Error{Code: CodeInvalidURL, Message: "obfuscated IP address literal is not allowed"}
	}

	// Canonical IPv4 or IPv6 literal: validate immediately without DNS.
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if IsBlockedAddr(addr, allowLoopback) {
			return &Error{Code: CodeBlockedAddress, Message: "destination IP address is blocked"}
		}
		return nil
	}

	// If it contains ':' outside a valid IPv6 literal, it is malformed.
	if strings.Contains(trimmed, ":") {
		return &Error{Code: CodeInvalidURL, Message: "malformed IPv6 host literal"}
	}

	// Basic DNS label syntax validation.
	labels := strings.Split(trimmed, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return &Error{Code: CodeInvalidURL, Message: "invalid DNS label length"}
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return &Error{Code: CodeInvalidURL, Message: "invalid DNS label hyphen"}
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return &Error{Code: CodeInvalidURL, Message: "invalid character in DNS hostname"}
			}
		}
	}
	return nil
}

// isObfuscatedIPLiteral detects non-canonical numeric IPv4 representations
// accepted by inet_aton / glibc (decimal integer, 0x hex, leading-zero octal,
// or 1-3 dotted numeric parts such as 127.1 or 127.0.1).
func isObfuscatedIPLiteral(host string) bool {
	if strings.Contains(host, ":") {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	allNumeric := true
	hasObfuscation := false
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") {
			if len(p) > 2 && isAllHex(p[2:]) {
				hasObfuscation = true
				continue
			}
			allNumeric = false
			break
		}
		if isAllDigits(p) {
			if len(p) > 1 && p[0] == '0' {
				// Leading zero: octal octet (e.g. 0177.0.0.1 or 010.0.0.1).
				hasObfuscation = true
			}
			continue
		}
		allNumeric = false
		break
	}
	if !allNumeric {
		return false
	}
	// If all parts are numeric:
	// - fewer than 4 parts (e.g. "2130706433", "127.1", "127.0.1") -> obfuscated!
	// - 4 parts with hex or leading-zero octal -> obfuscated!
	// - 4 canonical decimal parts without leading zeros -> checked by netip.ParseAddr.
	return len(parts) < 4 || hasObfuscation
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
