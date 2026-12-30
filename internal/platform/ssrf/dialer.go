package ssrf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// Resolver abstracts DNS resolution so callers and tests can inject deterministic
// or adversarial resolvers (e.g. DNS rebinding tests).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// safeDialer resolves DNS, verifies EVERY returned IP address against the SSRF
// blocklist, dials a validated IP directly, and re-verifies the final socket
// address inside net.Dialer.Control (ADR-012 §3.2).
type safeDialer struct {
	resolver      Resolver
	dialTimeout   time.Duration
	allowLoopback bool
	minPort       uint16
	maxPort       uint16
	allowedPorts  map[uint16]struct{}
	maxReadBytes  int64
}

func (d *safeDialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &Error{Code: CodeInvalidURL, Message: "invalid host:port", Err: err}
	}
	if err := ValidateHost(host, d.allowLoopback); err != nil {
		return nil, err
	}

	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p64 == 0 {
		return nil, &Error{Code: CodeBlockedPort, Message: "invalid port"}
	}
	port := uint16(p64)
	if len(d.allowedPorts) > 0 {
		if _, ok := d.allowedPorts[port]; !ok {
			return nil, &Error{Code: CodeBlockedPort, Message: "destination port is not allowed"}
		}
	} else if d.minPort > 0 && (port < d.minPort || port > d.maxPort) {
		return nil, &Error{Code: CodeBlockedPort, Message: "destination port is out of allowed range"}
	}

	ips, err := d.resolveAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}

	timeout := d.dialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	// Second line of defense: re-validate the final IP address right before connect().
	nd := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: -1, // no shared keep-alive sockets across tenants
		Control: func(_ string, address string, _ syscall.RawConn) error {
			ipStr, _, sErr := net.SplitHostPort(address)
			if sErr != nil {
				return &Error{Code: CodeBlockedAddress, Message: "invalid resolved socket address"}
			}
			parsed, pErr := netip.ParseAddr(ipStr)
			if pErr != nil || IsBlockedAddr(parsed, d.allowLoopback) {
				return &Error{Code: CodeBlockedAddress, Message: "resolved IP address is blocked"}
			}
			return nil
		},
	}

	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.String(), portStr)
		conn, dialErr := nd.DialContext(ctx, network, target)
		if dialErr == nil {
			if d.maxReadBytes > 0 {
				return newLimitedConn(conn, d.maxReadBytes), nil
			}
			return conn, nil
		}
		if IsCode(dialErr, CodeBlockedAddress) {
			return nil, dialErr
		}
		lastErr = dialErr
	}

	if errors.Is(lastErr, context.DeadlineExceeded) || isNetTimeout(lastErr) {
		return nil, &Error{Code: CodeTimeout, Message: "connection timed out", Err: lastErr}
	}
	return nil, &Error{Code: CodeConnectFailed, Message: "failed to connect to destination", Err: lastErr}
}

// resolveAndValidate resolves host to IP addresses and ensures EVERY SINGLE
// returned IP is permitted. One blocked IP rejects the entire destination.
func (d *safeDialer) resolveAndValidate(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		if IsBlockedAddr(literal, d.allowLoopback) {
			return nil, &Error{Code: CodeBlockedAddress, Message: "destination IP address is blocked"}
		}
		return []netip.Addr{literal}, nil
	}

	res := d.resolver
	if res == nil {
		res = net.DefaultResolver
	}

	ips, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err) {
			return nil, &Error{Code: CodeTimeout, Message: "DNS resolution timed out", Err: err}
		}
		return nil, &Error{Code: CodeDNSFailed, Message: "DNS lookup failed", Err: err}
	}
	if len(ips) == 0 {
		return nil, &Error{Code: CodeDNSFailed, Message: "DNS lookup returned no addresses"}
	}

	// Validate ALL returned IPs before dialing any of them (ADR-012 §3.2).
	valid := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if IsBlockedAddr(ip, d.allowLoopback) {
			return nil, &Error{Code: CodeBlockedAddress, Message: "resolved IP address is blocked"}
		}
		valid = append(valid, ip)
	}
	return valid, nil
}

// PGXDialerOptions configures the SSRF-protected TCP dialer for pgx (ADR-012 §3.2 & §3.4).
type PGXDialerOptions struct {
	DialTimeout  time.Duration
	MaxReadBytes int64 // e.g. 10 MiB wire-read cap for db_readonly (ADR-012 §3.4)
	Resolver     Resolver
}

// NewPGXDialer returns a pgx-compatible DialFunc that enforces SSRF IP blocking,
// port range 1024..65535 (ADR-012 §3.4), pinned-IP dialing, Control revalidation,
// and an optional total bytes-read cap.
func NewPGXDialer(opts PGXDialerOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return newPGXDialer(opts, false)
}

// NewPGXDialerForTests is the test-only constructor allowing loopback targets
// for local integration tests (ADR-012 §3.2: no env var enables loopback).
func NewPGXDialerForTests(opts PGXDialerOptions, allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return newPGXDialer(opts, allowLoopback)
}

func newPGXDialer(opts PGXDialerOptions, allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &safeDialer{
		resolver:      opts.Resolver,
		dialTimeout:   opts.DialTimeout,
		allowLoopback: allowLoopback,
		minPort:       1024,
		maxPort:       65535,
		maxReadBytes:  opts.MaxReadBytes,
	}
	return d.dialContext
}

// limitedConn caps total bytes read from a net.Conn (used by db_readonly to
// stop a hostile PostgreSQL server from streaming unbounded data, ADR-012 §3.4).
type limitedConn struct {
	net.Conn
	maxBytes int64
	read     atomic.Int64
}

func newLimitedConn(c net.Conn, maxBytes int64) net.Conn {
	return &limitedConn{Conn: c, maxBytes: maxBytes}
}

func (c *limitedConn) Read(p []byte) (int, error) {
	remaining := c.maxBytes - c.read.Load()
	if remaining <= 0 {
		return 0, &Error{Code: CodeTooLarge, Message: "connection read limit exceeded"}
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if total := c.read.Add(int64(n)); total >= c.maxBytes && err == nil {
			// Allow exact maxBytes; next Read will return CodeTooLarge.
			return n, nil
		}
	}
	return n, err
}

func isNetTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
