// Package smtp implements the notifications port.Sender adapter for generic
// SMTP servers (Mailpit in development; generic SMTP until ADR-019 selects a
// production email provider). It imports ONLY notifications/port and stdlib.
package smtp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	netsmtp "net/smtp"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName    = "smtp"
	defaultDialTime = 10 * time.Second
)

// Config configures the SMTP Sender adapter.
type Config struct {
	URL             string
	From            string
	DialTimeout     time.Duration
	RequireSTARTTLS bool
}

// LoadConfig reads and validates SMTP_* environment variables and secrets
// directly inside the adapter package (CTO #64, ADR-020 §3.5).
func LoadConfig(getenv func(string) string, readSecret func(string) (string, error)) (Config, error) {
	rawURL := strings.TrimSpace(getenv("SMTP_URL"))
	if rawURL == "" {
		rawURL = "smtp://mailpit:1025"
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
		return Config{}, fmt.Errorf("smtp: invalid SMTP_URL: must be a valid smtp:// or smtps:// URL")
	}

	if readSecret != nil {
		pass, sErr := readSecret("SMTP_PASSWORD_FILE")
		if sErr != nil {
			return Config{}, fmt.Errorf("smtp: %w", sErr)
		}
		if pass != "" {
			user := strings.TrimSpace(getenv("SMTP_USER"))
			if user == "" && u.User != nil {
				user = u.User.Username()
			}
			if user == "" {
				return Config{}, errors.New("smtp: SMTP_USER (or user in SMTP_URL) is required when SMTP_PASSWORD_FILE is set")
			}
			u.User = url.UserPassword(user, pass)
			rawURL = u.String()
		}
	}

	from := strings.TrimSpace(getenv("SMTP_FROM"))
	if from == "" {
		from = strings.TrimSpace(getenv("EMAIL_FROM"))
	}
	if from == "" {
		from = "no-reply@vigia.ao"
	}

	reqTLS := false
	if v := strings.ToLower(strings.TrimSpace(getenv("SMTP_REQUIRE_STARTTLS"))); v != "" {
		switch v {
		case "true", "1", "yes":
			reqTLS = true
		case "false", "0", "no":
			reqTLS = false
		default:
			return Config{}, fmt.Errorf("smtp: invalid SMTP_REQUIRE_STARTTLS %q: must be boolean", v)
		}
	}

	return Config{
		URL:             rawURL,
		From:            from,
		DialTimeout:     defaultDialTime,
		RequireSTARTTLS: reqTLS,
	}, nil
}

// Sender sends multipart/alternative (text/plain + text/html) emails over SMTP
// with header-injection protection, optional mandatory STARTTLS (ADR-019 §3.1),
// and classified error handling (ADR-020).
type Sender struct {
	addr            string
	host            string
	scheme          string
	from            string
	auth            netsmtp.Auth
	dialTime        time.Duration
	requireSTARTTLS bool
}

// New constructs an SMTP port.Sender from Config.
func New(cfg Config) (*Sender, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, fmt.Errorf("smtp: parse url: %w", err)
	}
	if u.Scheme != "smtp" && u.Scheme != "smtps" {
		return nil, fmt.Errorf("smtp: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	portNum := u.Port()
	if host == "" {
		return nil, errors.New("smtp: host is required")
	}
	if portNum == "" {
		portNum = "25"
	}
	var auth netsmtp.Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = netsmtp.PlainAuth("", u.User.Username(), pass, host)
	}
	cleanFrom := port.SanitizeHeaderValue(cfg.From)
	if cleanFrom == "" {
		cleanFrom = "no-reply@vigia.ao"
	}
	dialTime := cfg.DialTimeout
	if dialTime <= 0 {
		dialTime = defaultDialTime
	}
	return &Sender{
		addr:            net.JoinHostPort(host, portNum),
		host:            host,
		scheme:          u.Scheme,
		from:            cleanFrom,
		auth:            auth,
		dialTime:        dialTime,
		requireSTARTTLS: cfg.RequireSTARTTLS,
	}, nil
}

// Channel returns port.ChannelEmail.
func (s *Sender) Channel() port.Channel { return port.ChannelEmail }

// Provider returns "smtp".
func (s *Sender) Provider() string { return providerName }

// Capabilities declares SMTP's capabilities (no delivery webhooks, no template approval).
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInNone,
	}
}

// Send delivers a pre-rendered OutboundMessage as multipart/alternative email.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	to := strings.TrimSpace(dest.Address)
	if to == "" || strings.ContainsAny(to, "\r\n\x00") || !strings.Contains(to, "@") {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "invalid_email"}
	}

	if err := ctx.Err(); err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: err}
	}

	subject := port.SanitizeHeaderValue(msg.Subject)
	boundary := randomBoundary()
	msgID := fmt.Sprintf("<%s@vigia.ao>", boundary)

	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", s.from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Message-ID: %s\r\n", msgID)
	fmt.Fprintf(&b, "X-Mailin-Tag: alert\r\n")
	if unsubURL := port.SanitizeHeaderValue(msg.Metadata["unsubscribe_url"]); unsubURL != "" {
		fmt.Fprintf(&b, "List-Unsubscribe: <%s>\r\n", unsubURL)
		fmt.Fprintf(&b, "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n")
	}
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", boundary, msg.TextBody)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\r\n", boundary, msg.HTMLBody)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)

	dialer := &net.Dialer{Timeout: s.dialTime}
	var (
		conn net.Conn
		err  error
	)
	if s.scheme == "smtps" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", s.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "smtp_dial_error"}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Watch context cancellation so blocking reads abort promptly.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	defer close(done)

	client, err := netsmtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return port.SendResult{}, classifySMTPError(err)
	}
	defer func() { _ = client.Close() }()

	// ADR-019 §3.1: mandatory STARTTLS without plaintext downgrade when configured.
	if s.scheme != "smtps" && s.requireSTARTTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "smtp_starttls_required"}
		}
		if err := client.StartTLS(&tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}); err != nil {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "smtp_starttls_failed"}
		}
	}

	if s.auth != nil {
		if err := client.Auth(s.auth); err != nil {
			return port.SendResult{}, classifySMTPError(err)
		}
	}
	if err := client.Mail(s.from); err != nil {
		return port.SendResult{}, classifySMTPError(err)
	}
	if err := client.Rcpt(to); err != nil {
		return port.SendResult{}, classifySMTPError(err)
	}
	w, err := client.Data()
	if err != nil {
		return port.SendResult{}, classifySMTPError(err)
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return port.SendResult{}, classifySMTPError(err)
	}
	if err := w.Close(); err != nil {
		return port.SendResult{}, classifySMTPError(err)
	}
	_ = client.Quit()
	return port.SendResult{ProviderMessageID: msgID}, nil
}

func classifySMTPError(err error) error {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		// Do not include tpErr.Msg in Cause to avoid echoing recipient emails or server secrets.
		switch {
		case tpErr.Code == 550 || tpErr.Code == 551 || tpErr.Code == 553:
			return &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: fmt.Sprintf("smtp_%d", tpErr.Code)}
		case tpErr.Code >= 500 && tpErr.Code < 600:
			return &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("smtp_%d", tpErr.Code)}
		default:
			return &port.DeliveryError{Class: port.ErrClassRetryable, Code: fmt.Sprintf("smtp_%d", tpErr.Code)}
		}
	}
	return &port.DeliveryError{Class: port.ErrClassRetryable, Code: "smtp_error"}
}

func randomBoundary() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}
