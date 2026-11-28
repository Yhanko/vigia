package notifications

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// SMTPChannel sends multipart (text/plain + text/html) alert emails over SMTP
// (Mailpit in dev; generic SMTP until ADR-019 selects a production provider).
// Strictly prevents SMTP header injection (TASKS 2.7).
type SMTPChannel struct {
	addr     string
	host     string
	from     string
	auth     smtp.Auth
	dialTime time.Duration
}

// NewSMTPChannel parses an smtp://[user:pass@]host:port URL into an SMTPChannel.
func NewSMTPChannel(smtpURL, from string) (*SMTPChannel, error) {
	u, err := url.Parse(strings.TrimSpace(smtpURL))
	if err != nil {
		return nil, fmt.Errorf("notifications: parse smtp url: %w", err)
	}
	if u.Scheme != "smtp" && u.Scheme != "smtps" {
		return nil, fmt.Errorf("notifications: unsupported smtp scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, errors.New("notifications: smtp host is required")
	}
	if port == "" {
		port = "25"
	}
	var auth smtp.Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = smtp.PlainAuth("", u.User.Username(), pass, host)
	}
	cleanFrom := SanitizeHeaderValue(from)
	if cleanFrom == "" {
		cleanFrom = "no-reply@vigia.ao"
	}
	return &SMTPChannel{
		addr:     net.JoinHostPort(host, port),
		host:     host,
		from:     cleanFrom,
		auth:     auth,
		dialTime: 10 * time.Second,
	}, nil
}

// Name returns "email".
func (c *SMTPChannel) Name() string { return ChannelEmail }

// Send delivers a multipart/alternative (plain text + HTML) email with
// header-injection protection and classified SMTP error handling.
func (c *SMTPChannel) Send(ctx context.Context, destination DestinationTarget, msg Message) (string, error) {
	to := strings.TrimSpace(destination.Address)
	if to == "" || strings.ContainsAny(to, "\r\n\x00") || !strings.Contains(to, "@") {
		return "", &DeliveryError{Class: ErrClassInvalidDestination, Code: "invalid_email"}
	}

	subject := RenderEmailSubject(msg)
	textBody := RenderEmailText(msg)
	htmlBody := RenderEmailHTML(msg)
	boundary := randomBoundary()
	msgID := fmt.Sprintf("<%s@vigia.ao>", boundary)

	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", c.from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Message-ID: %s\r\n", msgID)
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", boundary, textBody)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\r\n", boundary, htmlBody)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)

	dialer := &net.Dialer{Timeout: c.dialTime}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return "", &DeliveryError{Class: ErrClassRetryable, Code: "smtp_dial_error", Cause: err}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	client, err := smtp.NewClient(conn, c.host)
	if err != nil {
		_ = conn.Close()
		return "", classifySMTPError(err)
	}
	defer func() { _ = client.Close() }()

	if c.auth != nil {
		if err := client.Auth(c.auth); err != nil {
			return "", classifySMTPError(err)
		}
	}
	if err := client.Mail(c.from); err != nil {
		return "", classifySMTPError(err)
	}
	if err := client.Rcpt(to); err != nil {
		return "", classifySMTPError(err)
	}
	w, err := client.Data()
	if err != nil {
		return "", classifySMTPError(err)
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return "", classifySMTPError(err)
	}
	if err := w.Close(); err != nil {
		return "", classifySMTPError(err)
	}
	_ = client.Quit()
	return msgID, nil
}

func classifySMTPError(err error) error {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		switch {
		case tpErr.Code == 550 || tpErr.Code == 551 || tpErr.Code == 553:
			return &DeliveryError{Class: ErrClassInvalidDestination, Code: fmt.Sprintf("smtp_%d", tpErr.Code), Cause: err}
		case tpErr.Code >= 500 && tpErr.Code < 600:
			return &DeliveryError{Class: ErrClassPermanent, Code: fmt.Sprintf("smtp_%d", tpErr.Code), Cause: err}
		default:
			return &DeliveryError{Class: ErrClassRetryable, Code: fmt.Sprintf("smtp_%d", tpErr.Code), Cause: err}
		}
	}
	return &DeliveryError{Class: ErrClassRetryable, Code: "smtp_error", Cause: err}
}

func randomBoundary() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}
