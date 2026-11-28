package smtp_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/port/porttest"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/smtp"
)

// startFakeSMTP spins up a minimal local SMTP server that responds to RCPT TO
// with rcptReply (e.g. "250 OK", "451 Try later", "550 User unknown", "554 Rejected")
// and optionally sleeps before greeting to test context deadlines.
func startFakeSMTP(t *testing.T, rcptReply string, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if delay > 0 {
					time.Sleep(delay)
				}
				w := bufio.NewWriter(c)
				r := bufio.NewReader(c)
				writeLine := func(s string) {
					_, _ = w.WriteString(s + "\r\n")
					_ = w.Flush()
				}
				writeLine("220 fake.smtp.local ESMTP")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						writeLine("250 fake.smtp.local")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						writeLine("250 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						writeLine(rcptReply)
					case upper == "DATA":
						writeLine("354 End data with <CR><LF>.<CR><LF>")
						for {
							dLine, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if strings.TrimRight(dLine, "\r\n") == "." {
								break
							}
						}
						writeLine("250 Queued")
					case upper == "QUIT":
						writeLine("221 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	return fmt.Sprintf("smtp://%s", ln.Addr().String())
}

func TestSMTPContract(t *testing.T) {
	validDest := port.Destination{
		Channel: port.ChannelEmail,
		Address: "alice@example.com",
		Label:   "a***@example.com",
	}
	newSender := func(t *testing.T, url string) port.Sender {
		t.Helper()
		s, err := smtp.New(smtp.Config{URL: url, From: "no-reply@vigia.ao"})
		if err != nil {
			t.Fatalf("smtp.New: %v", err)
		}
		return s
	}

	porttest.RunSenderContract(t, porttest.SenderFactory{
		NewOK: func(t *testing.T) (port.Sender, port.Destination) {
			return newSender(t, startFakeSMTP(t, "250 OK", 0)), validDest
		},
		NewTransientError: func(t *testing.T) (port.Sender, port.Destination) {
			return newSender(t, startFakeSMTP(t, "451 Temporary failure", 0)), validDest
		},
		NewPermanentError: func(t *testing.T) (port.Sender, port.Destination) {
			return newSender(t, startFakeSMTP(t, "554 Policy rejected", 0)), validDest
		},
		NewInvalidDestination: func(t *testing.T) (port.Sender, port.Destination) {
			return newSender(t, startFakeSMTP(t, "550 No such user alice@example.com", 0)), validDest
		},
		NewSlow: func(t *testing.T, delay time.Duration) (port.Sender, port.Destination) {
			return newSender(t, startFakeSMTP(t, "250 OK", delay)), validDest
		},
	})
}

func TestSMTPLoadConfigValidation(t *testing.T) {
	if _, err := smtp.LoadConfig(func(k string) string {
		if k == "SMTP_URL" {
			return "http://mailpit:1025"
		}
		return ""
	}, nil); err == nil {
		t.Fatal("expected error for invalid SMTP_URL scheme")
	}

	cfg, err := smtp.LoadConfig(func(k string) string {
		switch k {
		case "SMTP_URL":
			return "smtp://smtp-relay.brevo.com:587"
		case "SMTP_USER":
			return "user@example.com"
		case "SMTP_FROM":
			return "alertas@vigia.ao"
		case "SMTP_REQUIRE_STARTTLS":
			return "true"
		default:
			return ""
		}
	}, func(k string) (string, error) {
		if k == "SMTP_PASSWORD_FILE" {
			return "smtp-pass-secret", nil
		}
		return "", nil
	})
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	if cfg.From != "alertas@vigia.ao" || !cfg.RequireSTARTTLS || !strings.Contains(cfg.URL, "user%40example.com:smtp-pass-secret@") {
		t.Fatalf("unexpected smtp config: %+v", cfg)
	}
}

func TestSMTPMandatorySTARTTLSRefusesPlaintextDowngrade(t *testing.T) {
	url := startFakeSMTP(t, "250 OK", 0)
	s, err := smtp.New(smtp.Config{URL: url, From: "alertas@vigia.ao", RequireSTARTTLS: true})
	if err != nil {
		t.Fatalf("smtp.New: %v", err)
	}
	_, err = s.Send(context.Background(), port.Destination{
		Channel: port.ChannelEmail,
		Address: "alice@example.com",
	}, porttest.SampleMessage())
	if err == nil {
		t.Fatal("ADR-019 §3.1: expected failure when server does not support STARTTLS and RequireSTARTTLS=true")
	}
	class, code, _ := port.ClassifyError(err)
	if class != port.ErrClassPermanent || code != "smtp_starttls_required" {
		t.Fatalf("expected permanent/smtp_starttls_required, got %s/%s (%v)", class, code, err)
	}
}
