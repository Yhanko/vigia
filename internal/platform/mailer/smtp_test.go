package mailer

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
)

func TestNewSMTPMailerValidation(t *testing.T) {
	if _, err := NewSMTPMailer("http://localhost:1025", "no-reply@vigia.ao"); err == nil {
		t.Fatal("expected error for non-smtp scheme")
	}
	if _, err := NewSMTPMailer("smtp://", "no-reply@vigia.ao"); err == nil {
		t.Fatal("expected error for missing host")
	}
	if _, err := NewSMTPMailer("smtp://localhost:1025", "bad\r\nBcc: evil@example.com"); err == nil {
		t.Fatal("expected error for header injection in fromAddress")
	}

	m, err := NewSMTPMailer("smtp://localhost:1025", "no-reply@vigia.ao")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := m.Send(context.Background(), "victim@example.com\r\nBcc: evil@example.com", "Hi", "Body"); err == nil {
		t.Fatal("expected error for header injection in recipient")
	}
	if err := m.Send(context.Background(), "victim@example.com", "Hi\r\nBcc: evil@example.com", "Body"); err == nil {
		t.Fatal("expected error for header injection in subject")
	}
}

// A server, or somebody in the middle, that hides STARTTLS must not get the
// links that open an account.
func TestRequireTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "220 test\r\n")
		var all strings.Builder
		for r := bufio.NewScanner(conn); r.Scan(); {
			all.WriteString(r.Text() + "\n")
			_, _ = io.WriteString(conn, "250 test\r\n")
		}
		received <- all.String()
	}()
	m, err := NewSMTPMailer("smtp://"+ln.Addr().String(), "no-reply@vigia.ao")
	if err != nil {
		t.Fatal(err)
	}
	m.RequireTLS()
	if err := m.Send(t.Context(), "ana@example.com", "Reset", "https://app/reset?token=x"); err == nil {
		t.Error("sent without encryption")
	}
	if got := <-received; strings.Contains(got, "ana@example.com") || strings.Contains(got, "token") {
		t.Errorf("the server received %q", got)
	}
}
