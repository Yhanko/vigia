package main

import (
	"context"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/config"
)

func TestProviderRegistryRejectsUnknownProvider(t *testing.T) {
	reg := defaultProviderRegistry()

	cases := []struct {
		name   string
		env    map[string]string
		expect string
	}{
		{
			name:   "WHATSAPP_PROVIDER=desconhecido fails startup",
			env:    map[string]string{"WHATSAPP_PROVIDER": "desconhecido"},
			expect: `unknown WHATSAPP_PROVIDER="desconhecido"`,
		},
		{
			name:   "EMAIL_PROVIDER=desconhecido fails startup",
			env:    map[string]string{"EMAIL_PROVIDER": "desconhecido"},
			expect: `unknown EMAIL_PROVIDER="desconhecido"`,
		},
		{
			name:   "TELEGRAM_PROVIDER=desconhecido fails startup",
			env:    map[string]string{"TELEGRAM_PROVIDER": "desconhecido"},
			expect: `unknown TELEGRAM_PROVIDER="desconhecido"`,
		},
		{
			name:   "EMAIL_EVENTS_PROVIDER=desconhecido fails startup",
			env:    map[string]string{"EMAIL_EVENTS_PROVIDER": "desconhecido"},
			expect: `unknown EMAIL_EVENTS_PROVIDER="desconhecido"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFrom(func(k string) string { return tc.env[k] })
			if err != nil {
				t.Fatalf("config.LoadFrom: %v", err)
			}
			if _, err := reg.BuildSenders(cfg); err == nil || !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("BuildSenders: expected error containing %q, got %v", tc.expect, err)
			}
			if _, err := reg.BuildInboundHandlers(cfg); err == nil || !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("BuildInboundHandlers: expected error containing %q, got %v", tc.expect, err)
			}
		})
	}
}

func TestProviderRegistryBuildsDefaultAndFailsOnMissingCredentials(t *testing.T) {
	reg := defaultProviderRegistry()

	// Default config: EMAIL_PROVIDER=smtp, TELEGRAM_PROVIDER=none, WHATSAPP_PROVIDER=none.
	cfg, err := config.LoadFrom(func(string) string { return "" })
	if err != nil {
		t.Fatalf("config.LoadFrom: %v", err)
	}
	senders, err := reg.BuildSenders(cfg)
	if err != nil {
		t.Fatalf("BuildSenders(default): %v", err)
	}
	if len(senders) != 1 || senders[0].Channel() != port.ChannelEmail || senders[0].Provider() != "smtp" {
		t.Fatalf("expected 1 email/smtp sender, got %d", len(senders))
	}

	// Enabling TELEGRAM_PROVIDER=botapi without bot token must fail fast.
	cfgNoToken, err := config.LoadFrom(func(k string) string {
		if k == "TELEGRAM_PROVIDER" {
			return "botapi"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("config.LoadFrom: %v", err)
	}
	if _, err := reg.BuildSenders(cfgNoToken); err == nil {
		t.Fatal("expected BuildSenders to fail when TELEGRAM_PROVIDER=botapi has no token")
	}
}

type testFakeEmailSender struct {
	provider string
}

func (f *testFakeEmailSender) Channel() port.Channel           { return port.ChannelEmail }
func (f *testFakeEmailSender) Provider() string                { return f.provider }
func (f *testFakeEmailSender) Capabilities() port.Capabilities { return port.Capabilities{} }
func (f *testFakeEmailSender) Send(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
	return port.SendResult{ProviderMessageID: "fake-msg-1"}, nil
}

func TestProviderRegistrySwapWithoutTouchingDomain(t *testing.T) {
	reg := defaultProviderRegistry()
	reg.RegisterEmailSender("fake-swap", func(_ config.Config) (port.Sender, error) {
		return &testFakeEmailSender{provider: "fake-swap"}, nil
	})

	cfg, err := config.LoadFrom(func(k string) string {
		if k == "EMAIL_PROVIDER" {
			return "fake-swap"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("config.LoadFrom: %v", err)
	}
	senders, err := reg.BuildSenders(cfg)
	if err != nil {
		t.Fatalf("BuildSenders(fake-swap): %v", err)
	}
	if len(senders) != 1 || senders[0].Provider() != "fake-swap" {
		t.Fatalf("expected fake-swap sender, got %+v", senders)
	}
}
