package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/config"
)

func mapEnv(m map[string]string, secrets map[string]string) ProviderEnv {
	return ProviderEnv{
		Getenv: func(k string) string { return m[k] },
		ReadSecret: func(k string) (string, error) {
			if secrets == nil {
				return "", nil
			}
			return secrets[k], nil
		},
	}
}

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
			pEnv := mapEnv(tc.env, nil)
			if _, err := reg.BuildSenders(cfg, pEnv); err == nil || !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("BuildSenders: expected error containing %q, got %v", tc.expect, err)
			}
			if _, err := reg.BuildInboundHandlers(cfg, pEnv); err == nil || !strings.Contains(err.Error(), tc.expect) {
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
	senders, err := reg.BuildSenders(cfg, mapEnv(nil, nil))
	if err != nil {
		t.Fatalf("BuildSenders(default): %v", err)
	}
	if len(senders) != 1 || senders[0].Channel() != port.ChannelEmail || senders[0].Provider() != "smtp" {
		t.Fatalf("expected 1 email/smtp sender, got %d", len(senders))
	}

	// Enabling TELEGRAM_PROVIDER=botapi without bot token must fail fast via botapi.LoadConfig.
	tgEnv := map[string]string{"TELEGRAM_PROVIDER": "botapi"}
	cfgNoToken, err := config.LoadFrom(func(k string) string { return tgEnv[k] })
	if err != nil {
		t.Fatalf("config.LoadFrom: %v", err)
	}
	if _, err := reg.BuildSenders(cfgNoToken, mapEnv(tgEnv, nil)); err == nil {
		t.Fatal("expected BuildSenders to fail when TELEGRAM_PROVIDER=botapi has no token")
	}

	// Enabling EMAIL_EVENTS_PROVIDER=brevo requires BREVO_WEBHOOK_TOKEN_FILE.
	brevoEnv := map[string]string{"EMAIL_EVENTS_PROVIDER": "brevo"}
	cfgBrevo, err := config.LoadFrom(func(k string) string { return brevoEnv[k] })
	if err != nil {
		t.Fatalf("config.LoadFrom(brevo): %v", err)
	}
	if _, err := reg.BuildInboundHandlers(cfgBrevo, mapEnv(brevoEnv, nil)); err == nil {
		t.Fatal("expected BuildInboundHandlers to fail when EMAIL_EVENTS_PROVIDER=brevo has no token")
	}
	ihs, err := reg.BuildInboundHandlers(cfgBrevo, mapEnv(brevoEnv, map[string]string{"BREVO_WEBHOOK_TOKEN_FILE": "brevo-tok"}))
	if err != nil || len(ihs) != 1 || ihs[0].Route() != "/integrations/email/brevo/events" {
		t.Fatalf("BuildInboundHandlers(brevo): handlers=%v err=%v", ihs, err)
	}

	// CTO #68: Enabling WHATSAPP_PROVIDER=electrosoftware rejects unconfirmed external hosts
	// and refuses to start in staging/production; in development only loopback test server is allowed.
	esBadEnv := map[string]string{
		"APP_ENV":                  "development",
		"WHATSAPP_PROVIDER":        "electrosoftware",
		"ELECTROSOFTWARE_BASE_URL": "https://api.electrosoftwares.com",
		"ELECTROSOFTWARE_INSTANCE": "vigia",
	}
	cfgESBad, _ := config.LoadFrom(func(k string) string { return esBadEnv[k] })
	if _, err := reg.BuildSenders(cfgESBad, mapEnv(esBadEnv, map[string]string{"ELECTROSOFTWARE_API_KEY_FILE": "k"})); err == nil {
		t.Fatal("expected BuildSenders(electrosoftware) to reject unconfirmed host")
	}

	// staging and production must refuse startup even with loopback URL.
	for _, envName := range []string{"staging", "production"} {
		esProdEnv := map[string]string{
			"APP_ENV":                  envName,
			"EMAIL_PROVIDER":           "none",
			"WHATSAPP_PROVIDER":        "electrosoftware",
			"ELECTROSOFTWARE_BASE_URL": "http://127.0.0.1:9999",
			"ELECTROSOFTWARE_INSTANCE": "vigia",
		}
		cfgESProd := config.Config{
			AppEnv:           envName,
			EmailProvider:    "none",
			WhatsAppProvider: "electrosoftware",
		}
		if _, err := reg.BuildSenders(cfgESProd, mapEnv(esProdEnv, map[string]string{"ELECTROSOFTWARE_API_KEY_FILE": "k"})); err == nil {
			t.Fatalf("expected BuildSenders(electrosoftware) to refuse startup in %s", envName)
		}
		if _, err := reg.BuildInboundHandlers(cfgESProd, mapEnv(esProdEnv, map[string]string{"ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE": "tok"})); err == nil {
			t.Fatalf("expected BuildInboundHandlers(electrosoftware) to refuse startup in %s", envName)
		}
	}

	// In development, local fake loopback server is allowed.
	esDevEnv := map[string]string{
		"APP_ENV":                  "development",
		"EMAIL_PROVIDER":           "none",
		"WHATSAPP_PROVIDER":        "electrosoftware",
		"ELECTROSOFTWARE_BASE_URL": "http://127.0.0.1:9999",
		"ELECTROSOFTWARE_INSTANCE": "vigia-dev",
	}
	cfgESDev, _ := config.LoadFrom(func(k string) string { return esDevEnv[k] })
	esSenders, err := reg.BuildSenders(cfgESDev, mapEnv(esDevEnv, map[string]string{"ELECTROSOFTWARE_API_KEY_FILE": "k"}))
	if err != nil || len(esSenders) != 1 || esSenders[0].Provider() != "electrosoftware" {
		t.Fatalf("BuildSenders(electrosoftware dev loopback): senders=%v err=%v", esSenders, err)
	}
}

type customConfigFakeSender struct {
	provider string
	endpoint string
	apiKey   string
}

func (f *customConfigFakeSender) Channel() port.Channel           { return port.ChannelEmail }
func (f *customConfigFakeSender) Provider() string                { return f.provider }
func (f *customConfigFakeSender) Capabilities() port.Capabilities { return port.Capabilities{} }
func (f *customConfigFakeSender) Send(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
	return port.SendResult{ProviderMessageID: "acme-msg-1"}, nil
}

// TestProviderRegistryCustomAdapterOwnConfigWithoutTouchingPlatformConfig proves CTO #64:
// a new provider adapter defines its own LoadConfig (ACME_ENDPOINT + ACME_API_KEY_FILE)
// and registers in ProviderRegistry with ZERO changes to internal/platform/config.
func TestProviderRegistryCustomAdapterOwnConfigWithoutTouchingPlatformConfig(t *testing.T) {
	loadAcmeConfig := func(getenv func(string) string, readSecret func(string) (string, error)) (string, string, error) {
		endpoint := strings.TrimSpace(getenv("ACME_ENDPOINT"))
		if endpoint == "" {
			return "", "", errors.New("acme: ACME_ENDPOINT is required")
		}
		key, err := readSecret("ACME_API_KEY_FILE")
		if err != nil || strings.TrimSpace(key) == "" {
			return "", "", errors.New("acme: ACME_API_KEY_FILE is required")
		}
		return endpoint, key, nil
	}

	reg := defaultProviderRegistry()
	reg.RegisterEmailSender("acme", func(env ProviderEnv) (port.Sender, error) {
		ep, key, err := loadAcmeConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		return &customConfigFakeSender{provider: "acme", endpoint: ep, apiKey: key}, nil
	})

	envMap := map[string]string{"EMAIL_PROVIDER": "acme"}
	cfg, err := config.LoadFrom(func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("config.LoadFrom: %v", err)
	}

	// Missing ACME_ENDPOINT must fail fast.
	if _, err := reg.BuildSenders(cfg, mapEnv(envMap, nil)); err == nil || !strings.Contains(err.Error(), "ACME_ENDPOINT") {
		t.Fatalf("expected ACME_ENDPOINT validation error, got %v", err)
	}

	// With ACME_ENDPOINT + ACME_API_KEY_FILE, adapter initializes without touching platform/config.
	envMap["ACME_ENDPOINT"] = "https://api.acme-mail.example"
	senders, err := reg.BuildSenders(cfg, mapEnv(envMap, map[string]string{"ACME_API_KEY_FILE": "acme-secret-key"}))
	if err != nil {
		t.Fatalf("BuildSenders(acme): %v", err)
	}
	if len(senders) != 1 || senders[0].Provider() != "acme" {
		t.Fatalf("expected acme sender, got %+v", senders)
	}
}
