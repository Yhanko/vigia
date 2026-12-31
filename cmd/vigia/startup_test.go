package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/platform/config"
)

func TestOpenArtifactStoreFailFastOutsideDevelopment(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	getenv := func(k string) string {
		if k == "ARTIFACT_DISK_DIR" {
			return blocker
		}
		return ""
	}

	// Outside development (staging/production), storage failure MUST prevent startup (CTO #79).
	for _, envName := range []string{"staging", "production"} {
		cfg := config.Config{AppEnv: envName, ArtifactStore: "disk"}
		st, err := openArtifactStore(cfg, getenv, logger)
		if err == nil || st != nil {
			t.Fatalf("APP_ENV=%s: expected startup failure on unwritable artifact dir, got store=%v err=%v", envName, st, err)
		}
	}

	// In development, unwritable artifact dir logs a warning and degrades gracefully.
	devCfg := config.Config{AppEnv: "development", ArtifactStore: "disk"}
	st, err := openArtifactStore(devCfg, getenv, logger)
	if err != nil || st != nil {
		t.Fatalf("APP_ENV=development: expected nil store and nil err, got store=%v err=%v", st, err)
	}

	// Writable directory succeeds in production.
	goodDir := t.TempDir()
	prodCfg := config.Config{AppEnv: "production", ArtifactStore: "disk"}
	st, err = openArtifactStore(prodCfg, func(k string) string {
		if k == "ARTIFACT_DISK_DIR" {
			return goodDir
		}
		return ""
	}, logger)
	if err != nil || st == nil {
		t.Fatalf("APP_ENV=production writable dir: expected non-nil store, got store=%v err=%v", st, err)
	}
}

func TestDisabledChannelsNeverBlockStartup(t *testing.T) {
	reg := defaultProviderRegistry()
	cfg := config.Config{
		AppEnv:              "production",
		EmailProvider:       "none",
		EmailEventsProvider: "none",
		DiscordProvider:     "none",
		WhatsAppProvider:    "none",
	}
	// Even with empty/missing secrets and URLs, channels set to "none" must allow startup (CTO #78).
	failingEnv := ProviderEnv{
		Getenv: func(string) string { return "" },
		ReadSecret: func(k string) (string, error) {
			return "", os.ErrNotExist
		},
	}

	senders, err := reg.BuildSenders(cfg, failingEnv)
	if err != nil || len(senders) != 0 {
		t.Fatalf("BuildSenders(all none): senders=%v err=%v", senders, err)
	}
	handlers, err := reg.BuildInboundHandlers(cfg, failingEnv)
	if err != nil || len(handlers) != 0 {
		t.Fatalf("BuildInboundHandlers(all none): handlers=%v err=%v", handlers, err)
	}
	m, err := newAccountMailerWithEnv(cfg, failingEnv)
	if err != nil || m != nil {
		t.Fatalf("newAccountMailerWithEnv(EMAIL_PROVIDER=none): mailer=%v err=%v", m, err)
	}

	// Enabling EMAIL_EVENTS_PROVIDER=brevo without BREVO_WEBHOOK_TOKEN_FILE still fails fast.
	cfgBrevo := cfg
	cfgBrevo.EmailEventsProvider = "brevo"
	if _, err := reg.BuildInboundHandlers(cfgBrevo, failingEnv); err == nil || !strings.Contains(err.Error(), "brevo") {
		t.Fatalf("expected brevo startup failure without secret, got %v", err)
	}
}

func TestAccountMailerRequiresEncryption(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		ok         bool
	}{
		{"production", "", true}, {"production", "yes", true}, {"production", "false", true}, {"production", "maybe", false}, {"development", "", true},
	} {
		env := ProviderEnv{
			Getenv: func(k string) string {
				return map[string]string{"SMTP_URL": "smtp://relay.example:587", "SMTP_REQUIRE_STARTTLS": tc.value}[k]
			},
			ReadSecret: func(string) (string, error) { return "", nil },
		}
		m, err := newAccountMailerWithEnv(config.Config{AppEnv: tc.env, EmailProvider: "smtp"}, env)
		if (err == nil) != tc.ok || (m != nil) != tc.ok {
			t.Errorf("%s with %q: %v", tc.env, tc.value, err)
		}
	}
}
