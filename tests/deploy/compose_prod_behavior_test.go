package deploy_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type resolvedCompose struct {
	Services map[string]resolvedService `json:"services"`
	Networks map[string]resolvedNetwork `json:"networks"`
	Volumes  map[string]any             `json:"volumes"`
	Secrets  map[string]any             `json:"secrets"`
}

type resolvedService struct {
	Image       string             `json:"image"`
	ReadOnly    bool               `json:"read_only"`
	User        string             `json:"user"`
	Environment map[string]*string `json:"environment"`
	Ports       []any              `json:"ports"`
	Networks    map[string]any     `json:"networks"`
	Secrets     []struct {
		Source string `json:"source"`
	} `json:"secrets"`
	Volumes []struct {
		Type     string `json:"type"`
		Source   string `json:"source"`
		Target   string `json:"target"`
		ReadOnly bool   `json:"read_only"`
	} `json:"volumes"`
}

type resolvedNetwork struct {
	Driver   string `json:"driver"`
	Internal bool   `json:"internal"`
}

func runProdComposeConfigJSON(t *testing.T, extraEnv map[string]string) resolvedCompose {
	t.Helper()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// Copy compose files and create temporary secret placeholders inside t.TempDir()
	// so the test never mutates the repository working tree.
	workDir := t.TempDir()
	for _, name := range []string{"compose.yaml", "compose.prod.yaml"} {
		raw, readErr := os.ReadFile(filepath.Join(repoRoot, name))
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		if writeErr := os.WriteFile(filepath.Join(workDir, name), raw, 0o600); writeErr != nil {
			t.Fatalf("write %s: %v", name, writeErr)
		}
	}
	secretsDir := filepath.Join(workDir, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	for _, name := range []string{
		"postgres_password",
		"postgres_app_password",
		"redis_password",
		"session_secret",
		"api_key_pepper",
		"encryption_key",
		"backup_age_recipient",
		"smtp_password",
		"brevo_webhook_token",
		"telegram_bot_token",
		"telegram_webhook_secret",
		"electrosoftware_api_key",
		"electrosoftware_webhook_token",
	} {
		p := filepath.Join(secretsDir, name+".txt")
		if err := os.WriteFile(p, []byte("placeholder-for-compose-config-test\n"), 0o600); err != nil {
			t.Fatalf("write secret placeholder %s: %v", name, err)
		}
	}

	var cmd *exec.Cmd
	if dockerPath, lookErr := exec.LookPath("docker"); lookErr == nil {
		cmd = exec.Command(dockerPath, "compose", "-f", "compose.yaml", "-f", "compose.prod.yaml", "config", "--format", "json")
	} else if composePath, lookErr := exec.LookPath("docker-compose"); lookErr == nil {
		cmd = exec.Command(composePath, "-f", "compose.yaml", "-f", "compose.prod.yaml", "config", "--format", "json")
	} else {
		if os.Getenv("CI") != "" {
			t.Fatal("docker compose is required in CI")
		}
		t.Skip("docker compose CLI not available in PATH")
	}
	cmd.Dir = workDir
	env := append([]string{}, os.Environ()...)
	defaults := map[string]string{
		"VIGIA_IMAGE_TAG":   "0123456789abcdef0123456789abcdef01234567",
		"VIGIA_DOMAIN":      "staging.vigia.example",
		"ACME_EMAIL":        "ops@vigia.example",
		"SMTP_URL":          "smtp://user@smtp-relay.brevo.com:587",
		"SMTP_FROM_ALERTS":  "Vigia <alertas@mail.vigia.example>",
		"SMTP_FROM_ACCOUNT": "Vigia <conta@mail.vigia.example>",
	}
	for k, v := range extraEnv {
		defaults[k] = v
	}
	for k, v := range defaults {
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config --format json failed: %v\noutput:\n%s", err, string(out))
	}

	var cfg resolvedCompose
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal compose json: %v\noutput:\n%s", err, string(out))
	}
	return cfg
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func secretNames(s resolvedService) []string {
	out := make([]string, 0, len(s.Secrets))
	for _, sec := range s.Secrets {
		out = append(out, sec.Source)
	}
	slices.Sort(out)
	return out
}

func envVal(s resolvedService, k string) (string, bool) {
	v, ok := s.Environment[k]
	if !ok || v == nil {
		return "", false
	}
	return *v, true
}

// TestProdComposeResolvedConfigJSON verifies CTO #76, #77, #78 and #79 against
// the real merged output of `docker compose -f compose.yaml -f compose.prod.yaml config --format json`.
func TestProdComposeResolvedConfigJSON(t *testing.T) {
	cfg := runProdComposeConfigJSON(t, nil)

	// #76: egress network (outbound internet, no published ports) exclusively for dispatcher,
	// while db/redis/worker/backup/migrate remain strictly on internal backend.
	t.Run("CTO #76 dispatcher egress network and backend isolation", func(t *testing.T) {
		egress, ok := cfg.Networks["egress"]
		if !ok {
			t.Fatalf("expected network \"egress\" in resolved compose, got %v", mapKeys(cfg.Networks))
		}
		if egress.Internal {
			t.Error("network \"egress\" must allow outbound internet (internal must be false)")
		}
		backend, ok := cfg.Networks["backend"]
		if !ok || !backend.Internal {
			t.Fatalf("network \"backend\" must remain internal: true, got %+v", backend)
		}

		for _, name := range []string{"dispatcher", "fetcher"} {
			svc := cfg.Services[name]
			nets := mapKeys(svc.Networks)
			if !slices.Equal(nets, []string{"backend", "egress"}) {
				t.Errorf("%s networks = %v, want [backend egress]", name, nets)
			}
			if len(svc.Ports) != 0 {
				t.Errorf("%s must not publish ports, got %v", name, svc.Ports)
			}
		}

		for _, name := range []string{"db", "redis", "worker", "backup", "migrate"} {
			svc := cfg.Services[name]
			nets := mapKeys(svc.Networks)
			if !slices.Equal(nets, []string{"backend"}) {
				t.Errorf("%s networks = %v, want [backend]", name, nets)
			}
			if len(svc.Ports) != 0 {
				t.Errorf("%s must not publish ports, got %v", name, svc.Ports)
			}
		}

		caddyNets := mapKeys(cfg.Services["caddy"].Networks)
		if !slices.Equal(caddyNets, []string{"edge"}) {
			t.Errorf("caddy networks = %v, want [edge]", caddyNets)
		}
	})

	// #77: web must use !override [edge] so it joins Caddy's edge network, not default.
	t.Run("CTO #77 web joins edge network only", func(t *testing.T) {
		web := cfg.Services["web"]
		webNets := mapKeys(web.Networks)
		if !slices.Equal(webNets, []string{"edge"}) {
			t.Errorf("web networks = %v, want [edge] (must not fall back to default or stay on backend)", webNets)
		}
		if len(web.Ports) != 0 {
			t.Errorf("web must not publish host ports in prod, got %v", web.Ports)
		}
	})

	// #78: Brevo token in api; Telegram and ElectroSoftware vars/secrets in api and dispatcher;
	// least-privilege secrets per process.
	t.Run("CTO #78 channels and least-privilege secrets per service", func(t *testing.T) {
		api := cfg.Services["api"]
		for _, reqEnv := range []string{
			"EMAIL_PROVIDER",
			"EMAIL_EVENTS_PROVIDER",
			"BREVO_WEBHOOK_TOKEN_FILE",
			"TELEGRAM_PROVIDER",
			"TELEGRAM_BOT_TOKEN_FILE",
			"TELEGRAM_WEBHOOK_SECRET_FILE",
			"WHATSAPP_PROVIDER",
			"ELECTROSOFTWARE_BASE_URL",
			"ELECTROSOFTWARE_INSTANCE",
			"ELECTROSOFTWARE_API_KEY_FILE",
			"ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE",
		} {
			if _, ok := api.Environment[reqEnv]; !ok {
				t.Errorf("api missing env var %s", reqEnv)
			}
		}
		if v, _ := envVal(api, "BREVO_WEBHOOK_TOKEN_FILE"); v != "/run/secrets/brevo_webhook_token" {
			t.Errorf("api BREVO_WEBHOOK_TOKEN_FILE = %q, want /run/secrets/brevo_webhook_token", v)
		}
		wantAPISecrets := []string{
			"api_key_pepper",
			"brevo_webhook_token",
			"electrosoftware_api_key",
			"electrosoftware_webhook_token",
			"encryption_key",
			"postgres_app_password",
			"redis_password",
			"session_secret",
			"smtp_password",
			"telegram_bot_token",
			"telegram_webhook_secret",
		}
		if got := secretNames(api); !slices.Equal(got, wantAPISecrets) {
			t.Errorf("api secrets = %v, want %v", got, wantAPISecrets)
		}

		disp := cfg.Services["dispatcher"]
		for _, reqEnv := range []string{
			"EMAIL_PROVIDER",
			"SMTP_PASSWORD_FILE",
			"TELEGRAM_PROVIDER",
			"TELEGRAM_BOT_TOKEN_FILE",
			"WHATSAPP_PROVIDER",
			"ELECTROSOFTWARE_BASE_URL",
			"ELECTROSOFTWARE_INSTANCE",
			"ELECTROSOFTWARE_API_KEY_FILE",
		} {
			if _, ok := disp.Environment[reqEnv]; !ok {
				t.Errorf("dispatcher missing env var %s", reqEnv)
			}
		}
		for _, forbiddenEnv := range []string{
			"BREVO_WEBHOOK_TOKEN_FILE",
			"TELEGRAM_WEBHOOK_SECRET_FILE",
			"ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE",
		} {
			if _, ok := disp.Environment[forbiddenEnv]; ok {
				t.Errorf("dispatcher must not receive inbound webhook env var %s", forbiddenEnv)
			}
		}
		wantDispSecrets := []string{
			"api_key_pepper",
			"electrosoftware_api_key",
			"encryption_key",
			"postgres_app_password",
			"redis_password",
			"session_secret",
			"smtp_password",
			"telegram_bot_token",
		}
		if got := secretNames(disp); !slices.Equal(got, wantDispSecrets) {
			t.Errorf("dispatcher secrets = %v, want %v", got, wantDispSecrets)
		}

		worker := cfg.Services["worker"]
		wantWorkerSecrets := []string{
			"api_key_pepper",
			"encryption_key",
			"postgres_app_password",
			"redis_password",
			"session_secret",
		}
		if got := secretNames(worker); !slices.Equal(got, wantWorkerSecrets) {
			t.Errorf("worker secrets = %v, want %v (worker does not send notifications)", got, wantWorkerSecrets)
		}

		fetcher := cfg.Services["fetcher"]
		if got := secretNames(fetcher); !slices.Equal(got, wantWorkerSecrets) {
			t.Errorf("fetcher secrets = %v, want %v (fetcher does not send channel notifications)", got, wantWorkerSecrets)
		}

		migrate := cfg.Services["migrate"]
		wantMigrateSecrets := []string{"postgres_app_password", "postgres_password"}
		if got := secretNames(migrate); !slices.Equal(got, wantMigrateSecrets) {
			t.Errorf("migrate secrets = %v, want %v", got, wantMigrateSecrets)
		}
	})

	// #79: shared writable artifacts volume mounted on api and worker at /var/lib/vigia/artifacts.
	t.Run("CTO #79 shared artifacts volume between api and worker", func(t *testing.T) {
		if _, ok := cfg.Volumes["artifacts"]; !ok {
			t.Fatalf("expected top-level volume \"artifacts\", got %v", mapKeys(cfg.Volumes))
		}
		for _, svcName := range []string{"api", "worker"} {
			svc := cfg.Services[svcName]
			found := false
			for _, vol := range svc.Volumes {
				if vol.Source == "artifacts" && vol.Target == "/var/lib/vigia/artifacts" {
					found = true
					if vol.ReadOnly {
						t.Errorf("%s mounts artifacts read-only; must be writable by 65532", svcName)
					}
				}
			}
			if !found {
				t.Errorf("%s missing shared volume artifacts:/var/lib/vigia/artifacts, got %+v", svcName, svc.Volumes)
			}
			if svc.User != "65532:65532" {
				t.Errorf("%s user = %q, want 65532:65532", svcName, svc.User)
			}
		}
	})

	// #78: disabling unconfigured channels ("none") resolves cleanly without requiring their URLs.
	t.Run("CTO #78 channels disabled with none resolve cleanly", func(t *testing.T) {
		cfgNone := runProdComposeConfigJSON(t, map[string]string{
			"EMAIL_PROVIDER":        "none",
			"EMAIL_EVENTS_PROVIDER": "none",
			"TELEGRAM_PROVIDER":     "none",
			"WHATSAPP_PROVIDER":     "none",
			"SMTP_URL":              "",
			"SMTP_FROM_ALERTS":      "",
			"SMTP_FROM_ACCOUNT":     "",
		})
		for _, svcName := range []string{"api", "dispatcher"} {
			for _, k := range []string{"EMAIL_PROVIDER", "TELEGRAM_PROVIDER", "WHATSAPP_PROVIDER"} {
				if v, _ := envVal(cfgNone.Services[svcName], k); strings.ToLower(v) != "none" {
					t.Errorf("%s %s = %q, want none", svcName, k, v)
				}
			}
		}
	})
}
