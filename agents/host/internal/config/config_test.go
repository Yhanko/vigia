package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var validKey = "vg_ing_" + strings.Repeat("a", 12) + "_" + strings.Repeat("b", 64)

func keyFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(env map[string]string) (Config, error) {
	return Load(func(k string) string { return env[k] })
}

func TestLoad(t *testing.T) {
	cfg, err := load(map[string]string{
		"VIGIA_AGENT_URL":             "https://vigia.example.com/",
		"VIGIA_AGENT_INGEST_KEY_FILE": keyFile(t, validKey+"\n", 0o640),
		"VIGIA_AGENT_HOST":            "web-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Endpoint != "https://vigia.example.com/api/v1/ingest/metrics" || cfg.Interval != time.Minute || string(cfg.IngestKey) != validKey {
		t.Fatalf("unexpected config %+v", cfg)
	}
	js, _ := json.Marshal(map[string]any{"k": cfg.IngestKey})
	if out := fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg.IngestKey, js); strings.Contains(out, strings.Repeat("b", 64)) {
		t.Fatal("the key leaks when printed")
	}
}

func TestLoadRejects(t *testing.T) {
	ok := func() map[string]string {
		return map[string]string{
			"VIGIA_AGENT_URL":             "https://vigia.example.com",
			"VIGIA_AGENT_INGEST_KEY_FILE": keyFile(t, validKey, 0o600),
			"VIGIA_AGENT_HOST":            "h",
		}
	}
	cases := map[string]func(map[string]string){
		"plain http":         func(e map[string]string) { e["VIGIA_AGENT_URL"] = "http://vigia.example.com" },
		"loopback lookalike": func(e map[string]string) { e["VIGIA_AGENT_URL"] = "http://127.0.0.1.evil.io" },
		"userinfo":           func(e map[string]string) { e["VIGIA_AGENT_URL"] = "https://a:b@vigia.example.com" },
		"path":               func(e map[string]string) { e["VIGIA_AGENT_URL"] = "https://vigia.example.com/x" },
		"missing url":        func(e map[string]string) { delete(e, "VIGIA_AGENT_URL") },
		"missing key":        func(e map[string]string) { delete(e, "VIGIA_AGENT_INGEST_KEY_FILE") },
		"world readable":     func(e map[string]string) { e["VIGIA_AGENT_INGEST_KEY_FILE"] = keyFile(t, validKey, 0o644) },
		"group writable":     func(e map[string]string) { e["VIGIA_AGENT_INGEST_KEY_FILE"] = keyFile(t, validKey, 0o660) },
		"client token": func(e map[string]string) {
			e["VIGIA_AGENT_INGEST_KEY_FILE"] = keyFile(t, strings.Replace(validKey, "ing", "cli", 1), 0o600)
		},
		"directory as key": func(e map[string]string) { e["VIGIA_AGENT_INGEST_KEY_FILE"] = t.TempDir() },
		"interval too low": func(e map[string]string) { e["VIGIA_AGENT_INTERVAL"] = "1s" },
		"interval invalid": func(e map[string]string) { e["VIGIA_AGENT_INTERVAL"] = "abc" },
		"cert without key": func(e map[string]string) { e["VIGIA_AGENT_CLIENT_CERT_FILE"] = "/x" },
		"empty CA":         func(e map[string]string) { e["VIGIA_AGENT_CA_FILE"] = keyFile(t, "not a cert", 0o600) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			env := ok()
			mutate(env)
			_, err := load(env)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), strings.Repeat("b", 64)) {
				t.Fatal("the key leaks in the error")
			}
		})
	}
	if _, err := load(map[string]string{"VIGIA_AGENT_URL": "http://127.0.0.1:8080", "VIGIA_AGENT_INGEST_KEY_FILE": keyFile(t, validKey, 0o600), "VIGIA_AGENT_HOST": "h"}); err != nil {
		t.Fatalf("loopback over http must be accepted: %v", err)
	}
}
