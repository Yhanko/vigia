// Package deploy_test guards the production-relevant properties of
// compose.yaml (TASKS 2.9 go-live, README §22): resource limits on every
// process, Go heap limits below the container limit, graceful stop windows,
// and no public exposure of /metrics, /health/*, PostgreSQL or Redis.
package deploy_test

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Yhanko/vigia/internal/platform/config"
)

type composeFile struct {
	Services map[string]service `yaml:"services"`
}

type service struct {
	Image           string            `yaml:"image"`
	Command         []string          `yaml:"command"`
	Environment     map[string]string `yaml:"environment"`
	Ports           yaml.Node         `yaml:"ports"`
	Networks        []string          `yaml:"networks"`
	Profiles        []string          `yaml:"profiles"`
	ReadOnly        bool              `yaml:"read_only"`
	CapDrop         []string          `yaml:"cap_drop"`
	SecurityOpt     []string          `yaml:"security_opt"`
	StopGracePeriod string            `yaml:"stop_grace_period"`
	Healthcheck     struct {
		Test    []string `yaml:"test"`
		Disable bool     `yaml:"disable"`
	} `yaml:"healthcheck"`
	Deploy struct {
		Resources struct {
			Limits struct {
				CPUs   string `yaml:"cpus"`
				Memory string `yaml:"memory"`
				PIDs   int    `yaml:"pids"`
			} `yaml:"limits"`
		} `yaml:"resources"`
	} `yaml:"deploy"`
}

func (s service) portStrings(t *testing.T) []string {
	t.Helper()
	if s.Ports.Kind == 0 {
		return nil
	}
	var out []string
	if err := s.Ports.Decode(&out); err != nil {
		t.Fatalf("decode ports: %v", err)
	}
	return out
}

func loadComposePath(t *testing.T, relPath string) composeFile {
	t.Helper()
	raw, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var c composeFile
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse %s: %v", relPath, err)
	}
	if len(c.Services) == 0 {
		t.Fatalf("%s has no services", relPath)
	}
	return c
}

func loadCompose(t *testing.T) composeFile {
	return loadComposePath(t, "../../compose.yaml")
}

// mebibytes parses compose sizes ("256M") and Go sizes ("200MiB").
func mebibytes(t *testing.T, v string) int {
	t.Helper()
	v = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(v), "iB"), "B")
	mult := 1
	switch {
	case strings.HasSuffix(v, "G"):
		mult, v = 1024, strings.TrimSuffix(v, "G")
	case strings.HasSuffix(v, "M"):
		v = strings.TrimSuffix(v, "M")
	default:
		t.Fatalf("unsupported size %q", v)
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("size %q: %v", v, err)
	}
	return n * mult
}

func TestEveryServiceHasResourceLimits(t *testing.T) {
	for name, svc := range loadCompose(t).Services {
		l := svc.Deploy.Resources.Limits
		if l.CPUs == "" || l.Memory == "" || l.PIDs <= 0 {
			t.Errorf("%s: needs cpus, memory and pids limits, got %+v", name, l)
		}
	}
}

func TestGoProcessesHaveHeapLimitAndGracefulStop(t *testing.T) {
	goServices := map[string]bool{"migrate": false, "api": true, "worker": true, "dispatcher": true, "fetcher": true, "evaluator": true}
	c := loadCompose(t)
	for name, longRunning := range goServices {
		svc, ok := c.Services[name]
		if !ok {
			t.Errorf("%s: missing from compose.yaml", name)
			continue
		}
		limit := mebibytes(t, svc.Deploy.Resources.Limits.Memory)
		heap, ok := svc.Environment["GOMEMLIMIT"]
		if !ok {
			t.Errorf("%s: GOMEMLIMIT not set", name)
			continue
		}
		if h := mebibytes(t, heap); h >= limit || h < limit/2 {
			t.Errorf("%s: GOMEMLIMIT %s should be 50-99%% of the %s container limit", name, heap, svc.Deploy.Resources.Limits.Memory)
		}
		if !longRunning {
			continue
		}
		if svc.StopGracePeriod == "" {
			t.Errorf("%s: stop_grace_period not set", name)
		}
		if svc.Healthcheck.Disable || len(svc.Healthcheck.Test) == 0 {
			t.Errorf("%s: needs a healthcheck on the internal admin listener", name)
		}
	}
}

// TestInternalEndpointsNotPublished: ADMIN_PORT (/metrics, /health/*),
// PostgreSQL and Redis are never published, and anything published binds to
// loopback only (the reverse proxy is the only public entry point).
func TestInternalEndpointsNotPublished(t *testing.T) {
	forbidden := []string{":9090", ":5432", ":6379"}
	for name, svc := range loadCompose(t).Services {
		for _, p := range svc.portStrings(t) {
			if !strings.HasPrefix(p, "127.0.0.1:") {
				t.Errorf("%s: port %q must bind to 127.0.0.1", name, p)
			}
			for _, f := range forbidden {
				if strings.HasSuffix(p, f) {
					t.Errorf("%s: internal port %q must not be published", name, p)
				}
			}
		}
	}
	for _, name := range []string{"db", "redis", "worker", "dispatcher", "fetcher", "evaluator", "backup"} {
		svc := loadCompose(t).Services[name]
		if len(svc.portStrings(t)) != 0 {
			t.Errorf("%s: must not publish ports, has %v", name, svc.portStrings(t))
		}
		if len(svc.Networks) != 1 || svc.Networks[0] != "backend" {
			t.Errorf("%s: must live only on the internal backend network, has %v", name, svc.Networks)
		}
	}
}

// TestProdComposeHardening guards the production overlay (ADR-010, TASKS 2.9):
// only caddy exposes public ports (80/443), caddy has no access to the backend
// network, api/web clear host ports, mailpit is disabled in production, and
// every app image is pinned by commit SHA tag rather than :latest.
func TestProdComposeHardening(t *testing.T) {
	prod := loadComposePath(t, "../../compose.prod.yaml")

	caddy, ok := prod.Services["caddy"]
	if !ok {
		t.Fatal("compose.prod.yaml must define caddy reverse proxy")
	}
	if !strings.Contains(caddy.Image, "@sha256:") {
		t.Errorf("caddy image %q must be pinned by sha256 digest", caddy.Image)
	}
	if !caddy.ReadOnly {
		t.Error("caddy must run with read_only: true")
	}
	if len(caddy.CapDrop) != 1 || caddy.CapDrop[0] != "ALL" {
		t.Errorf("caddy must drop ALL capabilities, got %v", caddy.CapDrop)
	}
	if len(caddy.Networks) != 1 || caddy.Networks[0] != "edge" {
		t.Errorf("caddy must only join the edge network (no direct DB/Redis access), got %v", caddy.Networks)
	}
	l := caddy.Deploy.Resources.Limits
	if l.CPUs == "" || l.Memory == "" || l.PIDs <= 0 {
		t.Errorf("caddy needs cpus, memory and pids limits, got %+v", l)
	}
	allowedCaddyPorts := map[string]bool{"80:80": true, "443:443": true, "443:443/udp": true}
	for _, p := range caddy.portStrings(t) {
		if !allowedCaddyPorts[p] {
			t.Errorf("caddy publishes unexpected port %q", p)
		}
	}

	for name, svc := range prod.Services {
		if name == "caddy" {
			continue
		}
		if len(svc.portStrings(t)) != 0 {
			t.Errorf("compose.prod.yaml: %s must not publish host ports, got %v", name, svc.portStrings(t))
		}
		if strings.HasSuffix(svc.Image, ":latest") {
			t.Errorf("compose.prod.yaml: %s must not use :latest image tag", name)
		}
	}

	for _, name := range []string{"api", "web"} {
		svc := prod.Services[name]
		if svc.Ports.Tag != "!reset" {
			t.Errorf("compose.prod.yaml: %s must clear compose.yaml host ports with !reset, got tag %q", name, svc.Ports.Tag)
		}
	}

	mailpit := prod.Services["mailpit"]
	if len(mailpit.Profiles) == 0 || mailpit.Profiles[0] != "dev-only" {
		t.Errorf("compose.prod.yaml: mailpit must be gated behind dev-only profile, got %v", mailpit.Profiles)
	}

	for _, name := range []string{"migrate", "api", "worker", "dispatcher", "fetcher", "evaluator", "web", "backup"} {
		if !strings.Contains(prod.Services[name].Image, "VIGIA_IMAGE_TAG") {
			t.Errorf("compose.prod.yaml: %s image %q must use VIGIA_IMAGE_TAG (immutable commit SHA)", name, prod.Services[name].Image)
		}
	}
}

// TestCaddyfileSecurityInvariants verifies the reverse proxy contract from
// ADR-010, CTO #68 (WhatsApp webhook path redaction) and ADR-019 §3.4 (Brevo IP allowlist).
func TestCaddyfileSecurityInvariants(t *testing.T) {
	raw, err := os.ReadFile("../../infrastructure/docker/caddy/Caddyfile")
	if err != nil {
		t.Fatalf("read Caddyfile: %v", err)
	}
	cfg := string(raw)
	required := []string{
		"admin off",
		"protocols tls1.2 tls1.3",
		"Strict-Transport-Security",
		"/integrations/whatsapp/electrosoftware/webhook/*",
		"log_skip @whatsapp_webhook",
		"request>headers>Authorization delete",
		"request>headers>Cookie delete",
		"request>headers>Apikey delete",
		"/integrations/email/brevo/events",
		"BREVO_WEBHOOK_ALLOWED_IPS",
		"path /metrics /metrics/* /health /health/*",
		"handle @internal_ops",
		"handle @brevo_denied",
		"reverse_proxy api:8080",
		"reverse_proxy web:8080",
	}
	for _, needle := range required {
		if !strings.Contains(cfg, needle) {
			t.Errorf("Caddyfile missing required security directive %q", needle)
		}
	}
	if strings.Contains(cfg, ":9090") {
		t.Error("Caddyfile must never proxy the internal admin/metrics port :9090")
	}
}

// TestMonitoringComposeIsPrivate guards the optional monitoring project: its
// own project name (deploy.sh removes orphans), pinned images, limits, no
// writable root and nothing published outside loopback.
func TestMonitoringComposeIsPrivate(t *testing.T) {
	const path = "../../compose.monitoring.yaml"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nname: vigia-monitoring\n") {
		t.Error("monitoring must be a separate compose project")
	}
	for name, svc := range loadComposePath(t, path).Services {
		if !strings.Contains(svc.Image, "@sha256:") {
			t.Errorf("%s: image %q must be pinned by digest", name, svc.Image)
		}
		l := svc.Deploy.Resources.Limits
		if l.CPUs == "" || l.Memory == "" || l.PIDs <= 0 {
			t.Errorf("%s: needs resource limits, got %+v", name, l)
		}
		if !svc.ReadOnly || len(svc.CapDrop) != 1 || svc.CapDrop[0] != "ALL" {
			t.Errorf("%s: must be read-only without capabilities", name)
		}
		ports := svc.portStrings(t)
		if name != "grafana" && len(ports) != 0 {
			t.Errorf("%s: must not publish ports, has %v", name, ports)
		}
		for _, p := range ports {
			if !strings.HasPrefix(p, "127.0.0.1:") {
				t.Errorf("%s: port %q must bind to 127.0.0.1", name, p)
			}
		}
	}
}

// TestAlertRunbooksExist: an alert that points to a missing runbook is useless
// at 3 a.m.
func TestAlertRunbooksExist(t *testing.T) {
	raw, err := os.ReadFile("../../infrastructure/monitoring/prometheus/rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Groups []struct {
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	alerts := 0
	for _, g := range f.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			alerts++
			if _, err := os.Stat("../../" + r.Annotations["runbook"]); r.Annotations["runbook"] == "" || err != nil {
				t.Errorf("%s: runbook %q does not exist", r.Alert, r.Annotations["runbook"])
			}
		}
	}
	if alerts == 0 {
		t.Fatal("no alerts found")
	}
}

// TestDatabasePoolsFitMaxConnections: the pools of all processes, plus room for
// migrate, backup, the superuser reserve and an operator, must fit in
// max_connections, or PostgreSQL refuses connections under load.
func TestDatabasePoolsFitMaxConnections(t *testing.T) {
	const reserve = 10
	services := loadComposePath(t, "../../compose.yaml").Services
	maxConns := 0
	for _, arg := range services["db"].Command {
		if v, ok := strings.CutPrefix(arg, "max_connections="); ok {
			maxConns, _ = strconv.Atoi(v)
		}
	}
	if maxConns == 0 {
		t.Fatal("db must set max_connections explicitly: timescaledb-tune picks 25 under a 1 GB limit")
	}
	total := 0
	for name, svc := range services {
		if !strings.Contains(svc.Environment["DATABASE_URL"], "//vigia_app@db") {
			continue
		}
		n := int(config.DefaultDatabaseMaxConns)
		if v := svc.Environment["DATABASE_MAX_CONNS"]; v != "" {
			var err error
			if n, err = strconv.Atoi(v); err != nil {
				t.Fatalf("%s: DATABASE_MAX_CONNS %q", name, v)
			}
		}
		total += n
	}
	if total == 0 || total+reserve > maxConns {
		t.Errorf("pools add up to %d + %d reserved, max_connections is %d", total, reserve, maxConns)
	}
}

// TestPgBouncerOnlyServesTheAPI: River needs LISTEN/NOTIFY, which transaction
// pooling breaks, so only the api may be moved behind PgBouncer.
func TestPgBouncerOnlyServesTheAPI(t *testing.T) {
	services := loadComposePath(t, "../../compose.pgbouncer.yaml").Services
	if len(services) != 2 || !strings.Contains(services["api"].Environment["DATABASE_URL"], "@pgbouncer:6432/") {
		t.Fatalf("overlay must define pgbouncer and move only the api, has %d services", len(services))
	}
	b := services["pgbouncer"]
	if len(b.portStrings(t)) != 0 || !b.ReadOnly || b.Deploy.Resources.Limits.Memory == "" {
		t.Error("pgbouncer must be private, read-only and limited")
	}
}
