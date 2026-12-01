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
)

type composeFile struct {
	Services map[string]service `yaml:"services"`
}

type service struct {
	Image           string            `yaml:"image"`
	Command         []string          `yaml:"command"`
	Environment     map[string]string `yaml:"environment"`
	Ports           []string          `yaml:"ports"`
	Networks        []string          `yaml:"networks"`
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

func loadCompose(t *testing.T) composeFile {
	t.Helper()
	raw, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatalf("read compose.yaml: %v", err)
	}
	var c composeFile
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse compose.yaml: %v", err)
	}
	if len(c.Services) == 0 {
		t.Fatal("compose.yaml has no services")
	}
	return c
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
	goServices := map[string]bool{"migrate": false, "api": true, "worker": true, "dispatcher": true}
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
		for _, p := range svc.Ports {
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
	for _, name := range []string{"db", "redis", "worker", "dispatcher", "backup"} {
		svc := loadCompose(t).Services[name]
		if len(svc.Ports) != 0 {
			t.Errorf("%s: must not publish ports, has %v", name, svc.Ports)
		}
		if len(svc.Networks) != 1 || svc.Networks[0] != "backend" {
			t.Errorf("%s: must live only on the internal backend network, has %v", name, svc.Networks)
		}
	}
}
