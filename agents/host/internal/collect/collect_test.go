package collect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func writeProc(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func baseProc() map[string]string {
	return map[string]string{
		"stat":    "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 1 1 1\n",
		"meminfo": "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n",
		"loadavg": "1.50 1.0 0.5 1/100 200\n",
		"uptime":  "3600.5 7000.0\n",
		"self/mounts": "/dev/sda1 / ext4 rw 0 0\n/dev/sda1 /bind ext4 rw 0 0\n" +
			"overlay /var/lib/docker/x overlay rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n",
		"net/dev": "Inter-| Receive | Transmit\n face |bytes packets\n" +
			"    lo: 5 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n  eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\nveth12: 9 0 0 0 0 0 0 0 9 0 0 0 0 0 0 0\n",
	}
}

func fakeStat(string) (DiskUsage, error) {
	return DiskUsage{Total: 1000, Free: 400, Available: 200}, nil
}

func find(points []Point, name, labelKey, labelValue string) (Point, bool) {
	for _, p := range points {
		if p.Name == name && (labelKey == "" || p.Labels[labelKey] == labelValue) {
			return p, true
		}
	}
	return Point{}, false
}

func want(t *testing.T, points []Point, name, key, val string, v float64) Point {
	t.Helper()
	p, ok := find(points, name, key, val)
	if !ok {
		t.Fatalf("missing %s{%s=%s}", name, key, val)
	}
	if d := p.Value - v; d > 1e-9 || d < -1e-9 {
		t.Fatalf("%s = %v, want %v", name, p.Value, v)
	}
	return p
}

func TestCollect(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, baseProc())
	c := New(root, "web-1", fakeStat)

	first, err := c.Collect(t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"host.cpu.utilization", "host.network.receive_bytes"} {
		if _, ok := find(first, name, "", ""); ok {
			t.Errorf("%s needs a reference sample and must be absent from the first one", name)
		}
	}
	want(t, first, "host.memory.used_ratio", "", "", 0.75)
	want(t, first, "host.memory.available_bytes", "", "", 250*1024)
	want(t, first, "host.swap.used_ratio", "", "", 0.6)
	want(t, first, "host.load1", "", "", 1.5)
	want(t, first, "host.uptime_seconds", "", "", 3600.5)
	want(t, first, "host.disk.used_ratio", "mount", "/", 0.75) // 600 / (600+200)
	want(t, first, "host.disk.free_bytes", "mount", "/mnt/my disk", 200)
	for _, p := range first {
		if p.Labels["host"] != "web-1" {
			t.Errorf("%s without host label", p.Name)
		}
		if m := p.Labels["mount"]; m == "/bind" || strings.HasPrefix(m, "/var/lib/docker") || m == "/run" {
			t.Errorf("mount %q must be ignored", m)
		}
	}

	writeProc(t, root, map[string]string{
		"stat":    "cpu  150 0 150 750 150 0 0 0 0 0\n",
		"net/dev": "  eth0: 1500 0 0 0 0 0 0 0 2100 0 0 0 0 0 0 0\n",
	})
	second, err := c.Collect(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want(t, second, "host.cpu.utilization", "", "", 0.5)
	if p := want(t, second, "host.network.receive_bytes", "interface", "eth0", 500); p.Type != TypeCounter {
		t.Errorf("network type = %q", p.Type)
	}
	want(t, second, "host.network.transmit_bytes", "interface", "eth0", 100)
}

func TestCountersGoingBackwardsAreSkipped(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, baseProc())
	c := New(root, "h", fakeStat)
	if _, err := c.Collect(t0); err != nil {
		t.Fatal(err)
	}
	writeProc(t, root, map[string]string{
		"stat":    "cpu  1 0 1 7 1 0 0 0\n",
		"net/dev": "eth0: 10 0 0 0 0 0 0 0 20 0 0 0 0 0 0 0\n",
	})
	points, err := c.Collect(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"host.cpu.utilization", "host.network.receive_bytes", "host.network.transmit_bytes"} {
		if p, ok := find(points, name, "", ""); ok {
			t.Errorf("%s = %v after a counter reset", name, p.Value)
		}
	}
}

func TestBrokenSourcesDoNotHideTheOthers(t *testing.T) {
	root := t.TempDir()
	files := baseProc()
	files["stat"] = "cpu  1 2\n"
	files["meminfo"] = "MemTotal: x kB\n"
	files["loadavg"] = "NaN\n"
	files["net/dev"] = "eth0: 1 2\n"
	delete(files, "self/mounts")
	writeProc(t, root, files)
	points, err := New(root, "h", fakeStat).Collect(t0)
	if err == nil {
		t.Fatal("expected an error describing the broken sources")
	}
	want(t, points, "host.uptime_seconds", "", "", 3600.5)
	if len(points) != 1 {
		t.Fatalf("got %d points, want only uptime", len(points))
	}
}

func TestStatErrorKeepsOtherMounts(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, baseProc())
	points, err := New(root, "h", func(p string) (DiskUsage, error) {
		if p == "/" {
			return DiskUsage{}, errors.New("stale")
		}
		return fakeStat(p)
	}).Collect(t0)
	if err == nil {
		t.Fatal("expected error")
	}
	if _, ok := find(points, "host.disk.free_bytes", "mount", "/mnt/my disk"); !ok {
		t.Fatal("the healthy mount was lost")
	}
}

func TestCardinalityCapsAndLabels(t *testing.T) {
	root := t.TempDir()
	files := baseProc()
	var mounts, net1 strings.Builder
	for i := range 40 {
		fmt.Fprintf(&mounts, "/dev/sd%d /m%02d ext4 rw 0 0\n", i, i)
		fmt.Fprintf(&net1, "eth%02d: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n", i)
	}
	files["self/mounts"], files["net/dev"] = mounts.String(), net1.String()
	writeProc(t, root, files)
	c := New(root, "bad\nname"+strings.Repeat("é", 200), fakeStat)
	if _, err := c.Collect(t0); err != nil {
		t.Fatal(err)
	}
	points, err := c.Collect(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[string]bool{"mount": {}, "interface": {}}
	for _, p := range points {
		for k := range seen {
			if v := p.Labels[k]; v != "" {
				seen[k][v] = true
			}
		}
		if h := p.Labels["host"]; len(h) > maxLabelBytes || !utf8.ValidString(h) || strings.Contains(h, "\n") {
			t.Fatalf("invalid host label %q", h)
		}
	}
	if len(seen["mount"]) != maxMounts || len(seen["interface"]) != maxInterfaces {
		t.Fatalf("caps not applied: %d mounts, %d interfaces", len(seen["mount"]), len(seen["interface"]))
	}
}

func TestRealProc(t *testing.T) {
	c := New("/proc", "h", Statfs)
	points, err := c.Collect(time.Now())
	if err != nil {
		t.Logf("partial read: %v", err)
	}
	if _, ok := find(points, "host.memory.used_ratio", "", ""); !ok {
		t.Fatal("memory not read from the real /proc")
	}
}
