// Package collect reads host metrics from /proc and mounted filesystems. It
// never reads processes, command lines, users, addresses or environment
// variables (ADR-042 §3).
package collect

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Cardinality caps per host (ADR-042 §3, ADR-007 §3.3).
	maxMounts     = 16
	maxInterfaces = 16
	maxLabelBytes = 128
)

// Metric types accepted by the ingestion API (ADR-007 §3.1).
const (
	TypeGauge   = "gauge"
	TypeCounter = "counter" // delta since the previous sample
)

// Point is one metric sample before an event ID is assigned.
type Point struct {
	Name   string
	Value  float64
	Type   string
	Unit   string
	Time   time.Time
	Labels map[string]string
}

// DiskUsage reports filesystem space in bytes.
type DiskUsage struct {
	Total     uint64
	Free      uint64 // including blocks reserved for root
	Available uint64 // usable by unprivileged users
}

// StatFunc returns the space of the filesystem mounted at path.
type StatFunc func(path string) (DiskUsage, error)

// Collector samples host metrics. It keeps the previous CPU and network
// counters, so it must not be used from several goroutines.
type Collector struct {
	procRoot string
	host     string
	stat     StatFunc

	prevCPU *cpuTimes
	prevNet map[string]netCounters
}

// New builds a Collector that reads procRoot (normally "/proc").
func New(procRoot, host string, stat StatFunc) *Collector {
	return &Collector{procRoot: procRoot, host: truncate(host), stat: stat}
}

// Collect returns every metric that could be read. A failing source does not
// prevent the others from being reported; all failures are joined in err.
func (c *Collector) Collect(now time.Time) ([]Point, error) {
	var (
		points []Point
		errs   []error
	)
	for _, source := range []func(time.Time) ([]Point, error){
		c.cpu, c.memory, c.load, c.uptime, c.disks, c.network,
	} {
		p, err := source(now)
		points = append(points, p...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return points, errors.Join(errs...)
}

func (c *Collector) point(now time.Time, name, typ, unit string, v float64, extra ...string) Point {
	labels := map[string]string{"host": c.host}
	for i := 0; i+1 < len(extra); i += 2 {
		labels[extra[i]] = truncate(extra[i+1])
	}
	return Point{Name: name, Value: v, Type: typ, Unit: unit, Time: now, Labels: labels}
}

func (c *Collector) gauge(now time.Time, name, unit string, v float64, extra ...string) Point {
	return c.point(now, name, TypeGauge, unit, v, extra...)
}

type cpuTimes struct{ idle, total uint64 }

func (c *Collector) cpu(now time.Time) ([]Point, error) {
	lines, err := c.readLines("stat")
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "cpu" {
			continue
		}
		// user nice system idle iowait irq softirq steal; guest time is already
		// included in user, so later columns are ignored.
		vals := f[1:]
		if len(vals) > 8 {
			vals = vals[:8]
		}
		if len(vals) < 4 {
			return nil, errors.New("collect: truncated cpu line")
		}
		var cur cpuTimes
		for i, raw := range vals {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return nil, errors.New("collect: invalid cpu counter")
			}
			cur.total += v
			if i == 3 || i == 4 {
				cur.idle += v
			}
		}
		prev := c.prevCPU
		c.prevCPU = &cur
		// The first sample has no reference, and counters may go backwards after
		// a checkpoint/restore or CPU hot-unplug: skip instead of reporting noise.
		if prev == nil || cur.total <= prev.total || cur.idle < prev.idle {
			return nil, nil
		}
		used := 1 - float64(cur.idle-prev.idle)/float64(cur.total-prev.total)
		return []Point{c.gauge(now, "host.cpu.utilization", "ratio", clampRatio(used))}, nil
	}
	return nil, errors.New("collect: cpu line not found")
}

func (c *Collector) memory(now time.Time) ([]Point, error) {
	lines, err := c.readLines("meminfo")
	if err != nil {
		return nil, err
	}
	kb := make(map[string]uint64)
	for _, line := range lines {
		key, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			kb[key] = v
		}
	}
	total, okTotal := kb["MemTotal"]
	avail, okAvail := kb["MemAvailable"]
	if !okTotal || !okAvail || total == 0 {
		return nil, errors.New("collect: incomplete meminfo")
	}
	points := []Point{
		c.gauge(now, "host.memory.used_ratio", "ratio", clampRatio(1-float64(avail)/float64(total))),
		c.gauge(now, "host.memory.available_bytes", "bytes", float64(avail)*1024),
	}
	if swap := kb["SwapTotal"]; swap > 0 {
		points = append(points, c.gauge(now, "host.swap.used_ratio", "ratio",
			clampRatio(1-float64(kb["SwapFree"])/float64(swap))))
	}
	return points, nil
}

func (c *Collector) load(now time.Time) ([]Point, error) {
	v, err := c.firstFloat("loadavg")
	if err != nil {
		return nil, err
	}
	return []Point{c.gauge(now, "host.load1", "load", v)}, nil
}

func (c *Collector) uptime(now time.Time) ([]Point, error) {
	v, err := c.firstFloat("uptime")
	if err != nil {
		return nil, err
	}
	return []Point{c.gauge(now, "host.uptime_seconds", "seconds", v)}, nil
}

// Only filesystems backed by a block device or a pool are reported; overlay,
// tmpfs and similar would create short-lived series.
var realFilesystems = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"zfs": true, "f2fs": true, "vfat": true, "exfat": true, "ntfs3": true,
}

func (c *Collector) disks(now time.Time) ([]Point, error) {
	// "self/mounts" is the agent's own view and needs no privileges.
	lines, err := c.readLines("self/mounts")
	if err != nil {
		return nil, err
	}
	seenDevice := make(map[string]bool)
	var mounts []string
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 || !realFilesystems[f[2]] || seenDevice[f[0]] {
			continue // bind mounts repeat the device: keep the first
		}
		seenDevice[f[0]] = true
		mounts = append(mounts, unescapeMount(f[1]))
	}
	sort.Strings(mounts)
	if len(mounts) > maxMounts {
		mounts = mounts[:maxMounts]
	}
	var (
		points []Point
		errs   []error
	)
	for _, m := range mounts {
		u, err := c.stat(m)
		if err != nil {
			errs = append(errs, fmt.Errorf("collect: stat filesystem: %w", err))
			continue
		}
		// Same formula as df: blocks reserved for root are neither used nor free.
		used := saturatingSub(u.Total, u.Free)
		if used+u.Available == 0 {
			continue
		}
		points = append(points,
			c.gauge(now, "host.disk.used_ratio", "ratio", clampRatio(float64(used)/float64(used+u.Available)), "mount", m),
			c.gauge(now, "host.disk.free_bytes", "bytes", float64(u.Available), "mount", m),
		)
	}
	return points, errors.Join(errs...)
}

type netCounters struct{ rx, tx uint64 }

func (c *Collector) network(now time.Time) ([]Point, error) {
	lines, err := c.readLines("net/dev")
	if err != nil {
		return nil, err
	}
	cur := make(map[string]netCounters)
	for _, line := range lines {
		name, rest, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || !reportInterface(name) {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, errRx := strconv.ParseUint(f[0], 10, 64)
		tx, errTx := strconv.ParseUint(f[8], 10, 64)
		if errRx != nil || errTx != nil {
			continue
		}
		cur[name] = netCounters{rx: rx, tx: tx}
	}
	prev := c.prevNet
	c.prevNet = cur

	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > maxInterfaces {
		names = names[:maxInterfaces]
	}
	var points []Point
	for _, n := range names {
		p, ok := prev[n]
		// A counter that went backwards means the interface was recreated.
		if !ok || cur[n].rx < p.rx || cur[n].tx < p.tx {
			continue
		}
		points = append(points,
			c.point(now, "host.network.receive_bytes", TypeCounter, "bytes", float64(cur[n].rx-p.rx), "interface", n),
			c.point(now, "host.network.transmit_bytes", TypeCounter, "bytes", float64(cur[n].tx-p.tx), "interface", n),
		)
	}
	return points, nil
}

func reportInterface(name string) bool {
	if name == "" || name == "lo" {
		return false
	}
	for _, prefix := range []string{"veth", "docker", "br-", "virbr", "cali", "flannel", "cni", "tap", "dummy"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func (c *Collector) readLines(rel string) ([]string, error) {
	f, err := os.Open(filepath.Join(c.procRoot, rel)) //nolint:gosec // G304: rel is always a constant of this package
	if err != nil {
		return nil, fmt.Errorf("collect: open %s: %w", rel, err)
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // the "intr" line of /proc/stat is long
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("collect: read %s: %w", rel, err)
	}
	return lines, nil
}

func (c *Collector) firstFloat(rel string) (float64, error) {
	lines, err := c.readLines(rel)
	if err != nil {
		return 0, err
	}
	if len(lines) > 0 {
		if f := strings.Fields(lines[0]); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 && !math.IsInf(v, 0) && !math.IsNaN(v) {
				return v, nil
			}
		}
	}
	return 0, fmt.Errorf("collect: invalid content in %s", rel)
}

// unescapeMount decodes the octal escapes used by /proc/self/mounts.
func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func saturatingSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

func clampRatio(v float64) float64 { return math.Min(1, math.Max(0, v)) }

// truncate keeps a label valid for the API: no control characters, valid UTF-8
// and at most maxLabelBytes bytes.
func truncate(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) > maxLabelBytes {
		s = strings.ToValidUTF8(s[:maxLabelBytes], "")
	}
	return s
}
