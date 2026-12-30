// Package agent implements the Phase 10 lightweight Go Host Agent (README §3.3,
// §7.4, ADR-023 §2.3). Zero third-party dependencies beyond Go stdlib.
//
// Security & resilience guarantees:
//   - TLS 1.2+ mandatory outside loopback, with optional custom CA and
//     optional mutual TLS (--client-cert + --client-key).
//   - Bounded in-memory queue (drops oldest batches under sustained outage).
//   - Gzip-compressed batches sent to POST /api/v1/ingest/metrics using a
//     vg_ing_ ingest key with deterministic event IDs, local label scrubbing,
//     and strict 429/503 Retry-After backoff.
package agent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	DefaultInterval  = 30 * time.Second
	MinInterval      = 5 * time.Second
	MaxInterval      = 5 * time.Minute
	DefaultQueueSize = 200
	DefaultTimeout   = 10 * time.Second
)

// Config holds runtime parameters for the Vigia Host Agent.
type Config struct {
	Endpoint       string
	IngestKey      string
	Interval       time.Duration
	HostLabel      string
	DiskPath       string
	ExtraLabels    map[string]string
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	QueueSize      int
	Timeout        time.Duration
	Logger         *slog.Logger
}

// Validate checks Config invariants including HTTPS and optional mTLS symmetry.
func (c *Config) Validate() error {
	c.Endpoint = strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	if c.Endpoint == "" {
		return errors.New("agent: endpoint is required")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("agent: invalid endpoint URL")
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback) {
		return errors.New("agent: endpoint must use https outside loopback")
	}
	if strings.TrimSpace(c.IngestKey) == "" {
		return errors.New("agent: ingest key is required")
	}
	if c.Interval == 0 {
		c.Interval = DefaultInterval
	}
	if c.Interval < MinInterval || c.Interval > MaxInterval {
		return fmt.Errorf("agent: interval must be between %s and %s", MinInterval, MaxInterval)
	}
	if c.QueueSize <= 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.DiskPath == "" {
		c.DiskPath = "/"
	}
	if (c.ClientCertFile != "") != (c.ClientKeyFile != "") {
		return errors.New("agent: both client-cert and client-key must be set for mTLS")
	}
	if c.HostLabel == "" {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "unknown-host"
		}
		c.HostLabel = hn
	}
	return nil
}

// BuildHTTPClient builds a TLS 1.2+ hardened *http.Client supporting optional
// custom CA and optional mutual TLS (mTLS) client certificates.
func (c *Config) BuildHTTPClient() (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if c.CAFile != "" {
		caPEM, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("agent: read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("agent: invalid PEM in CA file")
		}
		tlsCfg.RootCAs = pool
	}
	if c.ClientCertFile != "" && c.ClientKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(c.ClientCertFile, c.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("agent: load mTLS client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   c.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// MetricPoint matches POST /api/v1/ingest/metrics schema (Phase 3 / ADR-007).
type MetricPoint struct {
	EventID    string            `json:"event_id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"` // gauge | counter
	Value      float64           `json:"value"`
	Labels     map[string]string `json:"labels,omitempty"`
	OccurredAt string            `json:"occurred_at"`
}

// Sampler collects host metrics for a single interval.
type Sampler interface {
	Sample(now time.Time) ([]MetricPoint, error)
}

// Agent periodically samples host metrics, buffers batches in a bounded queue,
// and ships them reliably to Vigia.
type Agent struct {
	cfg            Config
	client         *http.Client
	sampler        Sampler
	logger         *slog.Logger
	mu             sync.Mutex
	queue          [][]MetricPoint
	DroppedBatches atomic.Int64
	SentBatches    atomic.Int64
}

// New constructs a validated Agent ready to run.
func New(cfg Config, sampler Sampler) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cli, err := cfg.BuildHTTPClient()
	if err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if sampler == nil {
		sampler = NewLinuxSampler(cfg.HostLabel, cfg.DiskPath, cfg.ExtraLabels)
	}
	return &Agent{
		cfg:     cfg,
		client:  cli,
		sampler: sampler,
		logger:  logger,
	}, nil
}

// CollectOnce samples metrics, scrubs labels, and enqueues a bounded batch.
func (a *Agent) CollectOnce(now time.Time) error {
	pts, err := a.sampler.Sample(now.UTC())
	if err != nil {
		return err
	}
	if len(pts) == 0 {
		return nil
	}
	for i := range pts {
		pts[i].Labels = ScrubLabels(pts[i].Labels)
	}
	a.enqueue(pts)
	return nil
}

func (a *Agent) enqueue(batch []MetricPoint) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.queue) >= a.cfg.QueueSize {
		a.queue = a.queue[1:]
		a.DroppedBatches.Add(1)
	}
	a.queue = append(a.queue, batch)
}

// QueueLen returns the number of buffered metric batches awaiting delivery.
func (a *Agent) QueueLen() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.queue)
}

// FlushOnce attempts to send all queued batches in FIFO order, stopping on
// transient failure/backpressure and returning the suggested retry delay.
func (a *Agent) FlushOnce(ctx context.Context) (time.Duration, error) {
	for {
		a.mu.Lock()
		if len(a.queue) == 0 {
			a.mu.Unlock()
			return 0, nil
		}
		batch := a.queue[0]
		a.mu.Unlock()

		retryAfter, err := a.sendBatch(ctx, batch)
		if err != nil {
			return retryAfter, err
		}
		a.mu.Lock()
		if len(a.queue) > 0 {
			a.queue = a.queue[1:]
		}
		a.mu.Unlock()
		a.SentBatches.Add(1)
	}
}

func (a *Agent) sendBatch(ctx context.Context, pts []MetricPoint) (time.Duration, error) {
	payload, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"metrics":        pts,
	})
	if err != nil {
		return 0, err
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(payload); err != nil {
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Endpoint+"/api/v1/ingest/metrics", &gzBuf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.IngestKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "vigia-agent/1.0")

	resp, err := a.client.Do(req)
	if err != nil {
		return 5 * time.Second, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return parseRetryAfter(resp.Header.Get("Retry-After")), fmt.Errorf("agent: backpressure HTTP %d", resp.StatusCode)
	case resp.StatusCode >= 500:
		return 5 * time.Second, fmt.Errorf("agent: server error HTTP %d", resp.StatusCode)
	default:
		// 4xx client errors (other than 429) are non-retryable; drop batch so queue never stalls.
		a.logger.Warn("dropping rejected metric batch", "status", resp.StatusCode)
		return 0, nil
	}
}

// Run runs the collect-and-ship loop until ctx is canceled, performing a best-effort
// final flush on shutdown.
func (a *Agent) Run(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.Interval)
	defer ticker.Stop()

	var backoffUntil time.Time
	step := func() {
		if err := a.CollectOnce(time.Now().UTC()); err != nil {
			a.logger.Warn("host sample failed", "error", err)
		}
		if time.Now().Before(backoffUntil) {
			return
		}
		retryAfter, err := a.FlushOnce(ctx)
		if err != nil {
			a.logger.Warn("metric batch delivery deferred", "error", err, "retry_after", retryAfter)
			if retryAfter > 0 {
				backoffUntil = time.Now().Add(retryAfter)
			}
		}
	}

	step()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = a.FlushOnce(flushCtx)
			return
		case <-ticker.C:
			step()
		}
	}
}

var forbiddenLabelKeys = map[string]struct{}{
	"password": {}, "secret": {}, "token": {}, "api_key": {}, "apikey": {},
	"authorization": {}, "email": {}, "user_id": {}, "request_id": {},
	"trace_id": {}, "session_id": {}, "ip": {}, "phone": {},
}

// ScrubLabels enforces local cardinality and secret protection before leaving the host.
func ScrubLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || len(lk) > 64 {
			continue
		}
		if _, banned := forbiddenLabelKeys[lk]; banned {
			continue
		}
		val := strings.TrimSpace(v)
		if len(val) > 128 {
			val = val[:128]
		}
		if val != "" {
			out[lk] = val
		}
	}
	return out
}

// LinuxSampler reads real Linux /proc and statfs host metrics.
type LinuxSampler struct {
	hostLabel   string
	diskPath    string
	extraLabels map[string]string

	mu          sync.Mutex
	hasPrevCPU  bool
	prevTotal   uint64
	prevIdle    uint64
	hasPrevNet  bool
	prevRxBytes uint64
	prevTxBytes uint64
}

// NewLinuxSampler constructs a Linux /proc host metric sampler.
func NewLinuxSampler(hostLabel, diskPath string, extra map[string]string) *LinuxSampler {
	return &LinuxSampler{
		hostLabel:   hostLabel,
		diskPath:    diskPath,
		extraLabels: extra,
	}
}

// Sample reads CPU, memory, load, disk, and network counters from the host OS.
func (s *LinuxSampler) Sample(now time.Time) ([]MetricPoint, error) {
	ts := now.UTC().Format(time.RFC3339Nano)
	baseLabels := make(map[string]string, len(s.extraLabels)+1)
	for k, v := range s.extraLabels {
		baseLabels[k] = v
	}
	baseLabels["host"] = s.hostLabel

	addPoint := func(pts *[]MetricPoint, name, kind string, val float64) {
		*pts = append(*pts, MetricPoint{
			EventID:    deterministicAgentEventID(s.hostLabel, name, ts),
			Name:       name,
			Type:       kind,
			Value:      val,
			Labels:     baseLabels,
			OccurredAt: ts,
		})
	}

	var pts []MetricPoint

	if statBytes, err := os.ReadFile("/proc/stat"); err == nil {
		if total, idle, ok := ParseProcStat(statBytes); ok {
			s.mu.Lock()
			if s.hasPrevCPU && total > s.prevTotal {
				dTotal := float64(total - s.prevTotal)
				dIdle := float64(idle - s.prevIdle)
				pct := (1.0 - dIdle/dTotal) * 100.0
				if pct < 0 {
					pct = 0
				}
				if pct > 100 {
					pct = 100
				}
				addPoint(&pts, "host.cpu.utilization", "gauge", pct)
			}
			s.prevTotal, s.prevIdle, s.hasPrevCPU = total, idle, true
			s.mu.Unlock()
		}
	}

	if memBytes, err := os.ReadFile("/proc/meminfo"); err == nil {
		if usedPct, usedBytes, ok := ParseProcMeminfo(memBytes); ok {
			addPoint(&pts, "host.memory.utilization", "gauge", usedPct)
			addPoint(&pts, "host.memory.used_bytes", "gauge", float64(usedBytes))
		}
	}

	if loadBytes, err := os.ReadFile("/proc/loadavg"); err == nil {
		if load1m, ok := ParseProcLoadavg(loadBytes); ok {
			addPoint(&pts, "host.load.1m", "gauge", load1m)
		}
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs(s.diskPath, &st); err == nil && st.Blocks > 0 {
		used := float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100.0
		if used < 0 {
			used = 0
		}
		if used > 100 {
			used = 100
		}
		addPoint(&pts, "host.disk.utilization", "gauge", used)
	}

	if netBytes, err := os.ReadFile("/proc/net/dev"); err == nil {
		if rx, tx, ok := ParseProcNetDev(netBytes); ok {
			s.mu.Lock()
			if s.hasPrevNet && rx >= s.prevRxBytes && tx >= s.prevTxBytes {
				addPoint(&pts, "host.network.rx_bytes", "counter", float64(rx-s.prevRxBytes))
				addPoint(&pts, "host.network.tx_bytes", "counter", float64(tx-s.prevTxBytes))
			}
			s.prevRxBytes, s.prevTxBytes, s.hasPrevNet = rx, tx, true
			s.mu.Unlock()
		}
	}

	return pts, nil
}

// ParseProcStat parses the aggregate "cpu ..." line from Linux /proc/stat.
func ParseProcStat(data []byte) (total, idle uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		if len(fields) < 4 {
			return 0, 0, false
		}
		for i, f := range fields {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			total += v
			if i == 3 || i == 4 { // idle + iowait
				idle += v
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}

// ParseProcMeminfo computes memory utilization % and used bytes from /proc/meminfo.
func ParseProcMeminfo(data []byte) (usedPct float64, usedBytes uint64, ok bool) {
	var totalKB, availKB uint64
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 || availKB > totalKB {
		return 0, 0, false
	}
	usedKB := totalKB - availKB
	return float64(usedKB) / float64(totalKB) * 100.0, usedKB * 1024, true
}

// ParseProcLoadavg extracts the 1-minute load average from /proc/loadavg.
func ParseProcLoadavg(data []byte) (float64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParseProcNetDev sums rx/tx bytes across all non-loopback interfaces.
func ParseProcNetDev(data []byte) (rxBytes, txBytes uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 == nil && err2 == nil {
			rxBytes += rx
			txBytes += tx
			ok = true
		}
	}
	return rxBytes, txBytes, ok
}

func deterministicAgentEventID(host, name, ts string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(host))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write([]byte(name))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write([]byte(ts))
	return "ag_" + hex.EncodeToString(h.Sum(nil)[:16])
}

func parseRetryAfter(val string) time.Duration {
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 5 * time.Second
}
