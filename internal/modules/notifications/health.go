package notifications

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/jobs"
)

const defaultDegradeAfter = 2 * time.Minute // ADR-018 §3.6

type channelHealthState struct {
	unhealthySince time.Time
	degraded       bool
	lastDetail     string
}

// HealthMonitor periodically probes any port.Sender that also implements
// port.HealthChecker (e.g. WhatsApp ElectroSoftware connectionState every 1 min)
// and marks the channel degraded if unhealthy for > 2 minutes (ADR-018 §3.6).
type HealthMonitor struct {
	mu           sync.RWMutex
	checkers     map[port.Channel]port.HealthChecker
	states       map[port.Channel]*channelHealthState
	degradeAfter time.Duration
	clk          clock.Clock
	logger       *slog.Logger
}

// NewHealthMonitor constructs a HealthMonitor from the active senders.
func NewHealthMonitor(senders []port.Sender, degradeAfter time.Duration, clk clock.Clock, logger *slog.Logger) *HealthMonitor {
	if degradeAfter <= 0 {
		degradeAfter = defaultDegradeAfter
	}
	if clk == nil {
		clk = clock.System{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	checkers := make(map[port.Channel]port.HealthChecker)
	for _, s := range senders {
		if hc, ok := s.(port.HealthChecker); ok {
			checkers[s.Channel()] = hc
		}
	}
	return &HealthMonitor{
		checkers:     checkers,
		states:       make(map[port.Channel]*channelHealthState, len(checkers)),
		degradeAfter: degradeAfter,
		clk:          clk,
		logger:       logger,
	}
}

// HasCheckers reports whether at least one active sender implements port.HealthChecker.
func (m *HealthMonitor) HasCheckers() bool {
	if m == nil {
		return false
	}
	return len(m.checkers) > 0
}

// IsDegraded reports whether ch is currently marked degraded (unhealthy > degradeAfter).
func (m *HealthMonitor) IsDegraded(ch port.Channel) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st, ok := m.states[ch]
	return ok && st.degraded
}

// RecordEvent updates channel health immediately from a provider inbound
// connection_up / connection_down webhook event (ADR-018 §3.6, CTO #65).
func (m *HealthMonitor) RecordEvent(ch port.Channel, up bool, detail string) {
	if m == nil {
		return
	}
	now := m.clk.Now().UTC()
	m.mu.Lock()
	st, ok := m.states[ch]
	if !ok {
		st = &channelHealthState{}
		m.states[ch] = st
	}
	st.lastDetail = detail
	if up {
		st.unhealthySince = time.Time{}
		st.degraded = false
	} else {
		if st.unhealthySince.IsZero() {
			st.unhealthySince = now
		}
		// Immediate explicit disconnect event degrades the channel right away
		// (or after degradeAfter if desired; ADR-018 §3.6 says connection.update
		// updates state immediately).
		st.degraded = true
	}
	degraded := st.degraded
	m.mu.Unlock()

	m.logger.Info("notification provider health updated from webhook",
		"channel", string(ch),
		"healthy", up,
		"degraded", degraded,
		"detail", detail,
	)
}

// ProbeAll runs Health(ctx) on every registered HealthChecker and updates degradation state.
func (m *HealthMonitor) ProbeAll(ctx context.Context) {
	if m == nil {
		return
	}
	now := m.clk.Now().UTC()
	for ch, hc := range m.checkers {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		status, err := hc.Health(probeCtx)
		cancel()

		healthy := err == nil && status.Healthy
		detail := status.Detail
		if err != nil && detail == "" {
			detail = "probe_error"
		}

		m.mu.Lock()
		st, ok := m.states[ch]
		if !ok {
			st = &channelHealthState{}
			m.states[ch] = st
		}
		st.lastDetail = detail
		if healthy {
			st.unhealthySince = time.Time{}
			st.degraded = false
		} else {
			if st.unhealthySince.IsZero() {
				st.unhealthySince = now
			}
			if !now.Before(st.unhealthySince.Add(m.degradeAfter)) {
				st.degraded = true
			}
		}
		degraded := st.degraded
		m.mu.Unlock()

		m.logger.Info("notification provider health probed",
			"channel", string(ch),
			"healthy", healthy,
			"degraded", degraded,
			"state", detail,
		)
	}
}

// CheckProviderHealthArgs is the periodic River job args for probing provider health
// every minute (ADR-018 §3.6).
type CheckProviderHealthArgs struct{}

// Kind returns the River job kind.
func (CheckProviderHealthArgs) Kind() string { return "notifications.check_provider_health" }

// InsertOpts pins the job to the maintenance queue with 1-minute uniqueness.
func (CheckProviderHealthArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueMaintenance,
		MaxAttempts: 1,
		UniqueOpts: river.UniqueOpts{
			ByPeriod: time.Minute,
		},
	}
}

// CheckProviderHealthWorker executes CheckProviderHealthArgs.
type CheckProviderHealthWorker struct {
	river.WorkerDefaults[CheckProviderHealthArgs]
	monitor *HealthMonitor
}

// NewCheckProviderHealthWorker constructs a CheckProviderHealthWorker.
func NewCheckProviderHealthWorker(m *HealthMonitor) *CheckProviderHealthWorker {
	return &CheckProviderHealthWorker{monitor: m}
}

// Work probes all registered HealthCheckers.
func (w *CheckProviderHealthWorker) Work(ctx context.Context, _ *river.Job[CheckProviderHealthArgs]) error {
	w.monitor.ProbeAll(ctx)
	return nil
}
