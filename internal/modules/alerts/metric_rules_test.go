package alerts

import (
	"testing"
	"time"
)

func TestMetricQueryDefinitionValidation_NoSQL(t *testing.T) {
	valid := MetricQueryDefinition{
		Version:     1,
		Metric:      "host.cpu.load1",
		Filters:     map[string]string{"host": "web-01"},
		Aggregation: "avg",
		Window:      "5m",
		GroupBy:     []string{"host"},
	}
	win, err := valid.Validate()
	if err != nil || win != 5*time.Minute {
		t.Fatalf("valid query failed: win=%v err=%v", win, err)
	}

	invalidCases := []struct {
		name string
		q    MetricQueryDefinition
	}{
		{"SQL injection in metric name", MetricQueryDefinition{Metric: "cpu; DROP TABLE metrics;--", Aggregation: "avg", Window: "5m"}},
		{"SQL injection in group_by", MetricQueryDefinition{Metric: "cpu", Aggregation: "avg", Window: "5m", GroupBy: []string{"host' OR '1'='1"}}},
		{"SQL injection in filter key", MetricQueryDefinition{Metric: "cpu", Aggregation: "avg", Window: "5m", Filters: map[string]string{"host;SELECT": "a"}}},
		{"window below 1m", MetricQueryDefinition{Metric: "cpu", Aggregation: "avg", Window: "10s"}},
		{"window above 24h", MetricQueryDefinition{Metric: "cpu", Aggregation: "avg", Window: "48h"}},
		{"unsupported aggregation", MetricQueryDefinition{Metric: "cpu", Aggregation: "percentile", Window: "5m"}},
		{"too many group_by", MetricQueryDefinition{Metric: "cpu", Aggregation: "avg", Window: "5m", GroupBy: []string{"a", "b", "c", "d"}}},
		{"unsupported version", MetricQueryDefinition{Version: 2, Metric: "cpu", Aggregation: "avg", Window: "5m"}},
	}
	for _, tc := range invalidCases {
		if _, err := tc.q.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestEvaluateTransition_StateMachineLifecycle(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cfg := EvalRuleConfig{
		ForDuration:    5 * time.Minute,
		RepeatInterval: 60 * time.Minute,
		NoDataBehavior: NoDataOK,
	}

	// Normal -> Pending on first breach.
	r1 := EvaluateTransition(EvalStateSnapshot{State: StateNormal}, true, false, cfg, t0)
	if r1.Next.State != StatePending || r1.Transition != TransitionPending || r1.OpenIncident {
		t.Fatalf("t0 breach: got %+v", r1)
	}

	// Pending -> Normal if condition clears before for_seconds.
	rCancel := EvaluateTransition(r1.Next, false, false, cfg, t0.Add(2*time.Minute))
	if rCancel.Next.State != StateNormal || rCancel.Transition != TransitionNormal || rCancel.RecoverIncident {
		t.Fatalf("early clear: got %+v", rCancel)
	}

	// Pending stays Pending at 4m59s.
	rStill := EvaluateTransition(r1.Next, true, false, cfg, t0.Add(4*time.Minute+59*time.Second))
	if rStill.Next.State != StatePending || rStill.ShouldNotify {
		t.Fatalf("at 4m59s: got %+v", rStill)
	}

	// Pending -> Firing at 5m00s: opens incident + notifies!
	rFire := EvaluateTransition(rStill.Next, true, false, cfg, t0.Add(5*time.Minute))
	if rFire.Next.State != StateFiring || rFire.Transition != TransitionFiring || !rFire.OpenIncident || !rFire.ShouldNotify {
		t.Fatalf("at 5m: got %+v", rFire)
	}

	// Firing at +30m: stays Firing, no repeat notification yet.
	rHold := EvaluateTransition(rFire.Next, true, false, cfg, t0.Add(35*time.Minute))
	if rHold.Next.State != StateFiring || rHold.ShouldNotify {
		t.Fatalf("at +30m firing: got %+v", rHold)
	}

	// Firing at +60m: repeat notification!
	rRep := EvaluateTransition(rHold.Next, true, false, cfg, t0.Add(65*time.Minute))
	if rRep.Next.State != StateFiring || rRep.Transition != TransitionRepeat || !rRep.ShouldNotify {
		t.Fatalf("at +60m repeat: got %+v", rRep)
	}

	// Firing -> Resolved when condition clears: recovers incident + notifies!
	rRes := EvaluateTransition(rRep.Next, false, false, cfg, t0.Add(70*time.Minute))
	if rRes.Next.State != StateResolved || rRes.Transition != TransitionResolved || !rRes.RecoverIncident || !rRes.ShouldNotify {
		t.Fatalf("recovery: got %+v", rRes)
	}

	// NoData modes: keep preserves Firing; alert triggers Firing; ok resolves Firing.
	rKeep := EvaluateTransition(rFire.Next, false, true, EvalRuleConfig{NoDataBehavior: NoDataKeep}, t0.Add(10*time.Minute))
	if rKeep.Next.State != StateFiring || rKeep.ShouldNotify {
		t.Fatalf("noData=keep: got %+v", rKeep)
	}
	rNoDataAlert := EvaluateTransition(EvalStateSnapshot{State: StateNormal}, false, true, EvalRuleConfig{NoDataBehavior: NoDataAlert}, t0)
	if rNoDataAlert.Next.State != StateFiring || !rNoDataAlert.OpenIncident {
		t.Fatalf("noData=alert: got %+v", rNoDataAlert)
	}
}

// FuzzEvaluateTransition verifies state-machine invariants across arbitrary
// sequences of condition/noData/clock steps (TASKS Fase 4 property/fuzz test).
func FuzzEvaluateTransition(f *testing.F) {
	f.Add([]byte{1, 1, 1, 0, 1, 2, 0}, uint16(60), uint16(120), uint8(0))
	f.Add([]byte{2, 2, 0, 1, 0, 1, 1, 1}, uint16(0), uint16(30), uint8(1))
	f.Add([]byte{1, 0, 1, 2, 1, 0}, uint16(300), uint16(600), uint8(2))

	f.Fuzz(func(t *testing.T, steps []byte, forSec uint16, repeatSec uint16, noDataMode uint8) {
		mode := NoDataOK
		switch noDataMode % 3 {
		case 1:
			mode = NoDataAlert
		case 2:
			mode = NoDataKeep
		}
		cfg := EvalRuleConfig{
			ForDuration:    time.Duration(forSec%3600) * time.Second,
			RepeatInterval: time.Duration(repeatSec%7200) * time.Second,
			NoDataBehavior: mode,
		}
		now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
		state := EvalStateSnapshot{State: StateNormal}

		for _, b := range steps {
			now = now.Add(time.Duration(1+(b>>3)) * time.Second)
			condTrue := (b & 1) == 1
			noData := (b & 2) == 2

			res := EvaluateTransition(state, condTrue, noData, cfg, now)
			switch res.Next.State {
			case StateNormal, StatePending, StateFiring, StateResolved:
			default:
				t.Fatalf("invalid state %q", res.Next.State)
			}
			if res.OpenIncident && res.RecoverIncident {
				t.Fatal("cannot open and recover incident in same step")
			}
			if res.RecoverIncident && state.State != StateFiring {
				t.Fatalf("recovered incident from non-firing state %q", state.State)
			}
			if res.Next.State == StatePending && res.Next.PendingSince == nil {
				t.Fatal("pending state must carry PendingSince")
			}
			if res.Next.State == StateFiring && res.Next.FiringSince == nil {
				t.Fatal("firing state must carry FiringSince")
			}
			state = res.Next
		}
	})
}
