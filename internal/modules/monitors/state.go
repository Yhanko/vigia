package monitors

type transition int

const (
	noTransition transition = iota
	wentDown
	recovered
)

type monitorState struct {
	name                string
	failures, successes int32
}

// next applies one check. A monitor goes down after failThreshold failures in
// a row and comes back after okThreshold successes in a row; anything in
// between keeps the state, so a flapping target does not open an incident per
// flap. The first success of a new monitor is not a recovery.
func (s monitorState) next(ok bool, failThreshold, okThreshold int32) (monitorState, transition) {
	if ok {
		s.failures = 0
		s.successes = min(s.successes+1, okThreshold)
		switch {
		case s.name == StatePending:
			s.name = StateUp
		case s.name == StateDown && s.successes >= okThreshold:
			s.name = StateUp
			return s, recovered
		}
		return s, noTransition
	}
	s.successes = 0
	s.failures = min(s.failures+1, failThreshold)
	if s.name != StateDown && s.failures >= failThreshold {
		s.name = StateDown
		return s, wentDown
	}
	return s, noTransition
}
