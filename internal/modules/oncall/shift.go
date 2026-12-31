package oncall

import (
	"fmt"
	"slices"
	"time"
	_ "time/tzdata" // the production image has no zone files

	"github.com/google/uuid"
)

// rotation is a schedule ready to be asked who is on call.
type rotation struct {
	loc          *time.Location
	start        time.Time // midnight UTC of the first local date
	hour, minute int
	days         int // of each shift
	participants []uuid.UUID
}

func newRotation(timezone, kind, handover, startDate string, participants []uuid.UUID) (rotation, error) {
	loc, err := time.LoadLocation(timezone)
	if err != nil || timezone == "" || timezone == "Local" {
		return rotation{}, fmt.Errorf("%w: unknown time zone", ErrInvalidInput)
	}
	at, err := time.Parse("15:04", handover)
	if err != nil || len(handover) != 5 {
		return rotation{}, fmt.Errorf("%w: handover_time must be HH:MM", ErrInvalidInput)
	}
	start, err := time.Parse(time.DateOnly, startDate)
	if err != nil || start.Year() < 2000 || start.Year() > 2200 {
		return rotation{}, fmt.Errorf("%w: start_date must be YYYY-MM-DD", ErrInvalidInput)
	}
	r := rotation{loc: loc, start: start, hour: at.Hour(), minute: at.Minute(), days: 1, participants: participants}
	switch kind {
	case RotationDaily:
	case RotationWeekly:
		r.days = 7
	default:
		return rotation{}, fmt.Errorf("%w: rotation must be daily or weekly", ErrInvalidInput)
	}
	return r, nil
}

// handover is the instant when shift n starts. Shifts are counted in days of
// the local calendar, so the local time never moves; when a clock change makes
// that time happen twice, or never, time.Date still picks a single instant.
func (r rotation) handover(n int) time.Time {
	return time.Date(r.start.Year(), r.start.Month(), r.start.Day()+n*r.days, r.hour, r.minute, 0, 0, r.loc)
}

// shift is the number of the shift at t, negative before the first one.
func (r rotation) shift(t time.Time) int {
	y, m, d := t.In(r.loc).Date()
	days := int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Sub(r.start) / (24 * time.Hour))
	n := floorDiv(days, r.days) + 1
	for r.handover(n).After(t) {
		n--
	}
	return n
}

// at returns who has the shift at t, if somebody does.
func (r rotation) at(t time.Time) (uuid.UUID, bool) {
	n := r.shift(t)
	if n < 0 || len(r.participants) == 0 {
		return uuid.Nil, false
	}
	return r.participants[n%len(r.participants)], true
}

// next is the first handover after t.
func (r rotation) next(t time.Time) time.Time {
	return r.handover(max(r.shift(t)+1, 0))
}

func floorDiv(a, b int) int {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}

// override is a replacement, with the order in which it was created.
type override struct {
	id, user   uuid.UUID
	start, end time.Time
}

// onCall answers who is on call at t. Overrides come oldest first; the last
// one that covers t wins over the others and over the rotation.
func onCall(r rotation, overrides []override, t time.Time) (uuid.UUID, bool) {
	for _, o := range slices.Backward(overrides) {
		if !t.Before(o.start) && t.Before(o.end) {
			return o.user, true
		}
	}
	return r.at(t)
}
