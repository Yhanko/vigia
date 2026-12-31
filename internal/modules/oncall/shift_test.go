package oncall

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func mustRotation(t *testing.T, zone, kind, handover, start string, people int) rotation {
	t.Helper()
	ids := make([]uuid.UUID, people)
	for i := range ids {
		ids[i] = uuid.UUID{15: byte(i + 1)}
	}
	r, err := newRotation(zone, kind, handover, start, ids)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRotation(t *testing.T) {
	r := mustRotation(t, "Africa/Luanda", RotationWeekly, "09:00", "2026-01-05", 3) // UTC+1
	for at, want := range map[string]byte{
		"2026-01-05T07:59:59Z": 0, // before the first shift
		"2026-01-05T08:00:00Z": 1,
		"2026-01-12T07:59:59Z": 1,
		"2026-01-12T08:00:00Z": 2,
		"2026-01-19T08:00:00Z": 3,
		"2026-01-26T08:00:00Z": 1,
	} {
		now, _ := time.Parse(time.RFC3339, at)
		if got, ok := r.at(now); ok != (want != 0) || got[15] != want {
			t.Errorf("%s: person %d (%v), want %d", at, got[15], ok, want)
		}
	}
	before, _ := time.Parse(time.RFC3339, "2025-06-01T00:00:00Z")
	if got := r.next(before); !got.Equal(r.handover(0)) {
		t.Errorf("next handover before the start = %s", got)
	}
}

// TestRotationAcrossClockChanges looks at every minute around the two clock
// changes of a year, with a handover at an hour that does not exist in spring
// and exists twice in autumn. There is one handover a day, and nobody comes
// back after handing over.
func TestRotationAcrossClockChanges(t *testing.T) {
	for _, zone := range []struct {
		name, handover string
		changes        [2]string
	}{
		{"Europe/Lisbon", "01:30", [2]string{"2027-03-28", "2027-10-31"}},
		{"America/New_York", "02:30", [2]string{"2027-03-14", "2027-11-07"}},
		{"America/New_York", "01:15", [2]string{"2027-03-14", "2027-11-07"}},
		{"America/Santiago", "00:00", [2]string{"2027-04-04", "2027-09-05"}}, // changes at midnight
	} {
		for _, day := range zone.changes {
			r := mustRotation(t, zone.name, RotationDaily, zone.handover, "2027-01-01", 365)
			change, _ := time.ParseInLocation("2006-01-02 15", day+" 12", r.loc)
			from, to := change.AddDate(0, 0, -2), change.AddDate(0, 0, 3)
			previous, handovers := r.shift(from), 0
			for now := from; now.Before(to); now = now.Add(time.Minute) {
				n := r.shift(now)
				if n != previous {
					handovers++
					if n != previous+1 {
						t.Fatalf("%s %s: shift %d after %d at %s", zone.name, day, n, previous, now)
					}
					if want := r.handover(n); !want.Equal(now) {
						t.Errorf("%s %s: handover at %s, announced for %s", zone.name, day, now, want)
					}
					previous = n
				}
				if next := r.next(now); !next.After(now) || next.Sub(now) > 25*time.Hour {
					t.Fatalf("%s %s: next handover after %s is %s", zone.name, day, now, next)
				}
			}
			if handovers != 5 {
				t.Errorf("%s %s: %d handovers in 5 days", zone.name, day, handovers)
			}
		}
	}

	// The local time does not move with the clock.
	r := mustRotation(t, "Europe/Lisbon", RotationWeekly, "09:00", "2027-01-04", 2)
	for n := range 52 {
		if h := r.handover(n); h.Hour() != 9 || h.Weekday() != time.Monday {
			t.Fatalf("shift %d starts at %s", n, h)
		}
	}
}

func TestOverrides(t *testing.T) {
	r := mustRotation(t, "UTC", RotationDaily, "00:00", "2027-01-01", 1)
	at := func(h int) time.Time { return time.Date(2027, 1, 10, h, 0, 0, 0, time.UTC) }
	first, second := uuid.New(), uuid.New()
	list := []override{{user: first, start: at(8), end: at(20)}, {user: second, start: at(10), end: at(12)}}
	for h, want := range map[int]uuid.UUID{7: r.participants[0], 8: first, 10: second, 11: second, 12: first, 20: r.participants[0]} {
		if got, ok := onCall(r, list, at(h)); !ok || got != want {
			t.Errorf("%02d:00: %s, want %s", h, got, want)
		}
	}
	early := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := onCall(r, nil, early); ok {
		t.Error("somebody is on call before the first shift")
	}
}

func TestNewRotationRefuses(t *testing.T) {
	for name, a := range map[string][4]string{
		"zone":         {"Mars/Olympus", RotationDaily, "09:00", "2027-01-01"},
		"empty zone":   {"", RotationDaily, "09:00", "2027-01-01"},
		"server zone":  {"Local", RotationDaily, "09:00", "2027-01-01"},
		"zone as path": {"../etc/passwd", RotationDaily, "09:00", "2027-01-01"},
		"rotation":     {"UTC", "monthly", "09:00", "2027-01-01"},
		"hour":         {"UTC", RotationDaily, "24:00", "2027-01-01"},
		"short hour":   {"UTC", RotationDaily, "9:00", "2027-01-01"},
		"date":         {"UTC", RotationDaily, "09:00", "2027-02-30"},
		"far date":     {"UTC", RotationDaily, "09:00", "0001-01-01"},
	} {
		if _, err := newRotation(a[0], a[1], a[2], a[3], nil); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
