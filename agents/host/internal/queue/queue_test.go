package queue

import (
	"testing"
	"time"

	"github.com/Yhanko/vigia/agents/host/internal/collect"
)

var t0 = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func pts(start, n int) []collect.Point {
	out := make([]collect.Point, 0, n)
	for i := range n {
		out = append(out, collect.Point{Name: "m", Value: float64(start + i), Time: t0.Add(time.Duration(start+i) * time.Second)})
	}
	return out
}

func push(t *testing.T, q *Queue, p []collect.Point) {
	t.Helper()
	if err := q.Push(p); err != nil {
		t.Fatal(err)
	}
}

func TestOverflowDropsOldest(t *testing.T) {
	q := New(3, time.Hour)
	push(t, q, pts(0, 5))
	got := q.Peek(10, t0)
	if len(got) != 3 || got[0].Point.Value != 2 {
		t.Fatalf("got %+v", got)
	}
	if _, dropped := q.Stats(); dropped != 2 {
		t.Fatalf("dropped = %d", dropped)
	}
}

func TestEventIDsAreStableAndUnique(t *testing.T) {
	q := New(100, time.Hour)
	push(t, q, pts(0, 50))
	a, b := q.Peek(50, t0), q.Peek(50, t0)
	seen := map[string]bool{}
	for i := range a {
		if a[i].EventID != b[i].EventID {
			t.Fatal("a retry must reuse the event ID")
		}
		if seen[a[i].EventID] {
			t.Fatal("duplicated event ID")
		}
		seen[a[i].EventID] = true
	}
}

func TestExpiredItemsAreDropped(t *testing.T) {
	q := New(10, time.Minute)
	push(t, q, pts(0, 2))
	if got := q.Peek(10, t0.Add(time.Minute+time.Second/2)); len(got) != 1 || got[0].Point.Value != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestRemoveAfterOverflowKeepsUnsent(t *testing.T) {
	q := New(3, time.Hour)
	push(t, q, pts(0, 3))
	sent := q.Peek(2, t0) // 0 and 1 in flight
	push(t, q, pts(3, 2)) // overflow drops 0 and 1
	q.Remove(sent)
	got := q.Peek(10, t0)
	if len(got) != 3 || got[0].Point.Value != 2 || got[2].Point.Value != 4 {
		t.Fatalf("unsent samples lost: %+v", got)
	}
}
