// Package queue holds samples waiting to be delivered, bounded in memory.
package queue

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/Yhanko/vigia/agents/host/internal/collect"
)

// Item is a sample with the event ID that makes retries idempotent.
type Item struct {
	EventID string
	Point   collect.Point
}

// Queue is a bounded FIFO that drops the oldest items when full.
type Queue struct {
	mu      sync.Mutex
	items   []Item
	max     int
	maxAge  time.Duration
	dropped uint64
}

// New returns a queue with at most size items, none older than maxAge.
func New(size int, maxAge time.Duration) *Queue { return &Queue{max: size, maxAge: maxAge} }

// Push assigns an event ID to each point and appends it.
func (q *Queue) Push(points []collect.Point) error {
	items := make([]Item, 0, len(points))
	for _, p := range points {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return fmt.Errorf("queue: event id: %w", err)
		}
		items = append(items, Item{EventID: hex.EncodeToString(b[:]), Point: p})
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, items...)
	if over := len(q.items) - q.max; over > 0 {
		q.drop(over)
	}
	return nil
}

// Peek returns up to n of the oldest items without removing them, after
// discarding those too old for the API to accept.
func (q *Queue) Peek(n int, now time.Time) []Item {
	q.mu.Lock()
	defer q.mu.Unlock()
	expired := 0
	for expired < len(q.items) && now.Sub(q.items[expired].Point.Time) > q.maxAge {
		expired++
	}
	q.drop(expired)
	return append([]Item(nil), q.items[:min(n, len(q.items))]...)
}

// Remove deletes the given items. Items already dropped are ignored, so a Push
// that overflowed during delivery cannot remove samples never sent.
func (q *Queue) Remove(sent []Item) {
	ids := make(map[string]struct{}, len(sent))
	for _, it := range sent {
		ids[it.EventID] = struct{}{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	kept := make([]Item, 0, len(q.items))
	for _, it := range q.items {
		if _, ok := ids[it.EventID]; !ok {
			kept = append(kept, it)
		}
	}
	q.items = kept
}

// Stats returns the queued and total dropped item counts.
func (q *Queue) Stats() (queued int, dropped uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items), q.dropped
}

func (q *Queue) drop(n int) {
	if n <= 0 {
		return
	}
	q.items = append([]Item(nil), q.items[n:]...)
	q.dropped += uint64(n)
}
