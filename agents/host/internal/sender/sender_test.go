package sender

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yhanko/vigia/agents/host/internal/collect"
	"github.com/Yhanko/vigia/agents/host/internal/config"
	"github.com/Yhanko/vigia/agents/host/internal/queue"
)

const key = config.Secret("vg_ing_secret-value")

var t0 = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func filled(t *testing.T, n int) *queue.Queue {
	t.Helper()
	q := queue.New(10_000, 24*time.Hour)
	pts := make([]collect.Point, n)
	for i := range pts {
		pts[i] = collect.Point{Name: "host.load1", Value: 1, Type: "gauge", Unit: "load", Time: t0, Labels: map[string]string{"host": "h"}}
	}
	if err := q.Push(pts); err != nil {
		t.Fatal(err)
	}
	return q
}

func queued(q *queue.Queue) int { n, _ := q.Stats(); return n }

func newSender(url string) *Sender {
	return New(config.Config{Endpoint: url, IngestKey: key}, "test")
}

func TestFlushSendsEverythingInBatches(t *testing.T) {
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+string(key) || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("unexpected headers %v", r.Header)
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var b wireBatch
		dec := json.NewDecoder(gz)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&b); err != nil || b.SchemaVersion != 1 {
			t.Errorf("bad batch: %v %d", err, b.SchemaVersion)
		}
		sizes = append(sizes, len(b.Metrics))
		if m := b.Metrics[0]; m.EventID == "" || m.Timestamp != "2026-12-30T12:00:00Z" || m.Labels["host"] != "h" {
			t.Errorf("bad metric %+v", m)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	q := filled(t, 1100)
	if wait, err := newSender(srv.URL).Flush(context.Background(), q, t0); err != nil || wait != 0 {
		t.Fatalf("wait=%v err=%v", wait, err)
	}
	if len(sizes) != 3 || sizes[0] != 500 || sizes[2] != 100 || queued(q) != 0 {
		t.Fatalf("sizes=%v queued=%d", sizes, queued(q))
	}
}

func TestFlushFailures(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		retryAfter string
		keeps      bool
		minWait    time.Duration
		maxWait    time.Duration
	}{
		{"rate limited", 429, "90", true, 90 * time.Second, 90 * time.Second},
		{"absurd retry-after", 429, "999999999", true, time.Hour, time.Hour},
		{"overloaded", 503, "", true, time.Second, baseBackoff},
		{"revoked key", 401, "", true, maxBackoff, maxBackoff},
		{"wrong scope", 403, "", true, maxBackoff, maxBackoff},
		{"bad request", 400, "", false, time.Second, baseBackoff},
		{"redirect", 302, "", true, time.Second, baseBackoff},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var other atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/other" {
					other.Add(1)
					return
				}
				w.Header().Set("Location", "/other")
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("internal detail"))
			}))
			defer srv.Close()
			q := filled(t, 3)
			wait, err := newSender(srv.URL).Flush(context.Background(), q, t0)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), string(key)) || strings.Contains(err.Error(), "internal detail") {
				t.Fatalf("error leaks data: %v", err)
			}
			if (queued(q) == 3) != tc.keeps {
				t.Fatalf("queued = %d, keeps = %v", queued(q), tc.keeps)
			}
			if wait < tc.minWait || wait > tc.maxWait {
				t.Fatalf("wait = %v, want [%v, %v]", wait, tc.minWait, tc.maxWait)
			}
			if other.Load() != 0 {
				t.Fatal("followed a redirect with the credential")
			}
		})
	}
}

func TestBackoffGrowsIsCappedAndResets(t *testing.T) {
	var ok atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ok.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	s, q := newSender(srv.URL), filled(t, 1)
	var wait time.Duration
	for range 30 {
		wait, _ = s.Flush(context.Background(), q, t0)
		if wait <= 0 || wait > maxBackoff {
			t.Fatalf("wait = %v", wait)
		}
	}
	if wait < maxBackoff/2 {
		t.Fatalf("backoff did not grow: %v", wait)
	}
	ok.Store(true)
	if _, err := s.Flush(context.Background(), q, t0); err != nil || s.failures != 0 {
		t.Fatalf("err=%v failures=%d", err, s.failures)
	}
}

func TestServerDownKeepsSamplesAndHidesKey(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	q := filled(t, 2)
	_, err := newSender(srv.URL).Flush(context.Background(), q, t0)
	if err == nil || strings.Contains(err.Error(), string(key)) || queued(q) != 2 {
		t.Fatalf("err=%v queued=%d", err, queued(q))
	}
}
