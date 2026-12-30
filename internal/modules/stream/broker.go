// Package stream implements ADR-011 Server-Sent Events (SSE) real-time delivery,
// single-use 256-bit tickets, Redis Streams resumption (Last-Event-ID),
// single-connection shared Redis Pub/Sub fan-out, ZSET connection limits,
// periodic revalidation, and in-app notifications REST endpoints.
package stream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/platform/clock"
)

const (
	TicketTTL              = 30 * time.Second
	StreamMaxLen           = 500
	StreamTTL              = time.Hour
	MaxPayloadBytes        = 1024
	SubscriberBufferSize   = 64
	MaxConnsPerUser        = 5
	MaxConnsPerCredential  = 5
	MaxConnsPerOrg         = 100
	DefaultSlotLease       = 60 * time.Second
	DefaultHeartbeatPeriod = 20 * time.Second
	DefaultRevalidateEvery = 60 * time.Second
	DefaultMaxConnDuration = time.Hour
	DefaultMaxConnJitter   = 5 * time.Minute
	DefaultWriteDeadline   = 10 * time.Second
)

var (
	ErrServiceUnavailable = errors.New("stream: redis unavailable")
	ErrInvalidTicket      = errors.New("stream: invalid or expired ticket")
	ErrConnectionLimit    = errors.New("stream: connection limit exceeded")
	ErrInvalidEventID     = errors.New("stream: invalid Last-Event-ID")
	ErrPayloadTooLarge    = errors.New("stream: event payload exceeds 1 KiB")

	streamIDRe = regexp.MustCompile(`^[0-9]{1,20}-[0-9]{1,20}$`)
)

// Event is the minimal (< 1 KiB, zero PII) real-time event contract (ADR-011 §3.3).
type Event struct {
	ID            string    `json:"-"`
	Organization  string    `json:"-"`
	TargetUserID  string    `json:"targetUserId,omitempty"` // internal filter; stripped before SSE emit
	Type          string    `json:"type"`                   // incident.created | incident.updated | alert.state_changed | notification.created
	ResourceID    string    `json:"resourceId"`
	ProjectID     string    `json:"projectId,omitempty"`
	EnvironmentID string    `json:"environmentId,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	Status        string    `json:"status,omitempty"`
	OccurredAt    time.Time `json:"occurredAt"`
}

// PublicJSON serializes Event without internal routing fields (<= 1 KiB).
func (e Event) PublicJSON() ([]byte, error) {
	pub := struct {
		Type          string    `json:"type"`
		ResourceID    string    `json:"resourceId"`
		ProjectID     string    `json:"projectId,omitempty"`
		EnvironmentID string    `json:"environmentId,omitempty"`
		Severity      string    `json:"severity,omitempty"`
		Status        string    `json:"status,omitempty"`
		OccurredAt    time.Time `json:"occurredAt"`
	}{
		Type:          e.Type,
		ResourceID:    e.ResourceID,
		ProjectID:     e.ProjectID,
		EnvironmentID: e.EnvironmentID,
		Severity:      e.Severity,
		Status:        e.Status,
		OccurredAt:    e.OccurredAt.UTC(),
	}
	b, err := json.Marshal(pub)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	return b, nil
}

// TicketPayload stores server-side session & org binding for a single-use SSE ticket.
type TicketPayload struct {
	UserID         string `json:"user_id"`
	SessionID      string `json:"session_id"`
	OrganizationID string `json:"organization_id"`
}

// Delivery is one message routed to an SSE Subscriber.
type Delivery struct {
	Event Event
	Reset bool   // true when Last-Event-ID has expired from Redis Stream
	Close string // non-empty ("reconnect" | "unauthorized") signals server-initiated close
}

// Subscriber receives events for one SSE client with a bounded 64-event buffer.
type Subscriber struct {
	orgID string
	ch    chan Delivery
	once  sync.Once
}

// Events returns the read-only delivery channel for this subscriber.
func (s *Subscriber) Events() <-chan Delivery { return s.ch }

func (s *Subscriber) sendNonBlocking(d Delivery) bool {
	select {
	case s.ch <- d:
		return true
	default:
		return false
	}
}

func (s *Subscriber) closeChan() {
	s.once.Do(func() {
		close(s.ch)
	})
}

// slotAcquireScript atomically enforces per-principal (5) and per-org (100)
// connection limits using ZSET leases (ADR-011 §3.2).
var slotAcquireScript = redis.NewScript(`
local orgKey = KEYS[1]
local prinKey = KEYS[2]
local nowMs = tonumber(ARGV[1])
local expMs = tonumber(ARGV[2])
local maxOrg = tonumber(ARGV[3])
local maxPrin = tonumber(ARGV[4])
local connID = ARGV[5]
local ttlMs = tonumber(ARGV[6])

redis.call('ZREMRANGEBYSCORE', orgKey, '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', prinKey, '-inf', nowMs)

if redis.call('ZCARD', orgKey) >= maxOrg then
  return 0
end
if redis.call('ZCARD', prinKey) >= maxPrin then
  return 0
end

redis.call('ZADD', orgKey, expMs, connID)
redis.call('ZADD', prinKey, expMs, connID)
redis.call('PEXPIRE', orgKey, ttlMs)
redis.call('PEXPIRE', prinKey, ttlMs)
return 1
`)

// Broker coordinates Redis Streams, a SINGLE shared Redis Pub/Sub connection
// per API process, single-use tickets, ZSET connection slots, and SIGTERM drain.
type Broker struct {
	rdb    *redis.Client
	clk    clock.Clock
	logger *slog.Logger

	mu     sync.Mutex
	pubsub *redis.PubSub
	subs   map[string]map[*Subscriber]struct{}
	closed bool
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewBroker constructs a Broker backed by Redis.
func NewBroker(rdb *redis.Client, clk clock.Clock, logger *slog.Logger) *Broker {
	if clk == nil {
		clk = clock.System{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Broker{
		rdb:    rdb,
		clk:    clk,
		logger: logger,
		subs:   make(map[string]map[*Subscriber]struct{}),
		stopCh: make(chan struct{}),
	}
}

func (b *Broker) ensurePubSubLocked(ctx context.Context) error {
	if b.pubsub != nil {
		return nil
	}
	if b.rdb == nil {
		return ErrServiceUnavailable
	}
	b.pubsub = b.rdb.Subscribe(ctx)
	ps := b.pubsub
	b.wg.Add(1)
	go b.readLoop(ps)
	return nil
}

func (b *Broker) readLoop(ps *redis.PubSub) {
	defer b.wg.Done()
	ch := ps.Channel()
	for {
		select {
		case <-b.stopCh:
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			b.dispatchPubSubMessage(msg.Channel, msg.Payload)
		}
	}
}

func (b *Broker) dispatchPubSubMessage(channel, payload string) {
	// Channel format: org:<orgID>:events
	if !strings.HasPrefix(channel, "org:") || !strings.HasSuffix(channel, ":events") {
		return
	}
	orgID := strings.TrimSuffix(strings.TrimPrefix(channel, "org:"), ":events")
	streamID, rawJSON, ok := strings.Cut(payload, "|")
	if !ok {
		return
	}
	var ev Event
	if err := json.Unmarshal([]byte(rawJSON), &ev); err != nil {
		return
	}
	ev.ID = streamID
	ev.Organization = orgID

	b.mu.Lock()
	orgSubs := b.subs[orgID]
	var slow []*Subscriber
	for sub := range orgSubs {
		if !sub.sendNonBlocking(Delivery{Event: ev}) {
			slow = append(slow, sub)
		}
	}
	// Disconnect slow clients immediately so they never stall other clients (ADR-011 §3.4).
	for _, sub := range slow {
		delete(orgSubs, sub)
		sub.closeChan()
	}
	if len(orgSubs) == 0 && len(slow) > 0 {
		delete(b.subs, orgID)
		if b.pubsub != nil {
			_ = b.pubsub.Unsubscribe(context.Background(), channel)
		}
	}
	b.mu.Unlock()
}

// IssueTicket creates a 256-bit CSPRNG single-use ticket (TTL 30s) storing
// only its SHA-256 hash in Redis (ADR-011 §3.1).
func (b *Broker) IssueTicket(ctx context.Context, payload TicketPayload) (string, time.Time, error) {
	if b == nil || b.rdb == nil {
		return "", time.Time{}, ErrServiceUnavailable
	}
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", time.Time{}, err
	}
	rawTicket := base64.RawURLEncoding.EncodeToString(rawBytes)
	key := ticketRedisKey(rawTicket)
	valBytes, err := json.Marshal(payload)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := b.rdb.Set(ctx, key, valBytes, TicketTTL).Err(); err != nil {
		return "", time.Time{}, ErrServiceUnavailable
	}
	return rawTicket, b.clk.Now().UTC().Add(TicketTTL), nil
}

// ConsumeTicket atomically retrieves and deletes a single-use ticket via GETDEL.
func (b *Broker) ConsumeTicket(ctx context.Context, rawTicket string) (TicketPayload, error) {
	if b == nil || b.rdb == nil {
		return TicketPayload{}, ErrServiceUnavailable
	}
	rawTicket = strings.TrimSpace(rawTicket)
	if len(rawTicket) < 32 || len(rawTicket) > 128 {
		return TicketPayload{}, ErrInvalidTicket
	}
	key := ticketRedisKey(rawTicket)
	val, err := b.rdb.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return TicketPayload{}, ErrInvalidTicket
	}
	if err != nil {
		return TicketPayload{}, ErrServiceUnavailable
	}
	var payload TicketPayload
	if err := json.Unmarshal(val, &payload); err != nil {
		return TicketPayload{}, ErrInvalidTicket
	}
	return payload, nil
}

func ticketRedisKey(rawTicket string) string {
	sum := sha256.Sum256([]byte(rawTicket))
	return "sse:ticket:" + hex.EncodeToString(sum[:])
}

// AcquireSlot reserves a connection slot in Redis ZSETs (5/user or 5/cred, 100/org).
func (b *Broker) AcquireSlot(ctx context.Context, orgID, principalKey, connID string, maxPrin int, lease time.Duration) error {
	if b == nil || b.rdb == nil {
		return ErrServiceUnavailable
	}
	if lease <= 0 {
		lease = DefaultSlotLease
	}
	nowMs := b.clk.Now().UTC().UnixMilli()
	expMs := nowMs + int64(lease/time.Millisecond)
	ttlMs := int64((lease * 2) / time.Millisecond)

	res, err := slotAcquireScript.Run(ctx, b.rdb,
		[]string{"sse:conns:org:" + orgID, "sse:conns:" + principalKey},
		nowMs, expMs, MaxConnsPerOrg, maxPrin, connID, ttlMs,
	).Int64()
	if err != nil {
		return ErrServiceUnavailable
	}
	if res != 1 {
		return ErrConnectionLimit
	}
	return nil
}

// RenewSlot extends the ZSET lease on heartbeat so live connections stay counted.
func (b *Broker) RenewSlot(ctx context.Context, orgID, principalKey, connID string, lease time.Duration) {
	if b == nil || b.rdb == nil {
		return
	}
	if lease <= 0 {
		lease = DefaultSlotLease
	}
	expMs := float64(b.clk.Now().UTC().Add(lease).UnixMilli())
	pipe := b.rdb.Pipeline()
	pipe.ZAdd(ctx, "sse:conns:org:"+orgID, redis.Z{Score: expMs, Member: connID})
	pipe.ZAdd(ctx, "sse:conns:"+principalKey, redis.Z{Score: expMs, Member: connID})
	pipe.PExpire(ctx, "sse:conns:org:"+orgID, lease*2)
	pipe.PExpire(ctx, "sse:conns:"+principalKey, lease*2)
	_, _ = pipe.Exec(ctx)
}

// ReleaseSlot frees the connection slot immediately on disconnect.
func (b *Broker) ReleaseSlot(ctx context.Context, orgID, principalKey, connID string) {
	if b == nil || b.rdb == nil {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	pipe := b.rdb.Pipeline()
	pipe.ZRem(relCtx, "sse:conns:org:"+orgID, connID)
	pipe.ZRem(relCtx, "sse:conns:"+principalKey, connID)
	_, _ = pipe.Exec(relCtx)
}

// Publish appends ev to `org:<id>:stream` (MAXLEN ~ 500, TTL 1h) and broadcasts
// on `org:<id>:events` Pub/Sub channel (ADR-011 §3.3).
func (b *Broker) Publish(ctx context.Context, ev Event) (string, error) {
	if b == nil || b.rdb == nil {
		return "", ErrServiceUnavailable
	}
	if ev.Organization == "" || ev.Type == "" || ev.ResourceID == "" {
		return "", errors.New("stream: organization, type, and resourceId are required")
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = b.clk.Now().UTC()
	}
	if _, err := ev.PublicJSON(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}

	streamKey := "org:" + ev.Organization + ":stream"
	streamID, err := b.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: streamKey,
		MaxLen: StreamMaxLen,
		Approx: true,
		Values: map[string]any{"data": string(raw)},
	}).Result()
	if err != nil {
		return "", err
	}
	_ = b.rdb.Expire(ctx, streamKey, StreamTTL).Err()

	pubChannel := "org:" + ev.Organization + ":events"
	if err := b.rdb.Publish(ctx, pubChannel, streamID+"|"+string(raw)).Err(); err != nil {
		return streamID, err
	}
	return streamID, nil
}

// Subscribe attaches a new buffered subscriber to `org:<orgID>:events`,
// optionally replaying missed events since `lastEventID` strictly following
// ADR-011 §3.3 order: subscribe -> buffer -> XRANGE -> emit without duplicates.
func (b *Broker) Subscribe(ctx context.Context, orgID, lastEventID string) (sub *Subscriber, replay []Event, resetNeeded bool, err error) {
	if b == nil || b.rdb == nil {
		return nil, nil, false, ErrServiceUnavailable
	}
	if lastEventID != "" && !ValidateStreamID(lastEventID) {
		return nil, nil, false, ErrInvalidEventID
	}

	sub = &Subscriber{
		orgID: orgID,
		ch:    make(chan Delivery, SubscriberBufferSize),
	}

	// Step 1: Subscribe to Pub/Sub FIRST so concurrent events buffer in sub.ch.
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, nil, false, ErrServiceUnavailable
	}
	if err := b.ensurePubSubLocked(context.Background()); err != nil {
		b.mu.Unlock()
		return nil, nil, false, err
	}
	orgMap, exists := b.subs[orgID]
	if !exists {
		orgMap = make(map[*Subscriber]struct{})
		b.subs[orgID] = orgMap
		if subErr := b.pubsub.Subscribe(ctx, "org:"+orgID+":events"); subErr != nil {
			delete(b.subs, orgID)
			b.mu.Unlock()
			return nil, nil, false, subErr
		}
	}
	orgMap[sub] = struct{}{}
	b.mu.Unlock()

	// Step 2: If resuming via Last-Event-ID, query Redis Stream with XRANGE.
	if lastEventID != "" {
		streamKey := "org:" + orgID + ":stream"
		// Check whether lastEventID still exists or precedes the oldest retained ID.
		first, fErr := b.rdb.XRangeN(ctx, streamKey, "-", "+", 1).Result()
		if fErr != nil {
			b.Unsubscribe(sub)
			return nil, nil, false, ErrServiceUnavailable
		}
		if len(first) == 0 || compareStreamID(lastEventID, first[0].ID) < 0 {
			// Requested ID was evicted or stream expired -> tell client to reset.
			return sub, nil, true, nil
		}
		msgs, rErr := b.rdb.XRange(ctx, streamKey, "("+lastEventID, "+").Result()
		if rErr != nil {
			b.Unsubscribe(sub)
			return nil, nil, false, ErrServiceUnavailable
		}
		replay = make([]Event, 0, len(msgs))
		for _, m := range msgs {
			raw, _ := m.Values["data"].(string)
			if raw == "" {
				continue
			}
			var ev Event
			if uErr := json.Unmarshal([]byte(raw), &ev); uErr != nil {
				continue
			}
			ev.ID = m.ID
			ev.Organization = orgID
			replay = append(replay, ev)
		}
	}

	return sub, replay, false, nil
}

// Unsubscribe detaches sub and unsubscribes from Redis Pub/Sub when the last
// listener for that organization leaves.
func (b *Broker) Unsubscribe(sub *Subscriber) {
	if b == nil || sub == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if orgMap, ok := b.subs[sub.orgID]; ok {
		delete(orgMap, sub)
		if len(orgMap) == 0 {
			delete(b.subs, sub.orgID)
			if b.pubsub != nil {
				_ = b.pubsub.Unsubscribe(context.Background(), "org:"+sub.orgID+":events")
			}
		}
	}
	sub.closeChan()
}

// Shutdown notifies all active SSE streams with `event: reconnect` and closes
// them immediately so SIGTERM never hangs on open streams (ADR-011 §3.4).
func (b *Broker) Shutdown() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	close(b.stopCh)
	for _, orgMap := range b.subs {
		for sub := range orgMap {
			sub.sendNonBlocking(Delivery{Close: "reconnect"})
			sub.closeChan()
		}
	}
	b.subs = make(map[string]map[*Subscriber]struct{})
	ps := b.pubsub
	b.pubsub = nil
	b.mu.Unlock()

	if ps != nil {
		_ = ps.Close()
	}
	b.wg.Wait()
}

// ValidateStreamID validates a Redis Stream ID (`<ms>-<seq>`).
func ValidateStreamID(id string) bool {
	return streamIDRe.MatchString(id)
}

// CompareStreamID returns -1, 0, or 1 comparing two Redis Stream IDs (`ms-seq`).
func compareStreamID(a, b string) int {
	aMS, aSeq := splitStreamID(a)
	bMS, bSeq := splitStreamID(b)
	if aMS != bMS {
		if aMS < bMS {
			return -1
		}
		return 1
	}
	if aSeq != bSeq {
		if aSeq < bSeq {
			return -1
		}
		return 1
	}
	return 0
}

func splitStreamID(id string) (uint64, uint64) {
	msStr, seqStr, _ := strings.Cut(id, "-")
	ms, _ := strconv.ParseUint(msStr, 10, 64)
	seq, _ := strconv.ParseUint(seqStr, 10, 64)
	return ms, seq
}
