package sourcemaps

import (
	"container/list"
	"sync"
)

// DefaultCacheMaxBytes is the 64 MiB per-worker in-memory LRU cap (ADR-017 §7.4).
const DefaultCacheMaxBytes int64 = 64 << 20

type lruEntry struct {
	key  string
	val  *ParsedSourceMap
	size int64
}

// LRUCache is a thread-safe byte-budgeted LRU cache for parsed source maps.
type LRUCache struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	items    map[string]*list.Element
	order    *list.List
}

// NewLRUCache constructs an LRUCache capped at maxBytes (defaults to 64 MiB).
func NewLRUCache(maxBytes int64) *LRUCache {
	if maxBytes <= 0 {
		maxBytes = DefaultCacheMaxBytes
	}
	return &LRUCache{
		maxBytes: maxBytes,
		items:    make(map[string]*list.Element),
		order:    list.New(),
	}
}

// Get retrieves key and marks it most-recently-used.
func (c *LRUCache) Get(key string) (*ParsedSourceMap, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		return el.Value.(*lruEntry).val, true
	}
	return nil, false
}

// Put inserts or updates key, evicting least-recently-used entries until
// total memory fits within maxBytes.
func (c *LRUCache) Put(key string, val *ParsedSourceMap) {
	if c == nil || val == nil {
		return
	}
	sz := val.ApproxMemoryBytes()
	if sz <= 0 {
		sz = 1
	}
	if sz > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		entry := el.Value.(*lruEntry)
		c.curBytes -= entry.size
		entry.val = val
		entry.size = sz
		c.curBytes += sz
		c.order.MoveToFront(el)
	} else {
		el := c.order.PushFront(&lruEntry{key: key, val: val, size: sz})
		c.items[key] = el
		c.curBytes += sz
	}

	for c.curBytes > c.maxBytes {
		back := c.order.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*lruEntry)
		delete(c.items, evicted.key)
		c.order.Remove(back)
		c.curBytes -= evicted.size
	}
}

// UsedBytes returns the current approximate memory usage in bytes.
func (c *LRUCache) UsedBytes() int64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.curBytes
}
