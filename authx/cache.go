package authx

import (
	"hash/maphash"
	"sync"
	"time"
)

type cacheEntry[V any] struct {
	value     V
	expiresAt int64
}

type cacheShard[V any] struct {
	mu sync.RWMutex
	m  map[string]cacheEntry[V]
}

type ShardedCache[V any] struct {
	seed   maphash.Seed
	mask   uint64
	shards []cacheShard[V]
	maxPer int
}

func NewShardedCache[V any](shardCount, maxEntries int) *ShardedCache[V] {
	if shardCount < 1 {
		shardCount = 64
	}
	count := 1
	for count < shardCount {
		count <<= 1
	}
	if maxEntries < count {
		maxEntries = count * 16
	}
	c := &ShardedCache[V]{seed: maphash.MakeSeed(), mask: uint64(count - 1), shards: make([]cacheShard[V], count), maxPer: maxEntries/count + 1}
	for i := range c.shards {
		c.shards[i].m = make(map[string]cacheEntry[V])
	}
	return c
}

func (c *ShardedCache[V]) shard(key string) *cacheShard[V] {
	var h maphash.Hash
	h.SetSeed(c.seed)
	_, _ = h.WriteString(key)
	return &c.shards[h.Sum64()&c.mask]
}

func (c *ShardedCache[V]) Get(key string, now time.Time) (V, bool) {
	var zero V
	if c == nil {
		return zero, false
	}
	s := c.shard(key)
	s.mu.RLock()
	e, ok := s.m[key]
	s.mu.RUnlock()
	if !ok {
		return zero, false
	}
	if e.expiresAt != 0 && now.UnixNano() >= e.expiresAt {
		s.mu.Lock()
		delete(s.m, key)
		s.mu.Unlock()
		return zero, false
	}
	return e.value, true
}

func (c *ShardedCache[V]) Set(key string, value V, ttl time.Duration, now time.Time) {
	if c == nil || key == "" {
		return
	}
	s := c.shard(key)
	expires := int64(0)
	if ttl > 0 {
		expires = now.Add(ttl).UnixNano()
	}
	s.mu.Lock()
	if len(s.m) >= c.maxPer {
		removed := 0
		for k, e := range s.m {
			if e.expiresAt != 0 && now.UnixNano() >= e.expiresAt {
				delete(s.m, k)
				removed++
			}
			if removed >= 16 {
				break
			}
		}
		if len(s.m) >= c.maxPer {
			for k := range s.m {
				delete(s.m, k)
				break
			}
		}
	}
	s.m[key] = cacheEntry[V]{value: value, expiresAt: expires}
	s.mu.Unlock()
}

func (c *ShardedCache[V]) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	s := c.shard(key)
	s.mu.Lock()
	delete(s.m, key)
	s.mu.Unlock()
}

func (c *ShardedCache[V]) Clear() {
	if c == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		clear(s.m)
		s.mu.Unlock()
	}
}
