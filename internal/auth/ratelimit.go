package auth

import (
	"sync"
	"time"
)

// RateLimiter tracks a simple per-key fixed-window count.
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*windowEntry
}

type windowEntry struct {
	count   int
	resetAt time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]*windowEntry),
	}
}

func (rl *RateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Periodically drop expired entries to keep memory bounded.
	if len(rl.entries) > 2048 {
		for k, v := range rl.entries {
			if now.After(v.resetAt) {
				delete(rl.entries, k)
			}
		}
	}

	e, ok := rl.entries[key]
	if !ok || now.After(e.resetAt) {
		rl.entries[key] = &windowEntry{
			count:   1,
			resetAt: now.Add(rl.window),
		}
		return true
	}
	if e.count >= rl.limit {
		return false
	}
	e.count++
	return true
}
