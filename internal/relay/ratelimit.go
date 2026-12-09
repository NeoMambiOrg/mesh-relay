// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package relay

import (
	"sync"
	"time"
)

// bucket is a token bucket refilled continuously at rate tokens per second.
type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a set of token buckets keyed by string, with a bounded number of
// keys. Idle keys are evicted; keys are never logged.
type Limiter struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	burst    float64
	buckets  map[string]*bucket
	maxKeys  int
	idleTTL  time.Duration
	lastSwep time.Time
	now      func() time.Time
}

// NewLimiter allows perMinute units per minute with a burst of the same size.
func NewLimiter(perMinute float64, maxKeys int) *Limiter {
	return &Limiter{
		rate:    perMinute / 60,
		burst:   perMinute,
		buckets: make(map[string]*bucket),
		maxKeys: maxKeys,
		idleTTL: 10 * time.Minute,
		now:     time.Now,
	}
}

// AllowN reports whether n units may be spent for key, spending them if so.
func (l *Limiter) AllowN(key string, n float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastSwep) > time.Minute || len(l.buckets) >= l.maxKeys {
		l.sweep(now)
	}
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			// Under a key flood, fail closed rather than grow without bound.
			return false
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// Allow spends one unit.
func (l *Limiter) Allow(key string) bool { return l.AllowN(key, 1) }

func (l *Limiter) sweep(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > l.idleTTL {
			delete(l.buckets, k)
		}
	}
	l.lastSwep = now
}

// banList keeps temporarily banned keys.
type banList struct {
	mu    sync.Mutex
	until map[string]time.Time
	now   func() time.Time
}

func newBanList() *banList {
	return &banList{until: make(map[string]time.Time), now: time.Now}
}

func (b *banList) ban(key string, d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.until) > 100_000 {
		now := b.now()
		for k, t := range b.until {
			if now.After(t) {
				delete(b.until, k)
			}
		}
	}
	b.until[key] = b.now().Add(d)
}

func (b *banList) banned(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.until[key]
	if !ok {
		return false
	}
	if b.now().After(t) {
		delete(b.until, key)
		return false
	}
	return true
}
