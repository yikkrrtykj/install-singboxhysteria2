package monitorauth

// Failed-login lockout, ported from LoginRateLimiter in web/auth.py.
//
// The budget is per source address and SHARED between login and step-up, which is the
// point rather than an implementation detail: two independent counters would let an
// attacker brute-force the password through whichever endpoint had the larger budget,
// and a CSRF-triggered wrong-password flood through step-up would lock the real admin
// out of login.

import (
	"math"
	"sync"
	"time"
)

const (
	// LoginMaxFailures is the number of failures inside the window that locks an
	// address out.
	LoginMaxFailures = 5
	// LoginWindowSeconds is the sliding window failures are counted in.
	LoginWindow = 15 * time.Minute
	// LoginLockout is how long a lockout lasts.
	LoginLockout = 15 * time.Minute
)

// LoginRateLimiter is the in-memory sliding-window lockout.
type LoginRateLimiter struct {
	clock   func() time.Time
	max     int
	window  time.Duration
	lockout time.Duration

	mu          sync.Mutex
	failures    map[string][]time.Time
	lockedUntil map[string]time.Time
}

// NewLoginRateLimiter builds a limiter with the oracle's defaults.
func NewLoginRateLimiter(clock func() time.Time) *LoginRateLimiter {
	return newLoginRateLimiter(clock, LoginMaxFailures, LoginWindow, LoginLockout)
}

// newLoginRateLimiter builds a limiter with explicit bounds. The recovery flow is the
// same machine with stricter numbers, so it is the same code rather than a copy.
func newLoginRateLimiter(clock func() time.Time, max int, window, lockout time.Duration) *LoginRateLimiter {
	if clock == nil {
		clock = time.Now
	}
	return &LoginRateLimiter{
		clock:       clock,
		max:         max,
		window:      window,
		lockout:     lockout,
		failures:    map[string][]time.Time{},
		lockedUntil: map[string]time.Time{},
	}
}

// Check reports whether an attempt may proceed, plus the Retry-After seconds.
func (l *LoginRateLimiter) Check(ip string) (bool, int) {
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	until, locked := l.lockedUntil[ip]
	if locked {
		if now.Before(until) {
			// Python's int(round(x)): half-to-even, and this value is a wire
			// header, so the rounding is not decoration.
			return false, int(math.Round(until.Sub(now).Seconds()))
		}
		delete(l.lockedUntil, ip)
		delete(l.failures, ip)
	}
	return true, 0
}

// RecordFailure counts one failed attempt and locks the address when the window is
// full.
func (l *LoginRateLimiter) RecordFailure(ip string) {
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	windowStart := now.Add(-l.window)
	recent := l.failures[ip][:0]
	for _, at := range l.failures[ip] {
		if at.After(windowStart) {
			recent = append(recent, at)
		}
	}
	recent = append(recent, now)
	l.failures[ip] = recent
	if len(recent) >= l.max {
		l.lockedUntil[ip] = now.Add(l.lockout)
	}
}

// RecordSuccess clears the address's history.
func (l *LoginRateLimiter) RecordSuccess(ip string) {
	l.mu.Lock()
	delete(l.failures, ip)
	delete(l.lockedUntil, ip)
	l.mu.Unlock()
}
