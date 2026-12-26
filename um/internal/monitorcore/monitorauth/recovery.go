package monitorauth

// The recovery-key flow's rate bounds, ported from web/recovery.py.
//
// The recovery endpoint is the ONE route reachable without already being on the
// whitelist, so it is the one place where an internet caller can spend this process's
// scrypt budget. Two bounds exist for exactly that reason and neither replaces the
// other: the per-address limiter stops one host guessing, and the global guard stops
// many hosts from making the box spend its CPU on verification.

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

const (
	// RecoveryKeyBytes is 24 random bytes, ~192 bits, rendered as 32 URL-safe chars.
	RecoveryKeyBytes = 24

	// RecoveryMaxFailures, RecoveryWindow and RecoveryLockout are deliberately
	// stricter than login's: this flow does not need to tolerate an operator's
	// typo at the same rate a password field does.
	RecoveryMaxFailures = 3
	RecoveryWindow      = 15 * time.Minute
	RecoveryLockout     = 30 * time.Minute

	// RecoveryGlobalConcurrency caps how many scrypt verifications run at once.
	RecoveryGlobalConcurrency = 2
	// RecoveryGlobalWindow and RecoveryGlobalAttempts cap total attempts across ALL
	// sources.
	RecoveryGlobalWindow   = 60 * time.Second
	RecoveryGlobalAttempts = 20
	// RecoveryConcurrencyRetry is the Retry-After for a concurrency refusal.
	RecoveryConcurrencyRetry = 2 * time.Second
)

// NewRecoveryLimiter builds the per-address recovery lockout.
func NewRecoveryLimiter(clock func() time.Time) *LoginRateLimiter {
	return newLoginRateLimiter(clock, RecoveryMaxFailures, RecoveryWindow,
		RecoveryLockout)
}

// GenerateRecoveryKey mints a recovery key in the oracle's alphabet.
func GenerateRecoveryKey() (string, error) {
	buf := make([]byte, RecoveryKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("monitorauth: recovery key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// RecoveryGuard is the process-wide bound on recovery verification work.
type RecoveryGuard struct {
	clock  func() time.Time
	window time.Duration
	limit  int
	slots  chan struct{}

	mu       sync.Mutex
	attempts []time.Time
}

// NewRecoveryGuard builds the global guard.
func NewRecoveryGuard(clock func() time.Time) *RecoveryGuard {
	if clock == nil {
		clock = time.Now
	}
	return &RecoveryGuard{
		clock:  clock,
		window: RecoveryGlobalWindow,
		limit:  RecoveryGlobalAttempts,
		slots:  make(chan struct{}, RecoveryGlobalConcurrency),
	}
}

// TryAcquire reserves one verification slot, or reports the Retry-After seconds.
//
// The attempt is counted whether or not the key verifies -- a rolling cap on TOTAL
// attempts is what stops a caller from making the process verify indefinitely. The
// concurrency check happens AFTER the window check and BEFORE any scrypt work, which
// is the point: a refused caller must cost no hashing.
func (g *RecoveryGuard) TryAcquire() (bool, int) {
	now := g.clock()
	g.mu.Lock()
	horizon := now.Add(-g.window)
	recent := g.attempts[:0]
	for _, at := range g.attempts {
		if at.After(horizon) {
			recent = append(recent, at)
		}
	}
	g.attempts = recent
	if len(g.attempts) >= g.limit {
		retry := int(g.attempts[0].Add(g.window).Sub(now).Seconds()) + 1
		g.mu.Unlock()
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	g.attempts = append(g.attempts, now)
	g.mu.Unlock()

	select {
	case g.slots <- struct{}{}:
		return true, 0
	default:
		return false, int(RecoveryConcurrencyRetry.Seconds())
	}
}

// Release frees the verification slot.
func (g *RecoveryGuard) Release() {
	select {
	case <-g.slots:
	default:
	}
}
