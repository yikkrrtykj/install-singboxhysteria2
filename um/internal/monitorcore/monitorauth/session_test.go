package monitorauth

// Session and rate-limiter tests.
//
// The clock is always injected, because every assertion here is about a DEADLINE and
// a test that waits fifteen real minutes is not a test anyone runs. The injected clock
// makes each boundary a one-line move, including the exact boundary instant: a session
// expires WHEN now reaches the deadline, not after it.

import (
	"testing"
	"time"
)

// fakeClock is a monotonic clock a test moves by hand.
type fakeClock struct{ now time.Time }

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

// newTestStore builds a store with an injected clock and the oracle's default TTLs.
func newTestStore(t *testing.T, clock *fakeClock) *Store {
	t.Helper()
	store, err := Open(t.TempDir(), Options{Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// TestSessionDiesAtTheIdleDeadline pins the shorter of the two deadlines.
func TestSessionDiesAtTheIdleDeadline(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	token, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(DefaultIdleTTL - time.Second)
	if store.Sessions.Resolve(token) == nil {
		t.Fatal("a session expired one second early")
	}
	clock.Advance(time.Second)
	if store.Sessions.Resolve(token) != nil {
		t.Fatal("a session survived its idle deadline")
	}
}

// TestActivityRenewsOnlyUntilTheAbsoluteCeiling pins the renewal rule. Explicit
// activity moves the idle deadline, but never past the eight-hour ceiling, and once
// the session is gone activity cannot revive it.
func TestActivityRenewsOnlyUntilTheAbsoluteCeiling(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	token, err := store.Sessions.Create(true)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the session active every ten minutes for the whole window.
	for elapsed := time.Duration(0); elapsed < DefaultSessionTTL-11*time.Minute; elapsed += 10 * time.Minute {
		clock.Advance(10 * time.Minute)
		if _, ok := store.Sessions.Activity(token); !ok {
			t.Fatalf("activity failed at %s", elapsed)
		}
	}
	clock.Advance(11 * time.Minute)
	if _, ok := store.Sessions.Activity(token); ok {
		t.Fatal("activity revived a session past its absolute ceiling")
	}
	if store.Sessions.Resolve(token) != nil {
		t.Fatal("the expired session still resolves")
	}
}

// TestBackgroundReadDoesNotRenew pins that Resolve and Remaining are read-only with
// respect to the idle deadline: a dashboard can poll forever without holding a
// session open.
func TestBackgroundReadDoesNotRenew(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	token, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(DefaultIdleTTL - time.Second)
	for i := 0; i < 100; i++ {
		_ = store.Sessions.Resolve(token)
		_ = store.Sessions.Remaining(token)
	}
	clock.Advance(time.Second)
	if store.Sessions.Resolve(token) != nil {
		t.Fatal("reads renewed the session")
	}
}

// TestPasswordLoginGrantsStepUpForTheWholeSession pins Issue #67: login IS the
// authorization, so a step-up-gated mutation works without a second password.
func TestPasswordLoginGrantsStepUpForTheWholeSession(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	if err := store.SetPassword("initial password"); err != nil {
		t.Fatal(err)
	}
	token, err := store.Login("initial password")
	if err != nil {
		t.Fatal(err)
	}
	// Advance to the last minute of the absolute ceiling while keeping the session
	// active: the GRANT is bounded by the session lifetime, and the session's own
	// idle deadline is shorter, so a test that only advanced the clock would be
	// asserting about an expired session rather than about the grant.
	for elapsed := time.Duration(0); elapsed < DefaultSessionTTL-11*time.Minute; elapsed += 10 * time.Minute {
		clock.Advance(10 * time.Minute)
		if _, ok := store.Sessions.Activity(token); !ok {
			t.Fatalf("session died during the walk at %s", elapsed)
		}
	}
	active, fp := store.Sessions.StepUpCredentials(token)
	if !active || len(fp) != 16 {
		t.Fatalf("active=%v fp=%q at the end of the session", active, fp)
	}
	clock.Advance(11 * time.Minute)
	if active, _ := store.Sessions.StepUpCredentials(token); active {
		t.Fatal("a step-up outlived the session that carried it")
	}
}

// TestExplicitStepUpGrantsTheShortWindow pins the legacy endpoint: its window is 300
// seconds even on a session created without a password grant.
func TestExplicitStepUpGrantsTheShortWindow(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	token, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := store.Sessions.StepUpCredentials(token)
	if first {
		t.Fatal("an unverified session was born step-up authorised")
	}
	if _, ok := store.Sessions.GrantStepUp(token, 0); !ok {
		t.Fatal("the grant was refused")
	}
	clock.Advance(DefaultStepUpTTL - time.Second)
	if active, _ := store.Sessions.StepUpCredentials(token); !active {
		t.Fatal("the window expired one second early")
	}
	clock.Advance(time.Second)
	if active, _ := store.Sessions.StepUpCredentials(token); active {
		t.Fatal("the window outlived its TTL")
	}
}

// TestRegrantRotatesTheFingerprint pins the audit attribution rule: one window has one
// fingerprint, and a new grant must produce a different one.
func TestRegrantRotatesTheFingerprint(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	token, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Sessions.GrantStepUp(token, 0); !ok {
		t.Fatal("first grant refused")
	}
	_, first := store.Sessions.StepUpCredentials(token)
	clock.Advance(time.Second)
	if _, ok := store.Sessions.GrantStepUp(token, 0); !ok {
		t.Fatal("second grant refused")
	}
	_, second := store.Sessions.StepUpCredentials(token)
	if first == "" || second == "" {
		t.Fatal("a grant produced no fingerprint")
	}
	if first == second {
		t.Fatal("a re-grant reused the previous fingerprint")
	}
}

// TestRevokeAllStepUpsKeepsSessionsAlive pins the distinction between closing a window
// and logging out.
func TestRevokeAllStepUpsKeepsSessionsAlive(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	first, err := store.Sessions.Create(true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Sessions.Create(true)
	if err != nil {
		t.Fatal(err)
	}
	store.Sessions.RevokeAllStepUps()
	for _, token := range []string{first, second} {
		if store.Sessions.Resolve(token) == nil {
			t.Fatal("revoking step-ups dropped a session")
		}
		active, fp := store.Sessions.StepUpCredentials(token)
		if active || fp != "" {
			t.Fatal("a revoked window left a reusable fingerprint")
		}
	}
}

// TestDropAllSparesOneToken pins the "log every other browser out" primitive.
func TestDropAllSparesOneToken(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	keep, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	store.Sessions.DropAll(keep)
	if store.Sessions.Resolve(keep) == nil {
		t.Fatal("the spared session was dropped")
	}
	if store.Sessions.Resolve(other) != nil {
		t.Fatal("a session survived DropAll")
	}
}

// TestGrantOnAVanishedSessionIsRefused pins the honest answer to a lost race: the
// caller must not be told a window opened.
func TestGrantOnAVanishedSessionIsRefused(t *testing.T) {
	clock := newFakeClock()
	store := newTestStore(t, clock)
	if _, ok := store.Sessions.GrantStepUp("no-such-token", 0); ok {
		t.Fatal("a grant was reported for a session that does not exist")
	}
}

// TestLoginRateLimiterLocksOnTheFifthFailure pins the sliding window and the lockout.
func TestLoginRateLimiterLocksOnTheFifthFailure(t *testing.T) {
	clock := newFakeClock()
	limiter := NewLoginRateLimiter(clock.Now)
	for attempt := 1; attempt <= 4; attempt++ {
		if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
			t.Fatalf("locked out after %d failures", attempt)
		}
		limiter.RecordFailure("10.0.0.1")
	}
	if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
		t.Fatal("locked out before the fifth failure")
	}
	limiter.RecordFailure("10.0.0.1")
	allowed, retry := limiter.Check("10.0.0.1")
	if allowed {
		t.Fatal("five failures did not lock the address")
	}
	if retry < 899 || retry > 900 {
		t.Fatalf("retry_after = %d, want the lockout rounded to 900", retry)
	}
	// A different address keeps its own budget.
	if allowed, _ := limiter.Check("10.0.0.2"); !allowed {
		t.Fatal("a lockout leaked to another address")
	}
	clock.Advance(LoginLockout + time.Second)
	if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
		t.Fatal("the lockout did not lapse")
	}
}

// TestFailuresOutsideTheWindowDoNotLock pins the sliding half: four failures, then a
// gap longer than the window, then four more, is not five inside the window.
func TestFailuresOutsideTheWindowDoNotLock(t *testing.T) {
	clock := newFakeClock()
	limiter := NewLoginRateLimiter(clock.Now)
	for attempt := 1; attempt <= 4; attempt++ {
		limiter.RecordFailure("10.0.0.1")
	}
	clock.Advance(LoginWindow + time.Second)
	if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
		t.Fatal("a lapsed budget still locked")
	}
	for attempt := 1; attempt <= 4; attempt++ {
		limiter.RecordFailure("10.0.0.1")
	}
	if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
		t.Fatal("failures outside the window were counted")
	}
}

// TestSuccessClearsTheBudget pins that a successful login wipes the history, so a
// legitimate operator who mistyped four times is not one typo from a lockout forever.
func TestSuccessClearsTheBudget(t *testing.T) {
	clock := newFakeClock()
	limiter := NewLoginRateLimiter(clock.Now)
	for attempt := 1; attempt <= 4; attempt++ {
		limiter.RecordFailure("10.0.0.1")
	}
	limiter.RecordSuccess("10.0.0.1")
	for attempt := 1; attempt <= 4; attempt++ {
		limiter.RecordFailure("10.0.0.1")
	}
	if allowed, _ := limiter.Check("10.0.0.1"); !allowed {
		t.Fatal("the budget was not cleared by a success")
	}
}
