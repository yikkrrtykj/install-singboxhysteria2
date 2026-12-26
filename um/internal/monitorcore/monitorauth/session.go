package monitorauth

// In-memory sessions, ported from SessionStore in web/auth.py.
//
// Nothing here is ever persisted: a session, its CSRF token and its step-up window
// exist for the lifetime of the process and die with it. That is the oracle's rule,
// and it is why a monitor restart logs every browser out instead of leaving bearer
// tokens in a file a backup can carry away.
//
// Two deadlines apply to every session and the earlier one wins: an eight-hour
// absolute ceiling and a fifteen-minute inactivity deadline. Only EXPLICIT,
// CSRF-protected activity renews the inactivity deadline -- a background read or an
// SSE reconnect never does, because otherwise an idle dashboard tab would hold a
// session open forever.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

const (
	// DefaultSessionTTL is the oracle's eight-hour ceiling.
	DefaultSessionTTL = 8 * time.Hour
	// DefaultIdleTTL is the oracle's fifteen-minute inactivity deadline.
	DefaultIdleTTL = 15 * time.Minute
	// DefaultStepUpTTL is the legacy explicit re-authentication window.
	DefaultStepUpTTL = 300 * time.Second

	// tokenBytes is the entropy behind a session token and a CSRF token. The
	// oracle uses secrets.token_urlsafe(32); RawURLEncoding of the same bytes
	// produces the same 43-character alphabet without padding.
	tokenBytes = 32
)

// Session is one live session record. Deadlines are monotonic time.Time values; a
// wall-clock jump can neither extend a session nor expire it early.
type Session struct {
	Token       string
	Created     time.Time
	Expires     time.Time
	IdleExpires time.Time
	CSRF        string
	// StepUpExpires is the expiry of the current step-up window, or the zero
	// time when no window is open.
	StepUpExpires time.Time
	// StepUpGrantedAt is when the current window was opened. It exists because
	// the audit fingerprint must ROTATE on every grant.
	StepUpGrantedAt time.Time
	// StepUpFP is the 16-hex audit fingerprint. It is never returned to the
	// browser: its only consumer is the privileged RPC actor.
	StepUpFP string
}

// Expired reports whether the session has reached either deadline.
func (s *Session) Expired(now time.Time) bool {
	return !now.Before(s.Expires) || !now.Before(s.IdleExpires)
}

// SessionOptions configure a SessionStore. Zero values select the oracle's defaults.
type SessionOptions struct {
	Clock     func() time.Time
	TTL       time.Duration
	IdleTTL   time.Duration
	StepUpTTL time.Duration
}

// SessionStore is the token table. It is safe for concurrent use.
type SessionStore struct {
	clock     func() time.Time
	ttl       time.Duration
	idleTTL   time.Duration
	stepUpTTL time.Duration

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewSessionStore builds a token table.
func NewSessionStore(options SessionOptions) *SessionStore {
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	ttl := options.TTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	idle := options.IdleTTL
	if idle <= 0 {
		idle = DefaultIdleTTL
	}
	stepUp := options.StepUpTTL
	if stepUp <= 0 {
		stepUp = DefaultStepUpTTL
	}
	return &SessionStore{
		clock:     clock,
		ttl:       ttl,
		idleTTL:   idle,
		stepUpTTL: stepUp,
		sessions:  map[string]*Session{},
	}
}

// TTL is the absolute session ceiling, which the login response reports as Max-Age.
func (s *SessionStore) TTL() time.Duration { return s.ttl }

// StepUpTTL is the explicit re-authentication window.
func (s *SessionStore) StepUpTTL() time.Duration { return s.stepUpTTL }

// Create mints a session. A password-verified session is BORN step-up authorised for
// its whole lifetime, which is the oracle's Issue #67 contract: the password login
// itself is the grant, and the 300-second endpoint is only a compatibility operation.
func (s *SessionStore) Create(passwordVerified bool) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	csrf, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.clock()
	record := &Session{
		Token:       token,
		Created:     now,
		Expires:     now.Add(s.ttl),
		IdleExpires: now.Add(minDuration(s.idleTTL, s.ttl)),
		CSRF:        csrf,
	}
	if passwordVerified {
		record.StepUpExpires = record.Expires
		record.StepUpGrantedAt = now
		record.StepUpFP = stepUpFingerprint(token, now)
	}
	s.mu.Lock()
	s.sessions[token] = record
	s.mu.Unlock()
	return token, nil
}

// Resolve returns the live session, deleting it if either deadline passed.
func (s *SessionStore) Resolve(token string) *Session {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.sessions[token]
	if record == nil {
		return nil
	}
	if record.Expired(s.clock()) {
		delete(s.sessions, token)
		return nil
	}
	return record
}

// Activity renews the inactivity deadline and reports the remaining seconds.
//
// It never revives an expired session: an expired token is dropped and the caller
// must treat the session as gone.
func (s *SessionStore) Activity(token string) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	record := s.sessions[token]
	if record == nil {
		return 0, false
	}
	if record.Expired(now) {
		delete(s.sessions, token)
		return 0, false
	}
	record.IdleExpires = earliest(now.Add(s.idleTTL), record.Expires)
	return record.IdleExpires.Sub(now), true
}

// Remaining is a non-renewing read of the enforced deadline.
func (s *SessionStore) Remaining(token string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.sessions[token]
	if record == nil {
		return 0
	}
	now := s.clock()
	if record.Expired(now) {
		return 0
	}
	return earliest(record.Expires, record.IdleExpires).Sub(now)
}

// Drop removes one session, and with it any step-up window it carried.
func (s *SessionStore) Drop(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// DropAll removes every session except the named one (empty means every session).
func (s *SessionStore) DropAll(except string) {
	s.mu.Lock()
	for token := range s.sessions {
		if token != except {
			delete(s.sessions, token)
		}
	}
	s.mu.Unlock()
}

// GrantStepUp opens a step-up window on a live session.
//
// It answers false when the session does not exist or already expired: the caller
// must answer 401 rather than claim a window was opened.
func (s *SessionStore) GrantStepUp(token string, ttl time.Duration) (time.Duration, bool) {
	if ttl <= 0 {
		ttl = s.stepUpTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	record := s.sessions[token]
	if record == nil || record.Expired(now) {
		return 0, false
	}
	record.StepUpExpires = earliest(now.Add(ttl), record.Expires)
	record.StepUpGrantedAt = now
	record.StepUpFP = stepUpFingerprint(token, now)
	return record.StepUpExpires.Sub(now), true
}

// StepUpActive reports whether a live step-up window exists.
func (s *SessionStore) StepUpActive(token string) bool {
	active, _ := s.StepUpCredentials(token)
	return active
}

// StepUpCredentials is the atomic (liveness, fingerprint) snapshot.
//
// Reading both under one lock removes the gap where a revocation lands between the
// check and the fingerprint fetch -- a mutation could otherwise be audited with a
// fingerprint whose window had already been closed.
func (s *SessionStore) StepUpCredentials(token string) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	record := s.sessions[token]
	if record == nil || record.Expired(now) {
		return false, ""
	}
	if record.StepUpExpires.IsZero() || !now.Before(record.StepUpExpires) {
		return false, ""
	}
	return true, record.StepUpFP
}

// RevokeAllStepUps closes every window while leaving the sessions alive. The
// fingerprints die with the windows: a closed window must not leave a reusable
// attribution token behind.
func (s *SessionStore) RevokeAllStepUps() {
	s.mu.Lock()
	for _, record := range s.sessions {
		record.StepUpExpires = time.Time{}
		record.StepUpGrantedAt = time.Time{}
		record.StepUpFP = ""
	}
	s.mu.Unlock()
}

// newToken returns 32 random bytes in the oracle's URL-safe alphabet.
func newToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("monitorauth: token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// stepUpFingerprint is sha256("token:" + repr(granted_at))[:16].
//
// repr() is not a cosmetic detail: Python renders the float with repr semantics, and
// pyval.FloatRepr is this repository's port of that. Using strconv would produce a
// different string for the same instant and the two audit trails would stop joining.
func stepUpFingerprint(token string, grantedAt time.Time) string {
	seconds := float64(grantedAt.UnixNano()) / 1e9
	rendered, err := pyval.FloatRepr(seconds)
	if err != nil {
		// A non-finite instant cannot happen with a monotonic clock; if it ever
		// did, a stable sentinel is better than an empty fingerprint that would
		// collide across grants.
		rendered = "nan"
	}
	sum := sha256.Sum256([]byte(token + ":" + rendered))
	return hex.EncodeToString(sum[:])[:16]
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
