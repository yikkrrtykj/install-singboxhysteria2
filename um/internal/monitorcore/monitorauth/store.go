package monitorauth

// auth.json persistence, ported from AuthStore in web/auth.py.
//
// The file holds HASHES ONLY and is the one piece of authentication state that
// survives a restart. Everything token-shaped -- sessions, CSRF tokens, step-up
// windows -- is memory-only on purpose: a bearer token on disk is a credential a
// backup can leak, and the oracle has never written one.
//
// Reads are tolerant, writes are not. A missing or unparseable file loads as "no
// credential configured", which fails CLOSED: login answers 503 and a remote listener
// refuses to start. Writes are atomic (temp file, fsync, rename, 0600) and happen
// BEFORE the in-memory state changes, so a failed write can never leave a 200 that
// claims a password the disk does not have.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuthVersion is the document version this package writes. The reader ignores it the
// way the oracle does: refusing an older file would strand a deployment mid-upgrade.
const AuthVersion = 1

// FileName is the credential document inside the data directory.
const FileName = "auth.json"

// Document is the on-disk shape. Field order is irrelevant to the reader; the writer
// emits sorted keys through a map so the bytes match the oracle's sort_keys layout.
type Document struct {
	Version  int
	Password *HashRecord
	Recovery *HashRecord
}

// Store is the credential file plus the in-memory session and rate state.
type Store struct {
	dir      string
	clock    func() time.Time
	mu       sync.RWMutex
	password *HashRecord
	recovery *HashRecord

	// Sessions is exported so the web layer can drive it; the store owns the
	// credential half and the session store owns the token half, and neither
	// reaches into the other.
	Sessions *SessionStore
	// Limiter is shared by login and step-up: one budget, so neither endpoint can
	// be used to brute-force past the other's lockout.
	Limiter *LoginRateLimiter
}

// Options configure a Store. Zero values select the oracle's defaults.
type Options struct {
	Clock      func() time.Time
	SessionTTL time.Duration
	IdleTTL    time.Duration
	StepUpTTL  time.Duration
}

// Path is the credential document inside dir.
func Path(dir string) string { return filepath.Join(dir, FileName) }

// Open loads the credential document and starts empty session state.
//
// A missing or unreadable file is NOT an error: a deployment that has not run setup
// yet must still start and answer "authentication not configured". A file that exists
// but holds a credential this package cannot parse is also treated as absent, which
// fails closed in the same direction.
func Open(dir string, options Options) (*Store, error) {
	if dir == "" {
		return nil, errors.New("monitorauth: a data directory is required")
	}
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	store := &Store{
		dir:   dir,
		clock: clock,
		Sessions: NewSessionStore(SessionOptions{
			Clock:     clock,
			TTL:       options.SessionTTL,
			IdleTTL:   options.IdleTTL,
			StepUpTTL: options.StepUpTTL,
		}),
		Limiter: NewLoginRateLimiter(clock),
	}
	store.load()
	return store, nil
}

// Dir is the data directory.
func (s *Store) Dir() string { return s.dir }

// load reads the document. Every failure leaves the store unconfigured.
func (s *Store) load() {
	raw, err := os.ReadFile(Path(s.dir))
	if err != nil {
		return
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(raw, &shape); err != nil {
		// `null`, an array, a string: none of them is a credential document.
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.password = decodeRecord(shape["password"])
	s.recovery = decodeRecord(shape["recovery"])
}

// decodeRecord returns a usable record or nil.
//
// "Usable" means an algorithm and a hash: a record missing either cannot verify
// anything, and reporting it as configured would make login answer 401 for every
// password instead of the honest 503.
func decodeRecord(raw json.RawMessage) *HashRecord {
	if len(raw) == 0 {
		return nil
	}
	var record HashRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil
	}
	if record.Algorithm == "" || record.Hash == "" {
		return nil
	}
	return &record
}

// PasswordConfigured reports whether a password hash is loaded.
func (s *Store) PasswordConfigured() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.password != nil
}

// RecoveryConfigured reports whether a recovery-key hash is loaded.
func (s *Store) RecoveryConfigured() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.recovery != nil
}

// VerifyPassword checks a candidate against the stored password hash.
func (s *Store) VerifyPassword(password string) bool {
	s.mu.RLock()
	record := s.password
	s.mu.RUnlock()
	if record == nil {
		return false
	}
	return VerifySecret(password, *record)
}

// VerifyRecoveryKey checks a candidate against the stored recovery-key hash.
func (s *Store) VerifyRecoveryKey(key string) bool {
	s.mu.RLock()
	record := s.recovery
	s.mu.RUnlock()
	if record == nil {
		return false
	}
	return VerifySecret(key, *record)
}

// Login verifies a password and, on success, creates a password-verified session.
//
// Verification and session creation happen under one lock, exactly as the oracle's
// AuthStore.login does: a concurrent password change must not be able to verify
// against the OLD hash and then mint a session under the NEW one.
func (s *Store) Login(password string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.password == nil || !VerifySecret(password, *s.password) {
		return "", ErrInvalidCredentials
	}
	return s.Sessions.Create(true)
}

// ErrInvalidCredentials is the closed answer for a failed verification.
var ErrInvalidCredentials = errors.New("monitorauth: invalid credentials")

// SetPassword validates, hashes, writes and only then publishes the new hash.
//
// Every session is dropped afterwards: an authentication-root change requires a fresh
// password login, and leaving the caller a live session would be exactly the bypass
// the oracle's drop_all exists to prevent.
func (s *Store) SetPassword(password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	record, err := HashSecret(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(&record, s.recovery); err != nil {
		return err
	}
	s.password = &record
	s.Sessions.DropAll("")
	return nil
}

// SetRecoveryKey replaces the recovery key. The plaintext is returned to the caller
// by the HTTP layer exactly once; this store only ever keeps the hash.
func (s *Store) SetRecoveryKey(key string) error {
	record, err := HashSecret(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(s.password, &record); err != nil {
		return err
	}
	s.recovery = &record
	s.Sessions.DropAll("")
	return nil
}

// write emits the document atomically with the oracle's layout and mode.
func (s *Store) write(password, recovery *HashRecord) error {
	document := map[string]any{"version": AuthVersion}
	if password != nil {
		document["password"] = map[string]any{
			"algorithm": password.Algorithm,
			"n":         password.N,
			"r":         password.R,
			"p":         password.P,
			"salt":      password.Salt,
			"hash":      password.Hash,
		}
	}
	if recovery != nil {
		document["recovery"] = map[string]any{
			"algorithm": recovery.Algorithm,
			"n":         recovery.N,
			"r":         recovery.R,
			"p":         recovery.P,
			"salt":      recovery.Salt,
			"hash":      recovery.Hash,
		}
	}
	body, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("monitorauth: encode: %w", err)
	}
	body = append(body, '\n')
	return writeAtomic(Path(s.dir), body)
}

// writeAtomic writes a file through a sibling temp file.
//
// The rename is the commit point: a reader either sees the old document or the new
// one, never a half-written hash file. The 0600 mode is applied after the rename
// because the temp file's creation mode is subject to the process umask.
func writeAtomic(path string, body []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("monitorauth: data directory: %w", err)
	}
	_ = os.Chmod(directory, 0o700)

	handle, err := os.CreateTemp(directory, ".monitor-*.tmp")
	if err != nil {
		return fmt.Errorf("monitorauth: temp file: %w", err)
	}
	temp := handle.Name()
	cleanup := func() {
		_ = handle.Close()
		_ = os.Remove(temp)
	}
	if _, err := handle.Write(body); err != nil {
		cleanup()
		return fmt.Errorf("monitorauth: write: %w", err)
	}
	if err := handle.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("monitorauth: sync: %w", err)
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("monitorauth: close: %w", err)
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("monitorauth: rename: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Best effort on platforms without POSIX modes; the file is already
		// committed, and reporting a mode failure as a failed password change
		// would leave the caller unable to tell what was stored.
		return nil
	}
	return nil
}
