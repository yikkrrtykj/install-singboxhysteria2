//go:build linux || windows || darwin

package store

// SecurityFactReflected reports whether the database already reflects one
// security fact from the independent ledger. It is the observer the
// restore-quarantine gate uses to decide whether a restored database has lost a
// revocation the ledger still knows about.
//
// The rule is deliberately conservative: returning (false, nil) means "not
// reflected", which keeps the Center quarantined. It NEVER returns true on a
// guess — a false positive would release quarantine and resurrect a revoked
// identity, which is exactly the failure this gate exists to prevent.
//
// Unknown actions return (false, nil): the Center stays quarantined until an
// operator reconciles, which is safe and visible rather than silently permissive.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// SecurityFactReflected implements recovery.FactObserver.
func (s *Store) SecurityFactReflected(ctx context.Context, action, target string) (bool, error) {
	switch action {
	case "node_revoked":
		// A revoked node must still be revoked (or gone) in the database.
		var state string
		err := s.db.QueryRowContext(ctx,
			`SELECT state FROM nodes WHERE node_id = ?`, target).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil // the node is not present at all: not resurrected
		}
		if err != nil {
			return false, err
		}
		return strings.EqualFold(state, "revoked"), nil

	case "key_revoked":
		// A revoked key must be marked revoked/rotated in node_keys.
		var revokedAt sql.NullInt64
		err := s.db.QueryRowContext(ctx,
			`SELECT revoked_at FROM node_keys WHERE key_id = ?`, target).Scan(&revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return revokedAt.Valid, nil

	case "event_purged":
		var purgedAt sql.NullInt64
		err := s.db.QueryRowContext(ctx,
			`SELECT data_purged_at FROM event_catalog WHERE event_id = ?`, target).Scan(&purgedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return purgedAt.Valid, nil

	case "account_disabled":
		// umc_users expresses enablement as 0/1 in `enabled`, not a state string.
		var enabled int64
		err := s.db.QueryRowContext(ctx,
			`SELECT enabled FROM umc_users WHERE username = ?`, target).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return enabled == 0, nil

	case "enroll_token_revoked":
		// enroll_tokens is keyed by token_hash.
		var revokedAt sql.NullInt64
		err := s.db.QueryRowContext(ctx,
			`SELECT revoked_at FROM enroll_tokens WHERE token_hash = ?`, target).Scan(&revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return revokedAt.Valid, nil

	default:
		// Anything else cannot be positively confirmed here, so it counts as
		// pending and the Center stays quarantined. This is the fail-closed choice.
		return false, nil
	}
}
