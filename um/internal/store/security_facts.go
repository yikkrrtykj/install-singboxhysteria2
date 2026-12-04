//go:build linux || windows || darwin

package store

// SecurityFactReflected reports whether the database already reflects one
// security fact from a ledger record. It is the observer the restore-quarantine
// gate uses to decide whether a restored database has lost a revocation the
// ledger still knows about.
//
// TWO RULES, both learned from an independent review that found the first version
// of this file dangerous:
//
//  1. The TARGET must be interpreted per action. The ledger does NOT record a
//     uniform "subject" column: `key_revoked` records the NODE id, and
//     `enroll_token_revoked` records the EVENT id (the key/token identity lives in
//     the detail hash). Querying a different column than the producer wrote turned
//     every such fact into "not found", which the old code then reported as
//     reflected — a FALSE RELEASE.
//
//  2. A missing row is only "reflected" when that is genuinely the safe reading.
//     For a revocation, absence of the object means it cannot be resurrected, so
//     absence is safe. For anything we cannot interpret, the answer is
//     (false, nil) which keeps the Center quarantined.
//
// Anything not handled here returns (false, nil): fail closed.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// SecurityFactReflected implements the recovery observer contract.
func (s *Store) SecurityFactReflected(ctx context.Context, action, target string) (bool, error) {
	parsed := ParseSecurityFactTarget(target)
	if parsed.Precise() {
		// A v2 target names the exact object, so the question is answerable without
		// approximating. This branch is what makes a restore provable rather than inferred.
		switch action {
		case "key_revoked":
			if parsed.Key == "" {
				return false, nil
			}
			return s.keyRevokedReflected(ctx, parsed.Node, parsed.Key)
		case "enroll_token_revoked":
			if parsed.Token == "" {
				return false, nil
			}
			return s.enrollTokenRevokedReflected(ctx, parsed.Event, parsed.Token)
		}
	}
	switch action {
	case "node_revoked":
		// Target is the node id.
		var state string
		err := s.db.QueryRowContext(ctx,
			`SELECT state FROM nodes WHERE node_id = ?`, target).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil // node absent: nothing to resurrect
		}
		if err != nil {
			return false, err
		}
		return strings.EqualFold(state, "revoked"), nil

	case "key_revoked":
		// Target is the NODE id (see appendLedgerTx in b2.go); the KEY identity is only
		// in the detail hash, so this observer cannot identify the specific key. The
		// honest question is whether the database still holds an ACTIVE key for the
		// node: if it does, a specific revocation cannot be proven to have been
		// applied, and releasing on "some key was revoked at some point" would let a
		// database that resurrected the revoked key serve again.
		var total, active int
		err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*), COUNT(*) FILTER (WHERE revoked_at IS NULL)
			 FROM node_keys WHERE node_id = ?`, target).Scan(&total, &active)
		if err != nil {
			return false, err
		}
		// A node with NO keys proves nothing about a specific key revocation, so it
		// stays pending (quarantine). Only "keys exist and every one is revoked" is a
		// positive identification that no revoked key is still live.
		if total == 0 {
			return false, nil
		}
		return active == 0, nil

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

	case "event_archived":
		var archivedAt sql.NullInt64
		err := s.db.QueryRowContext(ctx,
			`SELECT archived_at FROM event_catalog WHERE event_id = ?`, target).Scan(&archivedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return archivedAt.Valid, nil

	case "account_disabled", "umc_user_disabled":
		// Target is the user id. `account_disabled` is the external action the mapper
		// produces for the store's `umc_user_disabled` kind, so both spellings are
		// accepted here.
		//
		// This reads the SECURITY pool, not the serving one. `umc_users` is `noAccess` for
		// `umc_runtime` by design (a serving credential that can read password hashes is the
		// defect E6.1 removes), so the serving pool gets SQLSTATE 42501 here — and a
		// quarantine assessment that errors is a Center that refuses to start after every
		// restore. The observer runs once at startup, before serving, which is exactly when
		// the security pool is the right one.
		var enabled sql.NullInt64
		err := s.sec().QueryRowContext(ctx,
			`SELECT enabled FROM umc_users WHERE user_id = ?`, target).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil // account absent: cannot authenticate
		}
		if err != nil {
			return false, err
		}
		return enabled.Valid && enabled.Int64 == 0, nil

	case "enroll_token_revoked":
		// Target is the EVENT id (see appendLedgerTx in b4.go); the token hash lives in
		// the detail hash, so the check is "no live token remains for this event".
		var live int
		err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM enroll_tokens
			 WHERE event_id = ? AND used_at IS NULL AND revoked_at IS NULL`, target).Scan(&live)
		if err != nil {
			return false, err
		}
		return live == 0, nil

	default:
		// Every other action (config_update, rotation_*, password_reset, ...) either
		// has no durable "already applied" marker or cannot be interpreted here.
		// Returning false keeps the Center QUARANTINED, which is the safe outcome:
		// an operator must reconcile explicitly rather than the gate guessing.
		return false, nil
	}
}
