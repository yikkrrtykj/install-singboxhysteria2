//go:build linux || windows || darwin

package store

// SECURITY-FACT REPLAY (contract gate E5.7).
//
// A restored Center is quarantined when the independent ledger knows security facts the
// database does not reflect. Until now that gap could only be CLOSED BY A HUMAN: replay was
// a declared, unimplemented gap, because the fact model could not identify its target. The
// producers recorded the node id for `key_revoked` and the event id for
// `enroll_token_revoked`, and the key/token identity lived only in a one-way hash. A
// "replay" would therefore have had to revoke EVERY key of a node or EVERY live token of an
// event — withdrawing credentials the ledger never withdrew.
//
// This file makes replay possible without that lie, and keeps it impossible where the
// identity genuinely is not recorded:
//
//   - a v2 fact (see security_fact_target.go) names the exact key or token and is replayed
//     onto exactly that object;
//   - a v1 fact is still RECOGNISED (so the gate can evaluate it) but REFUSED for replay,
//     which keeps the Center quarantined and an operator in the loop. Refusing is the honest
//     answer: the information needed to do it correctly does not exist.
//
// PROPERTIES, each of which the gate text names:
//
//	idempotent     every replay step is an UPDATE ... WHERE <not already applied>, so
//	               replaying the same fact twice changes nothing the second time.
//	durable intent progress is written to `security_replay_state` in the SAME transaction as
//	               the effect, so an interruption cannot leave "applied but unrecorded" (the
//	               effect would be re-applied idempotently) or "recorded but unapplied" (it
//	               could not be, they commit together).
//	interruptible  a replay run stops at the first failure, records why, and resumes from
//	               the recorded high-water on the next run.
//	audited        every applied fact appends an `admin_audit` row naming the ledger
//	               sequence and the exact object, so the recovery is reconstructible.
//	no fabrication nothing is inferred: an unparseable or imprecise fact is reported as
//	               not replayable, never approximated.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrFactNotReplayable means the fact is recognised but its target cannot be identified
// precisely enough to act on. It is a REFUSAL, not a failure: the caller must keep the
// Center quarantined and escalate to an operator.
var ErrFactNotReplayable = errors.New("store: security fact is not precisely replayable")

// SecurityReplayFact is one ledger fact offered for replay.
//
// It is deliberately a plain struct rather than an import of the recovery package: the store
// must not depend on the quarantine gate, and the gate must not depend on the store.
type SecurityReplayFact struct {
	Seq        int64
	At         int64
	Action     string
	Target     string
	RecordHash string
}

// SecurityReplayReport summarises one replay run.
type SecurityReplayReport struct {
	// Applied lists the ledger sequences this run actually changed.
	Applied []int64
	// AlreadyCurrent lists the sequences the database already reflected.
	AlreadyCurrent []int64
	// Refused lists facts that are recognised but not precisely replayable, with the reason.
	Refused []SecurityReplayRefusal
	// HighWater is the highest ledger sequence now recorded as applied.
	HighWater int64
}

// SecurityReplayRefusal explains one refused fact.
type SecurityReplayRefusal struct {
	Seq    int64
	Action string
	Target string
	Reason string
}

// ReplaySecurityFacts applies the pending facts in ledger order.
//
// The whole run stops at the first refusal or failure and returns what it achieved, so a
// partial replay is never mistaken for a complete one. The caller re-assesses afterwards;
// quarantine is released only when the assessment itself says the database covers the ledger.
func (s *Store) ReplaySecurityFacts(ctx context.Context, facts []SecurityReplayFact) (SecurityReplayReport, error) {
	report := SecurityReplayReport{}
	if s.dialect != dialectPostgres {
		// Replay reconciles a RESTORED PRODUCTION database against the independent ledger.
		// SQLite is the offline migration source and the test oracle; it has no quarantine
		// gate and no replay state, so pretending to replay there would be theatre.
		return report, errors.New("store: security fact replay requires the postgres runtime")
	}
	if len(facts) == 0 {
		return report, nil
	}
	ordered := make([]SecurityReplayFact, len(facts))
	copy(ordered, facts)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Seq < ordered[j].Seq })

	highWater, err := s.securityReplayHighWater(ctx)
	if err != nil {
		return report, err
	}
	report.HighWater = highWater

	for _, fact := range ordered {
		if fact.Seq <= highWater {
			// Already covered by a previous, committed run. The effects are idempotent
			// anyway; skipping keeps the report honest about what THIS run did.
			report.AlreadyCurrent = append(report.AlreadyCurrent, fact.Seq)
			continue
		}
		applied, err := s.replayOneFact(ctx, fact)
		if err != nil {
			var refusal *notReplayableError
			if errors.As(err, &refusal) {
				report.Refused = append(report.Refused, SecurityReplayRefusal{
					Seq: fact.Seq, Action: fact.Action, Target: fact.Target, Reason: refusal.reason,
				})
				return report, fmt.Errorf("%w: seq %d %s: %s", ErrFactNotReplayable, fact.Seq, fact.Action, refusal.reason)
			}
			return report, err
		}
		if applied {
			report.Applied = append(report.Applied, fact.Seq)
		} else {
			report.AlreadyCurrent = append(report.AlreadyCurrent, fact.Seq)
		}
		report.HighWater = fact.Seq
	}
	return report, nil
}

// notReplayableError carries the human-readable reason a fact was refused.
type notReplayableError struct{ reason string }

func (e *notReplayableError) Error() string { return e.reason }

func notReplayable(format string, args ...any) error {
	return &notReplayableError{reason: fmt.Sprintf(format, args...)}
}

// replayOneFact applies a single fact and records the progress in the same transaction.
//
// It reports whether the database actually changed.
func (s *Store) replayOneFact(ctx context.Context, fact SecurityReplayFact) (bool, error) {
	parsed := ParseSecurityFactTarget(fact.Target)

	// E6.1: replay re-asserts security facts, and its effects include `umc_users`,
	// `event_catalog` and the `security_replay_state` high-water — three tables the serving
	// role may not write. It runs on the security pool, which is also the only pool whose
	// credential could have produced the original fact.
	tx, err := s.sec().BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin replay transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var changed bool
	switch fact.Action {
	case "key_revoked":
		if !parsed.Precise() || parsed.Key == "" {
			return false, notReplayable(
				"the ledger records only the node id; the revoked KEY is not identifiable, and "+
					"revoking every key of node %q would withdraw credentials the ledger never "+
					"withdrew (v1 fact, not replayable)", parsed.Subject)
		}
		changed, err = s.replayKeyRevoked(ctx, tx, parsed.Node, parsed.Key, fact.At)
	case "enroll_token_revoked":
		if !parsed.Precise() || parsed.Token == "" {
			return false, notReplayable(
				"the ledger records only the event id; the revoked TOKEN is not identifiable, and "+
					"revoking every live token of event %q would withdraw tokens the ledger never "+
					"withdrew (v1 fact, not replayable)", parsed.Subject)
		}
		changed, err = s.replayEnrollTokenRevoked(ctx, tx, parsed.Event, parsed.Token, fact.At)
	case "node_revoked":
		changed, err = s.replayNodeRevoked(ctx, tx, parsed.Subject, fact.At)
	case "event_purged":
		changed, err = s.replayEventPurged(ctx, tx, parsed.Subject, fact.At)
	case "event_archived":
		changed, err = s.replayEventArchived(ctx, tx, parsed.Subject, fact.At)
	case "account_disabled", "umc_user_disabled":
		changed, err = s.replayAccountDisabled(ctx, tx, parsed.Subject, fact.At)
	default:
		// Every other action either has no durable "applied" marker or cannot be
		// interpreted. Refusing keeps the Center quarantined rather than guessing.
		return false, notReplayable("action %q has no precise replay rule", fact.Action)
	}
	if err != nil {
		return false, err
	}
	if err := s.recordSecurityReplay(ctx, tx, fact, changed); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit replay: %w", markAmbiguousCommit(err))
	}
	committed = true
	return changed, nil
}

// replayKeyRevoked revokes exactly one key of one node.
func (s *Store) replayKeyRevoked(ctx context.Context, tx *sql.Tx, nodeID, keyID string, at int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE node_keys SET state=?, revoked_at=COALESCE(revoked_at, ?)
		 WHERE node_id=? AND key_id=? AND state<>?`,
		KeyRevoked, at, nodeID, keyID, KeyRevoked)
	if err != nil {
		return false, fmt.Errorf("store: replay key_revoked: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// replayEnrollTokenRevoked revokes exactly one enrollment token of one event.
func (s *Store) replayEnrollTokenRevoked(ctx context.Context, tx *sql.Tx, eventID, tokenHash string, at int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE enroll_tokens SET revoked_at=COALESCE(revoked_at, ?)
		 WHERE event_id=? AND token_hash=? AND revoked_at IS NULL`,
		at, eventID, tokenHash)
	if err != nil {
		return false, fmt.Errorf("store: replay enroll_token_revoked: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// replayNodeRevoked re-asserts a node revocation.
func (s *Store) replayNodeRevoked(ctx context.Context, tx *sql.Tx, nodeID string, at int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE nodes SET state='revoked', last_seen_at=COALESCE(last_seen_at, ?)
		 WHERE node_id=? AND state<>'revoked'`, at, nodeID)
	if err != nil {
		return false, fmt.Errorf("store: replay node_revoked: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	// Revoking a node also retires its live keys, which is what the original mutation does.
	if n > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE node_keys SET state=?, revoked_at=COALESCE(revoked_at, ?)
			 WHERE node_id=? AND state<>?`, KeyRevoked, at, nodeID, KeyRevoked); err != nil {
			return false, fmt.Errorf("store: replay node_revoked keys: %w", err)
		}
	}
	return n > 0, nil
}

// replayEventPurged re-asserts the permanent purge marker.
func (s *Store) replayEventPurged(ctx context.Context, tx *sql.Tx, eventID string, at int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE event_catalog SET data_purged_at=COALESCE(data_purged_at, ?)
		 WHERE event_id=? AND data_purged_at IS NULL`, at, eventID)
	if err != nil {
		return false, fmt.Errorf("store: replay event_purged: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// replayEventArchived re-asserts an archive.
func (s *Store) replayEventArchived(ctx context.Context, tx *sql.Tx, eventID string, at int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE event_catalog SET state='archived', archived_at=COALESCE(archived_at, ?)
		 WHERE event_id=? AND archived_at IS NULL`, at, eventID)
	if err != nil {
		return false, fmt.Errorf("store: replay event_archived: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// replayAccountDisabled re-asserts a disabled account.
func (s *Store) replayAccountDisabled(ctx context.Context, tx *sql.Tx, userID string, _ int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE umc_users SET enabled=0 WHERE user_id=? AND enabled<>0`, userID)
	if err != nil {
		return false, fmt.Errorf("store: replay account_disabled: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// securityReplayHighWater reads the last ledger sequence this database has durably replayed.
//
// It is deliberately a table rather than a GUC: replay progress is a durable fact about the
// database, and a session-scoped setting would be lost on the very restart a restore
// implies.
func (s *Store) securityReplayHighWater(ctx context.Context) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx,
		`SELECT last_seq FROM security_replay_state WHERE id = 1`).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: read replay high-water: %w", err)
	}
	return seq, nil
}

// recordSecurityReplay advances the durable high-water and audits the application, in the
// caller's transaction so the effect and its record commit together.
func (s *Store) recordSecurityReplay(ctx context.Context, tx *sql.Tx, fact SecurityReplayFact, changed bool) error {
	// `admin_audit.result` is a CLOSED vocabulary ('ok','denied','error') and must not be
	// extended by a caller. The replay outcome — applied vs already current — is a detail of a
	// successful recovery, so it belongs in `detail`, where the ledger sequence and the exact
	// record hash already make the row reconstructible.
	outcome := "already_current"
	if changed {
		outcome = "applied"
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO security_replay_state(id, last_seq, last_action, last_target, updated_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET
		   last_seq = GREATEST(security_replay_state.last_seq, excluded.last_seq),
		   last_action = excluded.last_action,
		   last_target = excluded.last_target,
		   updated_at = excluded.updated_at`,
		fact.Seq, fact.Action, fact.Target, fact.At); err != nil {
		return fmt.Errorf("store: record replay progress: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result,detail,request_id)
		 VALUES (?,?,?,?,?,?,?,?)`,
		fact.At, "recovery-replay", "system", "security_fact_replay", fact.Target, "ok",
		fmt.Sprintf("outcome=%s ledger_seq=%d action=%s record=%s",
			outcome, fact.Seq, fact.Action, shortHash(fact.RecordHash)),
		nil); err != nil {
		return fmt.Errorf("store: audit replay: %w", err)
	}
	return nil
}

// shortHash truncates a hash for an operator-facing detail line.
func shortHash(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16]
}

// KeyRevokedReflected and friends are exported so a caller outside this package (the
// recovery gate's tests, and the operator CLI) can ask the same precise question without
// duplicating SQL.
func (s *Store) KeyRevokedReflected(ctx context.Context, nodeID, keyID string) (bool, error) {
	return s.keyRevokedReflected(ctx, nodeID, keyID)
}

// EnrollTokenRevokedReflected is the token analogue of KeyRevokedReflected.
func (s *Store) EnrollTokenRevokedReflected(ctx context.Context, eventID, tokenHash string) (bool, error) {
	return s.enrollTokenRevokedReflected(ctx, eventID, tokenHash)
}

func (s *Store) keyRevokedReflected(ctx context.Context, nodeID, keyID string) (bool, error) {
	var state string
	err := s.db.QueryRowContext(ctx,
		`SELECT state FROM node_keys WHERE node_id=? AND key_id=?`, nodeID, keyID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		// The key is absent: it cannot authenticate, so the revocation is satisfied.
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: read key state: %w", err)
	}
	return strings.EqualFold(state, KeyRevoked), nil
}

func (s *Store) enrollTokenRevokedReflected(ctx context.Context, eventID, tokenHash string) (bool, error) {
	var revokedAt sql.NullInt64
	var usedAt sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT revoked_at, used_at FROM enroll_tokens WHERE event_id=? AND token_hash=?`,
		eventID, tokenHash).Scan(&revokedAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: read token state: %w", err)
	}
	return revokedAt.Valid || usedAt.Valid, nil
}
