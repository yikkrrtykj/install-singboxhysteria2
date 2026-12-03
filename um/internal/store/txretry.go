package store

// E2.6 — BOUNDED, SAFE RETRY ON THE PRODUCTION WRITE PATHS.
//
// The contract requires that a transient PostgreSQL concurrency error (40001
// serialization_failure, 40P01 deadlock_detected) does not surface to the node as a
// failure, AND that recovering from one never corrupts a security fact or bypasses a
// protocol decision. Three things make that non-trivial, and this file is the answer to
// all three:
//
//  1. STABLE OPERATION IDENTITY. A retry must replay the SAME logical operation, not a
//     new one. Two values are therefore computed exactly once, before the first attempt,
//     and carried unchanged through every replay:
//     - `At` — the write-time clock. If it were recomputed per attempt, the same security
//     fact could be appended twice with different timestamps, which the ledger's
//     head-equality dedupe could not recognise.
//     - `ID` — an opaque identity for the operation, used to make an already-durable
//     ledger append idempotent across replays (see appendLedgerTx).
//
//  2. NO BLIND RETRY OF A DURABLE EXTERNAL SIDE EFFECT. The independent security ledger
//     is fsynced BEFORE the database commit, outside the transaction. A replay that
//     appended the fact again would fork the authority. Retries therefore carry the
//     operation identity into the appender, which recognises the repeat.
//
//  3. AMBIGUOUS COMMIT. A commit that fails because the connection died may or may not
//     have landed. Such a failure is NOT retried blindly: the engine re-reads the
//     authoritative state and only replays when the operation provably did not commit.
//
// The classification is deliberately conservative: only 40001/40P01 are replayed, only
// connection-level commit failures are treated as ambiguous, and a cancelled or expired
// context is never retried.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
)

// txOperation is the stable identity of one logical write. It is created once per
// public call and never re-derived on a replay.
type txOperation struct {
	// ID is opaque and unique per logical operation. It is never persisted; it only
	// lets an idempotent ledger appender recognise a replay of a fact it already made
	// durable.
	ID string
	// At is the write-time clock, fixed for the whole operation so a replayed fact is
	// byte-identical to the one that may already be on disk.
	At int64
}

// newTxOperation mints a stable operation identity at the current write time.
func newTxOperation() txOperation {
	return txOperation{ID: newOperationID(), At: nowUnix()}
}

// newOperationID returns a random, collision-resistant operation id.
//
// It deliberately falls back to a time-based value rather than failing: an operation id
// is an optimisation for idempotency, never a security control. A degenerate id would at
// worst cause the ledger's own head-equality check to be the only dedupe, which is the
// behaviour that shipped before this file existed.
func newOperationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("op-%d", time.Now().UnixNano())
	}
	return "op-" + hex.EncodeToString(b[:])
}

// ambiguousCommitError marks a commit whose outcome is unknown: the transaction may or
// may not have been made durable. It is never returned to a caller as-is; the retry
// engine resolves it against authoritative state first.
type ambiguousCommitError struct {
	err error
}

func (e *ambiguousCommitError) Error() string {
	return "store: commit outcome unknown: " + e.err.Error()
}

func (e *ambiguousCommitError) Unwrap() error { return e.err }

// markAmbiguousCommit wraps a commit failure when, and only when, the failure is a
// connection-level one that leaves the outcome genuinely unknown.
//
// Everything else is a definite non-commit: a deferred constraint violation, a statement
// timeout, a serialization failure at COMMIT time, or a server-side error all mean the
// transaction was rolled back, and the caller may classify them normally.
func markAmbiguousCommit(err error) error {
	if err == nil {
		return nil
	}
	if !isConnectionLoss(err) {
		return err
	}
	return &ambiguousCommitError{err: err}
}

// isConnectionLoss reports whether the error indicates the link to the server died
// mid-commit, which is the only realistic source of an unknown outcome.
func isConnectionLoss(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"driver: bad connection",
		"unexpected eof",
		"connection reset",
		"broken pipe",
		"server closed the connection",
		"connection refused",
		"use of closed network connection",
		"i/o timeout",
		"failed to receive message",
		"conn closed",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// writeAttempt runs one attempt of a logical write. It must open its own transaction and
// return:
//   - nil on a committed success,
//   - an error wrapping a retryable SQLSTATE when the transaction definitely rolled back,
//   - *ambiguousCommitError when the outcome is unknown,
//   - any other error for a definite, non-retryable failure.
type writeAttempt func(ctx context.Context, op txOperation) error

// landedCheck re-reads authoritative state after an ambiguous commit and reports whether
// THIS operation is the one that landed. It must not guess: an error from it is fatal.
type landedCheck func(ctx context.Context) (bool, error)

// runBoundedWrite executes one logical write under the contract retry policy.
//
// Ordering guarantees, each of which the gate depends on:
//   - the context is checked before every attempt, so a cancelled or expired request is
//     never replayed (a retry must not extend a deadline the caller already gave up on);
//   - a definite non-retryable error is returned immediately, never wrapped in a retry
//     message that would hide the real cause;
//   - an ambiguous commit is resolved against authoritative state before any replay.
func (s *Store) runBoundedWrite(ctx context.Context, op txOperation, attempt writeAttempt, landed landedCheck) error {
	var lastErr error
	for n := 1; n <= contractTransactionAttempts; n++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return fmt.Errorf("store: operation abandoned after %d attempt(s): %w (last error: %v)",
					n-1, err, lastErr)
			}
			return fmt.Errorf("store: operation abandoned before attempt %d: %w", n, err)
		}
		err := attempt(ctx, op)
		if err == nil {
			return nil
		}
		var ambiguous *ambiguousCommitError
		if errors.As(err, &ambiguous) {
			committed, verr := landed(ctx)
			if verr != nil {
				// Never guess. The caller must not be told "failed" (the write may be
				// durable) nor "succeeded" (it may not be), so the ambiguity is surfaced
				// with both causes intact.
				return fmt.Errorf("store: commit outcome unknown and could not be verified: %w (commit error: %v)",
					verr, ambiguous.err)
			}
			if committed {
				// The operation is durable; the connection simply died before the
				// acknowledgement arrived. Reporting failure here would make the node
				// resend a request that is already committed.
				return nil
			}
			lastErr = err
			if n == contractTransactionAttempts {
				break
			}
			if !sleepBeforeRetry(ctx, n) {
				return fmt.Errorf("store: retry abandoned after ambiguous commit: %w", ctx.Err())
			}
			continue
		}
		if !isRetryableTransactionError(err) {
			return err
		}
		lastErr = err
		if n == contractTransactionAttempts {
			break
		}
		if !sleepBeforeRetry(ctx, n) {
			return fmt.Errorf("store: transaction retry abandoned: %w", ctx.Err())
		}
	}
	return fmt.Errorf("store: transaction failed after %d attempts (bounded retry, "+
		"contract 14 E2.6): %w", contractTransactionAttempts, lastErr)
}

// sleepBeforeRetry waits out the bounded backoff. It reports false when the context ended
// while waiting, in which case the caller must not attempt again.
func sleepBeforeRetry(ctx context.Context, attempt int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
		return true
	}
}

// landedWrite reports whether THIS attempt is the one that committed, by asking the
// authoritative high-water row.
//
// The test is an exact identity match, not a "has the node moved past this" comparison.
// That distinction matters: if a different request advanced the high-water while our
// commit was in flight, our transaction did NOT commit, and replaying it is the correct
// response — the replay re-evaluates the protocol and returns the honest verdict
// (duplicate or stale) for our attempt. Reporting success on a merely-forward-moving
// high-water would acknowledge a report that was never stored.
func (s *Store) landedWrite(ctx context.Context, nodeID string, a protocol.Attempt) (bool, error) {
	boot, ok, err := loadBoot(ctx, s.db, nodeID)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	return boot.HighestGen == a.Gen &&
		boot.BootID == a.BootID &&
		boot.LastSeq == a.Seq &&
		boot.LastFingerprint == a.Fingerprint, nil
}
