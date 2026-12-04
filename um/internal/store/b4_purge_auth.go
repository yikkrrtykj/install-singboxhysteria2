package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// B4 final-closure purge confirmation binding.
//
// A preview returns a short-lived, single-use server receipt. It is bound to the
// authenticated actor, event, purge action and the event lifecycle fingerprint
// observed at preview time. The receipt is consumed in the same transaction
// that persists the first durable purge operation; the B2 purge engine remains
// the only executor. Already-persisted incomplete operations resume and
// completed operations remain idempotent without requiring a live receipt.
const PurgeConfirmationTTLSeconds = 5 * 60

var (
	// ErrPurgeConfirmationRequired means this is a first purge start but no
	// preview receipt was supplied.
	ErrPurgeConfirmationRequired = errors.New("store: purge preview confirmation required")
	// ErrPurgeConfirmationInvalid covers unknown, mismatched, replayed or
	// already-consumed receipts.
	ErrPurgeConfirmationInvalid = errors.New("store: purge preview confirmation invalid")
	// ErrPurgeConfirmationExpired means the short-lived receipt expired before
	// the first durable purge operation was persisted.
	ErrPurgeConfirmationExpired = errors.New("store: purge preview confirmation expired")
	// ErrPurgeConfirmationStale means the event lifecycle/state changed since
	// preview, so the preview no longer describes the target being purged.
	ErrPurgeConfirmationStale = errors.New("store: purge preview confirmation stale")
)

// PurgeConfirmation is the server-side receipt returned by a purge preview.
type PurgeConfirmation struct {
	ID               string
	EventID          string
	Actor            string
	Action           string
	StateFingerprint string
	IssuedAt         int64
	ExpiresAt        int64
}

type purgeAuthorization struct {
	ConfirmationID string
}

// purgeStateFingerprint captures the lifecycle state that a purge preview is
// authorized against. Counts are intentionally not part of this fingerprint:
// retention may legitimately shrink telemetry between preview and confirm; the
// immutable authorization state is the event's lifecycle/catalog state.
func purgeStateFingerprint(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, eventID string) (string, error) {
	var state string
	var archived, purgeAfter, dataPurged, updated sql.NullInt64
	err := q.QueryRowContext(ctx,
		`SELECT state,archived_at,purge_after,data_purged_at,updated_at
		 FROM event_catalog WHERE event_id=?`, eventID).
		Scan(&state, &archived, &purgeAfter, &dataPurged, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrEventUnknown
	}
	if err != nil {
		return "", fmt.Errorf("store: read purge confirmation event state: %w", err)
	}
	return fmt.Sprintf("%s|%d|%d|%d|%d",
		state, archived.Int64, purgeAfter.Int64, dataPurged.Int64, updated.Int64), nil
}

// IssuePurgeConfirmation creates one short-lived single-use receipt for a
// platform-admin purge preview. It reads the lifecycle fingerprint in the same
// transaction as receipt insertion.
func (s *Store) IssuePurgeConfirmation(ctx context.Context, eventID, actor, expectedFingerprint string, now int64) (PurgeConfirmation, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return PurgeConfirmation{}, err
	}
	trimmedActor, err := validateBoundedText("actor", actor, b4MaxIdentifierBytes)
	if err != nil {
		return PurgeConfirmation{}, err
	}
	// E6.1: the receipt is an authorisation artefact, so both the fingerprint read and the
	// insert run on the security pool. Reading it with the serving credential would have
	// left a window in which the lifecycle state the receipt is bound to was observed by one
	// role and written by another.
	fingerprint, err := purgeStateFingerprint(ctx, s.sec(), eventID)
	if err != nil {
		if errors.Is(err, ErrEventUnknown) {
			if graveyard, gerr := s.EventGraveyardExists(ctx, eventID); gerr != nil {
				return PurgeConfirmation{}, gerr
			} else if graveyard {
				return PurgeConfirmation{}, ErrEventPurged
			}
		}
		return PurgeConfirmation{}, err
	}
	if fingerprint != expectedFingerprint {
		return PurgeConfirmation{}, ErrPurgeConfirmationStale
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return PurgeConfirmation{}, fmt.Errorf("store: purge confirmation id: %w", err)
	}
	pc := PurgeConfirmation{
		ID:               "pc-" + hex.EncodeToString(b[:]),
		EventID:          eventID,
		Actor:            trimmedActor,
		Action:           "event_purge",
		StateFingerprint: fingerprint,
		IssuedAt:         now,
		ExpiresAt:        now + PurgeConfirmationTTLSeconds,
	}
	tx, err := s.sec().BeginTx(ctx, nil)
	if err != nil {
		return PurgeConfirmation{}, fmt.Errorf("store: begin purge confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Bounded best-effort cleanup of already-expired receipts. The table is
	// intentionally small; every row is single-use authorization metadata.
	if _, err := tx.ExecContext(ctx,
		boundedDeleteSQL(s.dialect, "purge_confirmations", "expires_at < ?"),
		now, RetentionBatchRows); err != nil {
		return PurgeConfirmation{}, fmt.Errorf("store: prune purge confirmations: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO purge_confirmations(confirmation_id,event_id,actor,action,state_fingerprint,issued_at,expires_at)
		 VALUES(?,?,?,?,?,?,?)`,
		pc.ID, pc.EventID, pc.Actor, pc.Action, pc.StateFingerprint, pc.IssuedAt, pc.ExpiresAt); err != nil {
		return PurgeConfirmation{}, fmt.Errorf("store: insert purge confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return PurgeConfirmation{}, fmt.Errorf("store: commit purge confirmation: %w", err)
	}
	return pc, nil
}

// consumePurgeConfirmationTx atomically validates and consumes one receipt.
// The caller holds the capacity and per-event serialization locks and will
// insert the durable purge operation in this same transaction.
func consumePurgeConfirmationTx(ctx context.Context, tx *sql.Tx, eventID, actor, opID, confirmationID string, now int64) error {
	if strings.TrimSpace(confirmationID) == "" {
		return ErrPurgeConfirmationRequired
	}
	var rowEvent, rowActor, rowAction, rowFingerprint string
	var expiresAt int64
	var consumed sql.NullInt64
	err := tx.QueryRowContext(ctx,
		`SELECT event_id,actor,action,state_fingerprint,expires_at,consumed_at
		 FROM purge_confirmations WHERE confirmation_id=?`, confirmationID).
		Scan(&rowEvent, &rowActor, &rowAction, &rowFingerprint, &expiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPurgeConfirmationInvalid
	}
	if err != nil {
		return fmt.Errorf("store: read purge confirmation: %w", err)
	}
	if rowEvent != eventID || rowActor != actor || rowAction != "event_purge" {
		return ErrPurgeConfirmationInvalid
	}
	if consumed.Valid {
		return ErrPurgeConfirmationInvalid
	}
	if now > expiresAt {
		return ErrPurgeConfirmationExpired
	}
	fingerprint, err := purgeStateFingerprint(ctx, tx, eventID)
	if err != nil {
		if errors.Is(err, ErrEventUnknown) {
			return ErrPurgeConfirmationStale
		}
		return err
	}
	if fingerprint != rowFingerprint {
		return ErrPurgeConfirmationStale
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE purge_confirmations SET consumed_at=?,consumed_by_op_id=?
		 WHERE confirmation_id=? AND consumed_at IS NULL`,
		now, opID, confirmationID)
	if err != nil {
		return fmt.Errorf("store: consume purge confirmation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: consume purge confirmation: %w", err)
	}
	if n != 1 {
		return ErrPurgeConfirmationInvalid
	}
	return nil
}

// recordLegacyPurgeReceiptTx records the confirmation receipt for the internal engine entry
// point (`PurgeEvent`), which is reached without a management preview.
//
// WHY THIS EXISTS (E6.1), stated precisely so it is not over-read:
//
// The database now enforces that `purge_ops` may reach `finalizing` only while a receipt
// consumed BY THAT OP exists (`umc_purge_ops_state_guard`). The management path satisfies it
// naturally — it consumes the operator's preview receipt in the same transaction that persists
// the op. The internal engine path has no preview, so this writes the equivalent row itself, in
// the SAME transaction as the op.
//
// WHAT THIS DOES PROVE: a `purge_ops` row that appeared any other way — an operator with the
// serving credential writing the state machine by hand — has no receipt and cannot advance to
// `finalizing`, so it cannot delete another event's forensic rows or rewrite its tombstone.
// That was the demonstrated bypass.
//
// WHAT THIS DOES NOT PROVE: it is not a second authentication factor. The receipt lives in the
// same database, and it is written here by the security role in the same transaction as the
// op. Someone holding the SECURITY credential can still purge; that is precisely what the
// privileged operations credential is for. The guard's job is to stop the authorisation from
// being MANUFACTURED out of thin air by a credential that should not be able to authorise
// anything, not to make the engine distrust itself.
//
// E6.1: this function is only reachable from a transaction on the security pool
// (`b2_purge.go` opens every purge transaction there). `umc_runtime` holds SELECT and nothing
// else on `purge_confirmations`, so the row this writes cannot be written by the serving
// credential at all — which is the property the guard now rests on.
func recordLegacyPurgeReceiptTx(ctx context.Context, tx *sql.Tx, eventID, actor, opID string, now int64) error {
	fingerprint, err := purgeStateFingerprint(ctx, tx, eventID)
	if err != nil {
		return fmt.Errorf("store: legacy purge receipt fingerprint: %w", err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("store: legacy purge receipt id: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO purge_confirmations(confirmation_id,event_id,actor,action,state_fingerprint,
		     issued_at,expires_at,consumed_at,consumed_by_op_id)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		"pc-legacy-"+hex.EncodeToString(b[:]), eventID, actor, "event_purge", fingerprint,
		now, now+PurgeConfirmationTTLSeconds, now, opID); err != nil {
		return fmt.Errorf("store: legacy purge receipt: %w", err)
	}
	return nil
}
