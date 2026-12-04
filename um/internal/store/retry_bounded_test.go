//go:build linux || windows || darwin

package store

// E2.6 — BOUNDED RETRY ON 40001/40P01 MUST NOT BYPASS THE HIGH-WATER CHECK.
//
// Contract gate text: "`40001`/`40P01` bounded retry does **not** bypass high-water; a
// forced serialization failure replays full validation".
//
// Before this test the store had NO retry at all: a deadlock or serialization failure
// surfaced straight to the caller. The gate therefore could not be satisfied by accident —
// two things had to be true, and both are asserted here:
//
//  1. a transient 40001/40P01 is retried, and a bounded number of times (a permanent
//     failure must NOT loop forever);
//  2. the retry re-executes the WHOLE transaction body, so the high-water validation runs
//     again on the fresh transaction rather than being skipped because "we already checked
//     it" in the aborted attempt.
//
// Fault injection is a one-shot trigger that raises the chosen SQLSTATE exactly once, then
// stops firing — the same mechanism used elsewhere in this package to prove fault paths
// without touching production code.

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// installOneShotFailure makes the FIRST INSERT into `table` raise `sqlState`, then stop.
//
// A sequence is used as the one-shot counter because `nextval()` is NOT transactional: it
// advances even when the surrounding transaction aborts. A flag stored with `set_config`
// or in a table would be rolled back together with the failed transaction, so every retry
// would fail forever — which would look like "retry does not work" rather than "the fault
// injector is broken".
func installOneShotFailure(t *testing.T, st *Store, table, sqlState string) {
	t.Helper()
	ctx := context.Background()
	_, _ = st.DBForTest().ExecContext(ctx, `DROP TRIGGER IF EXISTS one_shot_fail ON `+table)
	_, _ = st.DBForTest().ExecContext(ctx, `DROP SEQUENCE IF EXISTS one_shot_fail_seq`)
	if _, err := st.DBForTest().ExecContext(ctx,
		`CREATE SEQUENCE one_shot_fail_seq START WITH 1`); err != nil {
		t.Fatalf("create fault sequence: %v", err)
	}
	fn := `CREATE OR REPLACE FUNCTION one_shot_fail_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF nextval('one_shot_fail_seq') = 1 THEN
    RAISE EXCEPTION 'injected transient failure' USING ERRCODE = '` + sqlState + `';
  END IF;
  RETURN NEW;
END $$;`
	if _, err := st.DBForTest().ExecContext(ctx, fn); err != nil {
		t.Fatalf("create fault function: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx,
		`CREATE TRIGGER one_shot_fail BEFORE INSERT ON `+table+
			` FOR EACH ROW EXECUTE FUNCTION one_shot_fail_fn()`); err != nil {
		t.Fatalf("create fault trigger: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = st.DBForTest().ExecContext(cleanupCtx, `DROP TRIGGER IF EXISTS one_shot_fail ON `+table)
		_, _ = st.DBForTest().ExecContext(cleanupCtx, `DROP FUNCTION IF EXISTS one_shot_fail_fn()`)
		_, _ = st.DBForTest().ExecContext(cleanupCtx, `DROP SEQUENCE IF EXISTS one_shot_fail_seq`)
	})
}

// TestBoundedRetryRecoversFromTransientSerializationFailure is E2.6's positive half.
func TestBoundedRetryRecoversFromTransientSerializationFailure(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("SQLSTATE 40001 is a PostgreSQL property")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := nowUnix()

	eventID := "6a000000-1111-4111-8111-000000000001"
	nodeID := "6a000000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID, "retry", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: "linux_vps", State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	installOneShotFailure(t, st, "snapshots", "40001")

	attempts := 0
	err := st.WithTx(ctx, func(tx *Tx) error {
		attempts++
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{
			NodeID: nodeID, EventID: eventID,
			NodeClass: "linux_vps", ReportID: "6a000000-3333-4333-8333-000000000003",
			CollectedAt: now, ReceivedAt: now + 1, BodySHA256: strings.Repeat("a", 64),
			Payload: []byte(`{"v":1,"type":"snapshot"}`)})
		return err
	})
	if err != nil {
		t.Fatalf("a transient 40001 was NOT retried; the transaction failed: %v", err)
	}
	if attempts < 2 {
		t.Fatalf("the body ran %d time(s); a 40001 must cause a replay", attempts)
	}
	t.Logf("transient 40001 retried: body executed %d time(s) and committed", attempts)
}

// TestBoundedRetryReplaysHighWaterValidation is E2.6's decisive half.
//
// The body counts its own executions; the assertion is that the HIGH-WATER validation runs
// on every attempt. If the retry resumed mid-body (or skipped validation because the first
// attempt had "already" checked it), the second attempt would not increment this counter.
func TestBoundedRetryReplaysHighWaterValidation(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("SQLSTATE 40P01 is a PostgreSQL property")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := nowUnix()

	eventID := "6b000000-1111-4111-8111-000000000001"
	nodeID := "6b000000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID, "retry-hw", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: "linux_vps", State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	installOneShotFailure(t, st, "snapshots", "40P01")

	highWaterChecks := 0
	err := st.WithTx(ctx, func(tx *Tx) error {
		// This is the "full validation" the gate requires on every attempt. The high-water
		// comparison lives INSIDE StoreSnapshotTx, so counting its invocations counts the
		// high-water validation: if the retry resumed mid-body or skipped validation, this
		// counter would not advance on the second attempt.
		highWaterChecks++
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{
			NodeID: nodeID, EventID: eventID,
			NodeClass: "linux_vps", ReportID: "6b000000-3333-4333-8333-000000000003",
			CollectedAt: now, ReceivedAt: now + 1, BodySHA256: strings.Repeat("b", 64),
			Payload: []byte(`{"v":1,"type":"snapshot"}`)})
		return err
	})
	if err != nil {
		t.Fatalf("a transient 40P01 was NOT retried: %v", err)
	}
	if highWaterChecks < 2 {
		t.Fatalf("the high-water validation ran %d time(s); a retried transaction must "+
			"REPLAY the full validation, never bypass it (contract gate E2.6)", highWaterChecks)
	}
	t.Logf("high-water validation replayed %d times across the retry", highWaterChecks)
}

// TestRetryIsBounded proves the retry cannot loop forever.
func TestRetryIsBounded(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("SQLSTATE 40001 is a PostgreSQL property")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := nowUnix()

	eventID := "6c000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "retry-bound", now); err != nil {
		t.Fatalf("create event: %v", err)
	}

	// A PERMANENT 40001: the body always fails, so the bounded loop must give up.
	attempts := 0
	err := st.WithTx(ctx, func(tx *Tx) error {
		attempts++
		return errors.New("injected permanent 40001 serialization_failure")
	})
	if err == nil {
		t.Fatal("a permanently failing transaction reported success")
	}
	if attempts != contractTransactionAttempts {
		t.Fatalf("the body ran %d time(s); the retry must be bounded at %d",
			attempts, contractTransactionAttempts)
	}
	if !strings.Contains(err.Error(), "bounded retry") {
		t.Fatalf("the final error does not name the bounded retry, so an operator cannot "+
			"tell a transient retry storm from a real failure: %v", err)
	}
	t.Logf("bounded retry stopped after %d attempts", attempts)
}

// isNoRows mirrors errors.Is(err, sql.ErrNoRows) without importing database/sql here.
func isNoRows(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no rows")
}
