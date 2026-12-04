//go:build linux || windows || darwin

package store

// E2.6 — BOUNDED SAFE RETRY ON THE PRODUCTION WRITE PATHS.
//
// The gate text requires that a transient `40001`/`40P01` is retried on the paths that
// actually serve nodes (`ApplyIngest`, `ApplyTransport`), that the replay re-decides
// authorization and protocol state, that an already-fsynced security fact is not appended
// twice, and that an ambiguous commit is resolved against authoritative state rather than
// retried blindly.
//
// These tests therefore drive the REAL public entry points — not a test-only helper — and
// inject the fault with a real PostgreSQL trigger that raises a real SQLSTATE from inside
// the real transaction. Nothing here asserts "the helper retries"; every assertion is about
// what a node would observe and what ended up in the database and the ledger.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
)

// sqlStateSerializationFailure is PostgreSQL's serialization_failure: transient, and the
// one SQLSTATE the retry engine must replay.
const sqlStateSerializationFailure = "40001"

// ingestFixture bundles the enrolment a retry test needs, so each test can express only
// the behaviour it is actually about.
type ingestFixture struct {
	store *Store
	ctx   context.Context
	now   int64
	id    EnrolledIdentity
}

func newIngestFixture(t *testing.T) ingestFixture {
	t.Helper()
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)
	return ingestFixture{store: st, ctx: ctx, now: now, id: id}
}

// snapshotApply returns the payload callback the Center uses for a snapshot report. It
// records how many times it ran, which is how the tests prove a replay happened.
func (f ingestFixture) snapshotApply(reportID string, runs *int) func(*Tx) (ReportDisposition, error) {
	return func(tx *Tx) (ReportDisposition, error) {
		*runs++
		status, err := tx.CheckOrInsertNonce(f.ctx, f.id.NodeID, "nonce-"+reportID, "nfp-"+reportID, f.now)
		if err != nil {
			return "", err
		}
		if status == NonceReuse {
			return "", errors.New("nonce reuse")
		}
		reportStatus, err := tx.CheckOrInsertReport(f.ctx, f.id.NodeID, reportID, "sha-"+reportID, f.now)
		if err != nil {
			return "", err
		}
		if reportStatus == ReportDuplicate {
			return DispositionDuplicate, nil
		}
		return tx.StoreSnapshotTx(f.ctx, SnapshotRecord{
			NodeID: f.id.NodeID, EventID: f.id.EventID, NodeClass: f.id.NodeClass,
			ReportID: reportID, CollectedAt: f.now - 10, ReceivedAt: f.now,
			BodySHA256: "sha-" + reportID,
			Payload:    []byte(`{"v":1,"type":"snapshot","report_id":"` + reportID + `"}`),
		})
	}
}

// TestIngestRetriesTransientSerializationFailure is the gate's positive half on the real
// production entry point: a report whose first attempt hits a real 40001 from PostgreSQL
// must still be accepted, and must be stored exactly once.
func TestIngestRetriesTransientSerializationFailure(t *testing.T) {
	f := newIngestFixture(t)
	installOneShotFailure(t, f.store, "snapshots", sqlStateSerializationFailure)

	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("a", 32), Seq: 1, Fingerprint: "fp-retry"}
	res, disp, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-retry",
		func(*Tx) error { return nil }, f.snapshotApply("report-retry", &runs))
	if err != nil {
		t.Fatalf("a transient 40001 on the production ingest path was not recovered: %v", err)
	}
	if res.Outcome != protocol.Accepted || disp != DispositionAccepted {
		t.Fatalf("ingest outcome = %+v/%q, want accepted", res.Outcome, disp)
	}
	if runs != 2 {
		t.Fatalf("the payload callback ran %d time(s); a replay must re-execute it once more", runs)
	}
	var stored int
	if err := f.store.DBForTest().QueryRowContext(f.ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1 AND report_id = 'report-retry'`,
		f.id.NodeID).Scan(&stored); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	if stored != 1 {
		t.Fatalf("the report was stored %d time(s); a retried transaction must leave exactly one row", stored)
	}
	t.Logf("real 40001 recovered on ApplyIngest: callback ran %d time(s), one row stored", runs)
}

// TestIngestRetryReevaluatesAuthorization is the gate's decisive half: the replay must
// re-decide authorization and identity on the new transaction, not inherit the verdict of
// the aborted one.
//
// The precheck callback is where the Center performs `authzKeyTx` (node/key/rotation
// authorization) and reads the configuration used to validate the payload. Counting its
// invocations proves the decision is re-made per attempt rather than cached.
func TestIngestRetryReevaluatesAuthorization(t *testing.T) {
	f := newIngestFixture(t)
	installOneShotFailure(t, f.store, "snapshots", sqlStateDeadlock)

	prechecks := 0
	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("b", 32), Seq: 1, Fingerprint: "fp-authz"}
	_, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-authz",
		func(tx *Tx) error {
			prechecks++
			key, kerr := tx.KeyTx(f.ctx, f.id.NodeID, f.id.KeyID)
			if kerr != nil {
				return kerr
			}
			if key.State != KeyActive {
				return fmt.Errorf("key state = %s, want active", key.State)
			}
			return nil
		}, f.snapshotApply("report-authz", &runs))
	if err != nil {
		t.Fatalf("ingest with a transient 40P01 failed: %v", err)
	}
	if prechecks != 2 {
		t.Fatalf("authorization ran %d time(s); a replay must re-decide authorization on the "+
			"new transaction (contract 13 §7.3), not reuse the aborted attempt's verdict", prechecks)
	}
	if runs != 2 {
		t.Fatalf("payload callback ran %d time(s), want 2", runs)
	}
	t.Logf("authorization re-decided per attempt: %d prechecks for %d payload runs", prechecks, runs)
}

// TestIngestRetryDoesNotDuplicateLedgerFact is the constraint that makes retrying a
// security mutation dangerous, and the test that proves it is now safe.
//
// The scenario is the worst one: the independent ledger fsyncs the fact, and THEN the
// transaction fails on the payload insert. A naive retry would append the same security
// fact a second time, forking the authority. The operation identity carried through the
// replay is what prevents it.
func TestIngestRetryDoesNotDuplicateLedgerFact(t *testing.T) {
	f := newIngestFixture(t)

	ledgerPath := filepath.Join(t.TempDir(), "security-ledger.jsonl")
	lg, err := ledger.Open(ledgerPath)
	if err != nil {
		t.Fatalf("open independent ledger: %v", err)
	}
	f.store.SetLedgerAppender(lg)
	t.Cleanup(func() { f.store.SetLedgerAppender(nil) })

	// First commit at generation 1 establishes the high-water the gap is measured from.
	runs := 0
	first := protocol.Attempt{Gen: 1, BootID: strings.Repeat("c", 32), Seq: 1, Fingerprint: "fp-gap-1"}
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, first, "fp-gap-1",
		func(*Tx) error { return nil }, f.snapshotApply("report-gap-1", &runs)); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}

	// A jump from generation 1 to 3 is an audit gap, which appends a ledger fact inside
	// the ingest transaction. Failing the payload insert afterwards puts the ledger write
	// ahead of a rolled-back transaction — exactly the case that must not double-append.
	//
	// The replay is then made HARDER on purpose: between the failed attempt and the retry
	// another security fact is appended, moving the chain head. That is what separates a
	// real fix from the old head-equality check — after the head moves, only the operation
	// identity can still recognise the replayed fact.
	installOneShotFailure(t, f.store, "snapshots", sqlStateSerializationFailure)
	second := protocol.Attempt{Gen: 3, BootID: strings.Repeat("c", 32), Seq: 1, Fingerprint: "fp-gap-3"}
	gapRuns := 0
	prechecks := 0
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, second, "fp-gap-3",
		func(*Tx) error {
			prechecks++
			if prechecks == 2 {
				// A different, unrelated security fact lands between the aborted attempt
				// and its replay, so the ledger head is no longer our fact.
				if err := lg.AppendFact(f.now+1, "config_update", "noise-node", strings.Repeat("a", 64)); err != nil {
					return err
				}
			}
			return nil
		}, f.snapshotApply("report-gap-3", &gapRuns)); err != nil {
		t.Fatalf("gap ingest with a transient 40001 failed: %v", err)
	}
	if gapRuns != 2 || prechecks != 2 {
		t.Fatalf("gap payload/precheck ran %d/%d time(s), want 2/2 (the replay)", gapRuns, prechecks)
	}
	if err := lg.Verify(); err != nil {
		t.Fatalf("ledger chain does not verify after the replay: %v", err)
	}
	gapFacts := 0
	noiseFacts := 0
	for _, line := range readLedgerLines(t, ledgerPath) {
		if strings.Contains(line, `"boot_generation_gap"`) {
			gapFacts++
		}
		if strings.Contains(line, `"noise-node"`) {
			noiseFacts++
		}
	}
	if noiseFacts != 1 {
		t.Fatalf("the interleaved fact was appended %d time(s), want 1; the test's own "+
			"premise (that the head moved) is not established", noiseFacts)
	}
	if gapFacts != 1 {
		t.Fatalf("ledger holds %d boot_generation_gap fact(s), want exactly 1. More than one "+
			"means the replay appended an already-durable security fact after the chain head "+
			"had moved past it", gapFacts)
	}
	t.Logf("replayed transaction appended no duplicate fact: %d gap fact(s), %d interleaved fact(s), "+
		"chain verifies", gapFacts, noiseFacts)
}

// TestIngestRetryAbandonedOnCancellation proves a retry never outlives the request. A
// cancelled or expired context means the caller has given up; replaying would extend work
// nobody is waiting for and, for an ingest, could commit a write whose ACK was already
// abandoned.
func TestIngestRetryAbandonedOnCancellation(t *testing.T) {
	f := newIngestFixture(t)
	// A PERMANENT 40001: every attempt fails, so only the context can stop the loop.
	installPermanentFailure(t, f.store, "snapshots", sqlStateSerializationFailure)

	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	prechecks := 0
	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("d", 32), Seq: 1, Fingerprint: "fp-cancel"}
	_, _, err := f.store.ApplyIngest(ctx, f.id.NodeID, attempt, "fp-cancel",
		func(*Tx) error {
			prechecks++
			cancel() // the caller gives up while the first attempt is in flight
			return nil
		}, f.snapshotApply("report-cancel", &runs))
	if err == nil {
		t.Fatal("an ingest abandoned by cancellation reported success")
	}
	if prechecks != 1 {
		t.Fatalf("authorization ran %d time(s) after cancellation; a retry must not extend "+
			"a request the caller already abandoned", prechecks)
	}
	if !strings.Contains(err.Error(), "abandoned") && !errors.Is(err, context.Canceled) {
		t.Fatalf("the failure does not identify cancellation as the cause: %v", err)
	}
	t.Logf("cancellation stopped the retry loop after %d attempt(s): %v", prechecks, err)
}

// TestApplyTransportRetriesTransientDeadlock covers the other production path. It is a
// separate entry point with its own transaction, so it needs its own proof.
func TestApplyTransportRetriesTransientDeadlock(t *testing.T) {
	f := newIngestFixture(t)
	// seq_dedupe is written by ApplyTransport on an accepted attempt, before the payload.
	installOneShotFailure(t, f.store, "seq_dedupe", sqlStateDeadlock)

	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("e", 32), Seq: 1, Fingerprint: "fp-transport"}
	res, err := f.store.ApplyTransport(f.ctx, f.id.NodeID, attempt, "fp-transport",
		func(*Tx) error { runs++; return nil })
	if err != nil {
		t.Fatalf("a transient 40P01 on ApplyTransport was not recovered: %v", err)
	}
	if res.Outcome != protocol.Accepted {
		t.Fatalf("transport outcome = %s, want accepted", res.Outcome)
	}
	// The injected 40P01 fires on seq_dedupe, which ApplyTransport writes BEFORE the
	// payload, so the aborted attempt never reached the callback: a single payload run is
	// the correct count, and the fact that the call returned success at all is the proof
	// the attempt was replayed.
	if runs != 1 {
		t.Fatalf("the transport payload ran %d time(s), want 1 (the aborted attempt failed "+
			"before reaching it)", runs)
	}
	var seqRows int
	if err := f.store.DBForTest().QueryRowContext(f.ctx,
		`SELECT count(*) FROM seq_dedupe WHERE node_id = $1`, f.id.NodeID).Scan(&seqRows); err != nil {
		t.Fatalf("count seq_dedupe: %v", err)
	}
	if seqRows != 1 {
		t.Fatalf("seq_dedupe holds %d row(s), want exactly 1 after a replayed attempt", seqRows)
	}
	boot, err := f.store.GetBoot(f.ctx, f.id.NodeID)
	if err != nil {
		t.Fatalf("read boot after retry: %v", err)
	}
	if boot.LastSeq != 1 || boot.LastFingerprint != "fp-transport" {
		t.Fatalf("high-water after retry = %+v, want seq 1 / fp-transport", boot)
	}
	t.Logf("real 40P01 recovered on ApplyTransport: payload ran %d time(s)", runs)
}

// TestAmbiguousCommitIsResolvedNotRetriedBlindly covers the case the gate names
// explicitly. A commit that dies with the connection may or may not have landed; the
// engine must consult authoritative state instead of guessing.
//
// This is a unit test of the engine's decision, deliberately: a real mid-commit connection
// kill is not reproducible from inside the process, and pretending otherwise would be the
// kind of unverifiable claim this gate exists to prevent. The behaviour it drives —
// `landedWrite` — is exercised against the real database by the retry tests above.
func TestAmbiguousCommitIsResolvedNotRetriedBlindly(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	op := newTxOperation()

	t.Run("landed", func(t *testing.T) {
		attempts := 0
		err := st.runBoundedWrite(ctx, op, func(context.Context, txOperation) error {
			attempts++
			return fmt.Errorf("store: commit: %w", markAmbiguousCommit(errors.New("driver: bad connection")))
		}, func(context.Context) (bool, error) { return true, nil })
		if err != nil {
			t.Fatalf("a committed-but-unacknowledged write was reported as a failure: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("attempted %d time(s); a landed operation must not be replayed", attempts)
		}
	})

	t.Run("not landed", func(t *testing.T) {
		attempts := 0
		err := st.runBoundedWrite(ctx, op, func(context.Context, txOperation) error {
			attempts++
			if attempts == 1 {
				return fmt.Errorf("store: commit: %w", markAmbiguousCommit(errors.New("unexpected EOF")))
			}
			return nil
		}, func(context.Context) (bool, error) { return false, nil })
		if err != nil {
			t.Fatalf("an operation that provably did not land was not replayed: %v", err)
		}
		if attempts != 2 {
			t.Fatalf("attempted %d time(s), want 2", attempts)
		}
	})

	t.Run("unverifiable is fatal", func(t *testing.T) {
		attempts := 0
		err := st.runBoundedWrite(ctx, op, func(context.Context, txOperation) error {
			attempts++
			return fmt.Errorf("store: commit: %w", markAmbiguousCommit(errors.New("broken pipe")))
		}, func(context.Context) (bool, error) { return false, errors.New("witness unavailable") })
		if err == nil {
			t.Fatal("an unresolvable ambiguous commit was reported as success")
		}
		if attempts != 1 {
			t.Fatalf("attempted %d time(s); an unverifiable commit must not be replayed", attempts)
		}
		if !strings.Contains(err.Error(), "outcome unknown") {
			t.Fatalf("the failure does not name the ambiguity, so an operator cannot tell it "+
				"from a definite rollback: %v", err)
		}
	})
}

// TestAmbiguousCommitClassification pins the line between "definitely rolled back" and
// "unknown". Getting this wrong in either direction is a real defect: treating a definite
// rollback as ambiguous leaves a resolvable write to fail, and treating a lost connection
// as definite can acknowledge a write that never committed.
func TestAmbiguousCommitClassification(t *testing.T) {
	cases := []struct {
		message   string
		ambiguous bool
	}{
		{"driver: bad connection", true},
		{"unexpected EOF", true},
		{"write tcp: broken pipe", true},
		{"read: connection reset by peer", true},
		{"pq: could not serialize access due to concurrent update (SQLSTATE 40001)", false},
		{"pq: deadlock detected (SQLSTATE 40P01)", false},
		{"canceling statement due to statement timeout (SQLSTATE 57014)", false},
		{"violates foreign key constraint (SQLSTATE 23503)", false},
	}
	for _, tc := range cases {
		err := markAmbiguousCommit(errors.New(tc.message))
		var ambiguous *ambiguousCommitError
		if got := errors.As(err, &ambiguous); got != tc.ambiguous {
			t.Errorf("markAmbiguousCommit(%q) ambiguous = %v, want %v", tc.message, got, tc.ambiguous)
		}
	}
}

// countLedgerLines returns the number of records in the ledger file.
func countLedgerLines(t *testing.T, path string) int {
	t.Helper()
	return len(readLedgerLines(t, path))
}

func readLedgerLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// installPermanentFailure makes EVERY insert into `table` raise `sqlState`.
func installPermanentFailure(t *testing.T, st *Store, table, sqlState string) {
	t.Helper()
	ctx := context.Background()
	_, _ = st.DBForTest().ExecContext(ctx, `DROP TRIGGER IF EXISTS always_fail ON `+table)
	fn := `CREATE OR REPLACE FUNCTION always_fail_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'injected permanent failure' USING ERRCODE = '` + sqlState + `';
END $$;`
	if _, err := st.DBForTest().ExecContext(ctx, fn); err != nil {
		t.Fatalf("create permanent fault function: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx,
		`CREATE TRIGGER always_fail BEFORE INSERT ON `+table+
			` FOR EACH ROW EXECUTE FUNCTION always_fail_fn()`); err != nil {
		t.Fatalf("create permanent fault trigger: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = st.DBForTest().ExecContext(cleanupCtx, `DROP TRIGGER IF EXISTS always_fail ON `+table)
		_, _ = st.DBForTest().ExecContext(cleanupCtx, `DROP FUNCTION IF EXISTS always_fail_fn()`)
	})
}
