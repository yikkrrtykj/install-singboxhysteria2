//go:build linux || windows || darwin

package store

// E2 — the POLICY-B ARCHIVE WINDOW, pinned precisely.
//
// docs/um/um-a/05 §1 gives four separate rules for policy B, and they are easy to
// conflate (this work got them wrong once and had to correct a test):
//
//  1. Active event: rolling 30 d by collected_at.
//  2. On archive at T: the remaining history is kept until T+30 d.
//     - "no row older than archive_time + 30 d survives"  -> nothing is kept past T+30 d
//     - "rows newer than the archive time do not exist"    -> the kept window ENDS at T
//  3. After T+30 d the event's data is deleted until the event is purged.
//  4. A node destroyed while its event is ACTIVE keeps its history under the
//     active event's rules — destroy does NOT shorten retention.
//
// Rule 2 is therefore: at archive time the surviving window is
// [T-30 d, T] (the active rolling window that still existed at T), frozen, and it
// lives until T+30 d. Rows collected BEFORE T-30 d were already expired at T and are
// pruned immediately; that is why archiving does not silently double storage.
//
// Rule 4 is the one most likely to be broken, because it is a negative requirement.

import (
	"context"
	"fmt"
	"testing"
)

func TestPolicyBArchiveWindowIsFrozenAtArchiveTime(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	eventID := "eb000000-1111-4111-8111-000000000001"
	nodeID := "eb000000-2222-4222-8222-000000000002"
	const day = int64(24 * 60 * 60)
	const archiveAt = int64(1_800_000_000)
	if _, err := st.CreateEvent(ctx, eventID, "Window", archiveAt-60*day); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: archiveAt - 60*day}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	// Four cohorts around the archive instant. Seed OLDEST FIRST: StoreSnapshotTx
	// applies only snapshots newer than the node's current latest.
	seed := func(label string, collectedAt int64, count int) int {
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for i := 0; i < count; i++ {
				at := collectedAt + int64(i)
				reportID := fmt.Sprintf("eb%06d-3333-4333-8333-%012d", collectedAt%1_000_000, i)
				if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID,
					EventID: eventID, NodeClass: NodeClassLinuxVPS, ReportID: reportID,
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-" + label,
					Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed %s: %v", label, err)
		}
		return count
	}
	// 45 d before archive: already OUTSIDE the rolling window at T -> must be pruned.
	seed("expired-at-archive", archiveAt-45*day, 20)
	// 20 d before archive: INSIDE the rolling window at T -> must SURVIVE.
	seed("inside-window", archiveAt-20*day, 20)
	// Exactly at the rolling-window edge (T-30 d): the boundary must survive, because
	// the deletion predicate is "< cutoff", not "<= cutoff".
	seed("boundary", archiveAt-30*day, 5)

	if err := st.ArchiveEvent(ctx, eventID, archiveAt); err != nil {
		t.Fatalf("archive: %v", err)
	}
	// Retention pass immediately at T: rule 2 prunes what was already expired at T.
	if _, err := st.RunRetentionB2PolicyB(ctx, archiveAt); err != nil {
		t.Fatalf("retention at T: %v", err)
	}
	countIn := func(from, to int64) int {
		var n int
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM snapshots WHERE event_id = `+ph(1)+
				` AND collected_at BETWEEN `+ph(2)+` AND `+ph(3),
			eventID, from, to).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	if got := countIn(archiveAt-46*day, archiveAt-40*day); got != 0 {
		t.Fatalf("rows that were ALREADY expired at archive time survived (%d): "+
			"archiving must not resurrect expired history", got)
	}
	if got := countIn(archiveAt-21*day, archiveAt-19*day); got == 0 {
		t.Fatal("rows inside the rolling window at archive time were pruned")
	}
	if got := countIn(archiveAt-30*day-2, archiveAt-30*day+10); got == 0 {
		t.Fatal("rows at the rolling-window boundary were pruned; the predicate must be < cutoff, not <= cutoff")
	}

	// Rule 2 (second half): the window survives until T+30 d, and rule 3 then deletes
	// everything at T+30 d.
	if _, err := st.RunRetentionB2PolicyB(ctx, archiveAt+29*day); err != nil {
		t.Fatalf("retention at T+29d: %v", err)
	}
	if got := countIn(archiveAt-40*day, archiveAt+day); got == 0 {
		t.Fatal("the archive window was deleted BEFORE T+30 d")
	}
	if _, err := st.RunRetentionB2PolicyB(ctx, archiveAt+31*day); err != nil {
		t.Fatalf("retention at T+31d: %v", err)
	}
	if got := countIn(archiveAt-40*day, archiveAt+day); got != 0 {
		t.Fatalf("rows survived PAST T+30 d (%d): after the tail the data is deleted until purge", got)
	}
}

// TestPolicyBNodeDestroyDoesNotShortenRetention pins rule 4, a NEGATIVE requirement
// that is easy to break by "tidying up" on node retirement.
func TestPolicyBNodeDestroyDoesNotShortenRetention(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_800_000_000)
	const day = int64(24 * 60 * 60)
	eventID := "eb000000-4444-4444-8444-000000000003"
	nodeID := "eb000000-5555-4555-8555-000000000004"
	if _, err := st.CreateEvent(ctx, eventID, "Destroy", now-40*day); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 40*day}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < 10; i++ {
			at := now - 5*day + int64(i)
			if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass:   NodeClassLinuxVPS,
				ReportID:    fmt.Sprintf("eb000000-6666-4666-8666-%012d", i),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: fmt.Sprintf("%064d", i),
				Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var before int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM snapshots WHERE event_id = `+ph(1), eventID).Scan(&before); err != nil {
		t.Fatalf("count before: %v", err)
	}
	// Retire the node (its EVENT stays active). Revocation is what sets retired_at.
	if err := st.RevokeNode(ctx, nodeID, now); err != nil {
		t.Fatalf("revoke/retire node: %v", err)
	}
	if _, err := st.RunRetentionB2PolicyB(ctx, now); err != nil {
		t.Fatalf("retention: %v", err)
	}
	var after int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM snapshots WHERE event_id = `+ph(1), eventID).Scan(&after); err != nil {
		t.Fatalf("count after: %v", err)
	}
	if after < before {
		t.Fatalf("retiring a node deleted its history under an ACTIVE event (%d -> %d): "+
			"policy B rule 4 says destroy must not shorten retention", before, after)
	}
}

// ph renders the engine's positional placeholder.
func ph(index int) string {
	if TestEngineFromEnv() == TestEnginePostgres {
		return "$" + string(rune('0'+index))
	}
	return "?"
}
