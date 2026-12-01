//go:build linux || windows || darwin

package store

// E4 — DURABLE ACK: once a mutation's ACK is produced, the data must still be there
// after the database is reopened.
//
// The crash-recovery test already proves committed rows survive an UNCLEAN PostgreSQL
// shutdown. What was not covered is the ordinary promise in isolation: "the ACK you
// received corresponds to durable state", independent of how the process stopped. A
// bug like a missing WAL flush, a deferred commit, or an ACK emitted before COMMIT
// would pass every in-process test and fail only here.
//
// The test therefore ACKs a mutation, CLOSES the handle (simulating the process
// ending right after the response), REOPENS the same database, and requires the data
// to be visible. It runs on both engines.

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestACKedMutationIsDurableAcrossReopen(t *testing.T) {
	// The key must be UNIQUE PER RUN, because the whole point is to reopen the same
	// database: a fixed key would collide with a previous run's data on SQLite (where
	// the key IS a file path) and fail on the second execution.
	key := "durable-ack-" + sanitizeTestName(t.Name()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	// ---- open, mutate, ACK, close -----------------------------------------
	first := OpenForTestAt(t, key)
	ctx := context.Background()
	now := int64(1_800_000_000)
	eventID := "ac000000-1111-4111-8111-000000000001"
	nodeID := "ac000000-2222-4222-8222-000000000002"
	if _, err := first.CreateEvent(ctx, eventID, "Durable", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := first.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	reportID := "ac000000-3333-4333-8333-000000000003"
	// The error being nil IS the ACK: the store commits before returning.
	if err := first.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, ReportID: reportID,
			CollectedAt: now, ReceivedAt: now + 1, BodySHA256: "sha-durable-ack",
			Payload: []byte(`{"v":1,"type":"snapshot","durable":true}`)})
		return err
	}); err != nil {
		t.Fatalf("storing the snapshot (the ACK) failed: %v", err)
	}
	// Also ACK a revocation, so a security fact is covered, not only payload data.
	if err := first.RevokeNode(ctx, nodeID, now+2); err != nil {
		t.Fatalf("revocation ACK failed: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// ---- reopen the SAME database ----------------------------------------
	second := OpenForTestAt(t, key)
	// NOTE: ReportSeen reads report_dedupe, which only the full ingest path writes;
	// this test drives StoreSnapshotTx directly, so the durable payload is asserted on
	// the snapshots table itself. (Getting this wrong is why the first version of this
	// test "failed" on both engines — a test bug, not a product defect.)
	var payloadLen int
	if err := second.DBForTest().QueryRowContext(ctx,
		`SELECT LENGTH(payload_json) FROM snapshots WHERE node_id = `+ph(1)+` AND report_id = `+ph(2),
		nodeID, reportID).Scan(&payloadLen); err != nil {
		t.Fatalf("the payload whose ACK was already returned is MISSING after reopen "+
			"(the acknowledgement was not backed by durable state): %v", err)
	}
	if payloadLen == 0 {
		t.Fatal("the reopened row has an empty payload")
	}
	var state string
	if err := second.DBForTest().QueryRowContext(ctx,
		`SELECT state FROM nodes WHERE node_id = `+ph(1), nodeID).Scan(&state); err != nil {
		t.Fatalf("read node: %v", err)
	}
	if state != "revoked" {
		t.Fatalf("the revocation whose ACK was returned did not survive reopen (state=%q): "+
			"a durable-ACK violation on a SECURITY fact", state)
	}
	// Exactly one row, not two: the durable write must also be idempotent.
	var rows int
	if err := second.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM snapshots WHERE node_id = `+ph(1)+` AND report_id = `+ph(2),
		nodeID, reportID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("after reopen there are %d rows for the ACKed report, want exactly 1", rows)
	}
}

// sanitizeTestName flattens a test name for use as a schema key.
func sanitizeTestName(name string) string {
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}
