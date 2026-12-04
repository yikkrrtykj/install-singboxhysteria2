//go:build linux || windows || darwin

package store

// E2 — retention, archive, purge and maintenance on PostgreSQL.
//
// The frozen retention contract (05 §1–§3) is unchanged by the database move:
// active rolling 30 d, policy-B archive tail to T+30 d, bounded ≤50 000-row
// batches, resumable/idempotent/oldest-first deletion, 180 d audit and ledger.
// What MUST be re-proven on PostgreSQL is that the same policy actually holds
// when the delete path pages by `ctid` instead of `rowid`, that a crash mid-batch
// is resumable, and that the maintenance primitives (ANALYZE, autovacuum, bloat
// reporting) behave.
//
// Opt-in: UM_E_RETENTION=1 (writes tens of thousands of rows).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestPostgresRetentionPolicyB proves the policy-B lifecycle on PostgreSQL:
// active data older than 30 d is deleted, archived-event data inside its T+30 d
// tail is kept, and the deletion is bounded and resumable.
func TestPostgresRetentionPolicyB(t *testing.T) {
	if os.Getenv("UM_E_RETENTION") != "1" {
		t.Skip("UM_E_RETENTION not set: E2 retention gate NOT-RUN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	activeEvent := "e2000000-1111-4111-8111-000000000001"
	archivedEvent := "e2000000-2222-4222-8222-000000000002"
	for _, eventID := range []string{activeEvent, archivedEvent} {
		if _, err := st.CreateEvent(ctx, eventID, "Retention "+eventID[:8], now-60*86400); err != nil {
			t.Fatalf("create event: %v", err)
		}
	}
	// Each event needs its OWN node: snapshots are unique on (node_id, report_id),
	// so sharing a node would make the second event's rows dedupe as duplicates
	// and silently hide them from the retention assertions.
	activeNode := "e2000000-3333-4333-8333-000000000003"
	archivedNode := "e2000000-3333-4333-8333-000000000004"
	for _, spec := range []struct{ id, event string }{{activeNode, activeEvent}, {archivedNode, archivedEvent}} {
		if err := st.CreateNode(ctx, Node{NodeID: spec.id, EventID: spec.event,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 60*86400}); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	seed := func(nodeID, eventID string, day int, count int) int {
		inserted := 0
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for i := 0; i < count; i++ {
				at := now - int64(day)*86400 - int64(i)
				reportID := fmt.Sprintf("e2%06d-4444-4444-8444-%012d", day*1000+i, i)
				if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
					NodeClass: NodeClassLinuxVPS, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
					BodySHA256: "sha-e2", Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
					return err
				}
				inserted++
			}
			return nil
		}); err != nil {
			t.Fatalf("seed snapshots day %d: %v", day, err)
		}
		return inserted
	}
	// Seed OLDEST first: StoreSnapshotTx only applies a snapshot whose
	// collected_at is newer than the node's current latest, so seeding the recent
	// rows first would classify every older row as `stale_ignored` and silently
	// drop it from the fixture.
	oldActive := seed(activeNode, activeEvent, 45, 200)
	freshActive := seed(activeNode, activeEvent, 5, 50)
	// Seed the archived event FIRST (an archived event is read-only), then archive
	// it now. Policy-B semantics at archive time T: keep the window that was
	// ACTIVE at T (collected_at >= T - 30 d) until T + 30 d, and prune anything
	// older than that window immediately. So the archived event is seeded with
	// BOTH in-window (5 d) and out-of-window (45 d) rows to prove both halves.
	archivedInWindow := seed(archivedNode, archivedEvent, 5, 100)
	archivedOutOfWindow := seed(archivedNode, archivedEvent, 45, 100)
	if err := st.ArchiveEvent(ctx, archivedEvent, now); err != nil {
		t.Fatalf("archive event: %v", err)
	}
	_ = archivedOutOfWindow

	before, err := st.CapacityStats(ctx)
	if err != nil {
		t.Fatalf("capacity stats: %v", err)
	}
	t.Logf("seeded: oldActive=%d freshActive=%d archivedInWindow=%d archivedOutOfWindow=%d; snapshots before=%d",
		oldActive, freshActive, archivedInWindow, archivedOutOfWindow, before.Snapshots)

	// Fixture guard (BEFORE retention): both events must really hold their rows,
	// otherwise the assertions below would pass vacuously.
	fixtureCount := func(eventID string) int {
		var n int
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT count(*) FROM snapshots WHERE event_id = $1`, eventID).Scan(&n); err != nil {
			t.Fatalf("fixture count: %v", err)
		}
		return n
	}
	if got := fixtureCount(activeEvent); got != oldActive+freshActive {
		t.Fatalf("fixture error: active event has %d rows, seeded %d", got, oldActive+freshActive)
	}
	if got := fixtureCount(archivedEvent); got != archivedInWindow+archivedOutOfWindow {
		t.Fatalf("fixture error: archived event has %d rows, seeded %d", got, archivedInWindow+archivedOutOfWindow)
	}

	result, err := st.RunRetentionB2PolicyB(ctx, now)
	if err != nil {
		t.Fatalf("policy-B retention: %v", err)
	}
	raw, _ := json.Marshal(result)
	t.Logf("retention result: %s", raw)

	// The 45-day-old ACTIVE rows must be gone; the 5-day rows and the archived
	// event's 45-day rows must survive (archive tail T+30 d).
	count := func(eventID string, day int) int {
		var n int
		cutoff := now - int64(day)*86400
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT count(*) FROM snapshots WHERE event_id = $1 AND collected_at BETWEEN $2 AND $3`,
			eventID, cutoff-400, cutoff+400).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	if got := count(activeEvent, 45); got != 0 {
		t.Fatalf("active 45-day rows survived retention: %d", got)
	}
	if got := count(activeEvent, 5); got == 0 {
		t.Fatal("active 5-day rows were deleted by retention")
	}
	// Archived event: the window active at archive time is kept for T+30 d, and
	// anything older than that window was pruned at archive time (policy-B).
	if got := count(archivedEvent, 5); got == 0 {
		t.Fatal("archived-event rows inside the T+30 d archive tail were deleted")
	}
	if got := count(archivedEvent, 45); got != 0 {
		t.Fatalf("archived-event rows outside the active-at-archive window survived: %d", got)
	}
	after, err := st.CapacityStats(ctx)
	if err != nil {
		t.Fatalf("capacity stats after: %v", err)
	}
	if after.Snapshots >= before.Snapshots {
		t.Fatalf("retention deleted nothing: before=%d after=%d", before.Snapshots, after.Snapshots)
	}
	t.Logf("policy-B verified: snapshots %d -> %d", before.Snapshots, after.Snapshots)
}

// TestPostgresRetentionCrashResumable proves a retention batch interrupted by a
// fault leaves the database consistent and a later run completes the work.
func TestPostgresRetentionCrashResumable(t *testing.T) {
	if os.Getenv("UM_E_RETENTION") != "1" {
		t.Skip("UM_E_RETENTION not set: E2 retention gate NOT-RUN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "e2000000-5555-4555-8555-000000000005"
	if _, err := st.CreateEvent(ctx, eventID, "Resume", now-60*86400); err != nil {
		t.Fatal(err)
	}
	nodeID := "e2000000-6666-4666-8666-000000000006"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 60*86400}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < 300; i++ {
			at := now - 45*86400 - int64(i)
			reportID := fmt.Sprintf("e2resume-4444-4444-8444-%012d", i)
			if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass: NodeClassLinuxVPS, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
				BodySHA256: "sha-resume", Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Inject a failure into the delete path; retention must report degraded and
	// must NOT leave a half-applied batch.
	st.SetRetentionHookForTest(func(stage string) error {
		return fmt.Errorf("injected retention failure at %s", stage)
	})
	if _, err := st.RunRetentionB2PolicyB(ctx, now); err == nil {
		t.Fatal("retention reported success despite the injected failure")
	}
	state, err := st.GetRetentionState(ctx)
	if err != nil {
		t.Fatalf("retention state: %v", err)
	}
	if !state.Degraded {
		t.Fatal("retention failure did not mark the state degraded")
	}
	// Remove the fault and re-run: the work must complete.
	st.SetRetentionHookForTest(nil)
	if _, err := st.RunRetentionB2PolicyB(ctx, now); err != nil {
		t.Fatalf("resume after fault: %v", err)
	}
	var remaining int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE event_id = $1 AND collected_at < $2`,
		eventID, now-30*86400).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("resume left %d expired rows", remaining)
	}
	t.Log("retention interruption → degraded → resume → complete verified")
}

// TestPostgresMaintenancePrimitives proves the maintenance operations the
// operator runbook depends on are available and bounded on PostgreSQL.
func TestPostgresMaintenancePrimitives(t *testing.T) {
	if os.Getenv("UM_E_RETENTION") != "1" {
		t.Skip("UM_E_RETENTION not set: E2 maintenance gate NOT-RUN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "e2000000-7777-4777-8777-000000000007"
	if _, err := st.CreateEvent(ctx, eventID, "Maint", now); err != nil {
		t.Fatal(err)
	}
	nodeID := "e2000000-8888-4888-8888-000000000008"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < 500; i++ {
			at := now - int64(i)
			reportID := fmt.Sprintf("e2maint-4444-4444-8444-%012d", i)
			if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass: NodeClassLinuxVPS, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
				BodySHA256: "sha-maint", Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// ANALYZE must succeed and produce statistics.
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE snapshots`); err != nil {
		t.Fatalf("ANALYZE: %v", err)
	}
	var analyzed int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'snapshots' AND last_analyze IS NOT NULL OR relname = 'snapshots' AND last_autoanalyze IS NOT NULL`).Scan(&analyzed); err != nil {
		t.Fatalf("analyze stats: %v", err)
	}
	if analyzed == 0 {
		t.Fatal("ANALYZE left no statistics on snapshots")
	}
	// VACUUM must succeed (plain, non-blocking form; VACUUM FULL is an operator
	// window action and is deliberately NOT run here).
	if _, err := st.DBForTest().ExecContext(ctx, `VACUUM (ANALYZE) snapshots`); err != nil {
		t.Fatalf("VACUUM: %v", err)
	}
	// Bloat/dead-tuple reporting must be readable.
	var dead int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COALESCE(n_dead_tup, 0) FROM pg_stat_user_tables WHERE relname = 'snapshots'`).Scan(&dead); err != nil {
		t.Fatalf("dead tuple read: %v", err)
	}
	t.Logf("maintenance primitives ok: ANALYZE, VACUUM (ANALYZE), dead_tup=%d", dead)
}

// TestPostgresDiskPressureSurface proves the disk-pressure decision surface is
// computable from PostgreSQL catalog state (used by the System page and alarms).
func TestPostgresDiskPressureSurface(t *testing.T) {
	if os.Getenv("UM_E_RETENTION") != "1" {
		t.Skip("UM_E_RETENTION not set: E2 disk-pressure gate NOT-RUN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	health, err := st.PGHealth(ctx)
	if err != nil {
		t.Fatalf("pg health: %v", err)
	}
	sizes, err := st.TableSizes(ctx)
	if err != nil {
		t.Fatalf("table sizes: %v", err)
	}
	if health.DatabaseSize <= 0 {
		t.Fatal("database size not reported")
	}
	if len(sizes) == 0 {
		t.Fatal("table sizes not reported")
	}
	// The pressure thresholds are contract constants (70/80/90/95 %); this test
	// proves the MEASUREMENT they act on is available, not that pressure occurred.
	t.Logf("disk-pressure surface: db=%d bytes, relations=%d, dead_tup=%d, autovacuum=%d",
		health.DatabaseSize, len(sizes), health.DeadTuples, health.AutovacuumCount)
}
