//go:build linux || windows || darwin

package store

// E4 — load and fault injection against the PostgreSQL Center.
//
// The questions this answers are the ones SQLite could not: does the bounded
// PostgreSQL pool actually remove the single-writer ingest bottleneck, do
// concurrent writers produce exactly-once durable ACKs at real concurrency, and
// what happens to latency when management queries compete with ingest.
//
// Opt-in: UM_E_LOAD=1.

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
)

type latencies struct {
	mu     sync.Mutex
	values []float64
}

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	l.values = append(l.values, float64(d.Microseconds())/1000.0)
	l.mu.Unlock()
}

func (l *latencies) stats() (p50, p95, p99 float64, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.values) == 0 {
		return 0, 0, 0, 0
	}
	sorted := append([]float64(nil), l.values...)
	sort.Float64s(sorted)
	at := func(q float64) float64 {
		idx := int(float64(len(sorted)-1) * q)
		return sorted[idx]
	}
	return at(0.50), at(0.95), at(0.99), len(sorted)
}

// TestPostgresConcurrentIngestExactlyOnce proves that N concurrent writers each
// committing distinct reports produce exactly one durable row per report, with
// no duplicate payloads and no lost ACKs, and reports the commit latency.
func TestPostgresConcurrentIngestExactlyOnce(t *testing.T) {
	if os.Getenv("UM_E_LOAD") != "1" {
		t.Skip("UM_E_LOAD not set: E4 concurrency gate NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "c0000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Load", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	const workers = 24
	const perWorker = 12
	nodeIDs := make([]string, workers)
	for i := 0; i < workers; i++ {
		nodeIDs[i] = fmt.Sprintf("c0000000-%04d-4000-8000-%012d", i+2, i)
		if err := st.CreateNode(ctx, Node{NodeID: nodeIDs[i], EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	var lat latencies
	var accepted, duplicates, failures atomic.Int64
	var wg sync.WaitGroup
	started := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			nodeID := nodeIDs[worker]
			for r := 0; r < perWorker; r++ {
				reportID := fmt.Sprintf("d0000000-%04d-4000-8000-%012d", worker, r)
				begin := time.Now()
				err := st.WithTx(ctx, func(tx *Tx) error {
					_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
						NodeClass: NodeClassLinuxVPS, ReportID: reportID,
						CollectedAt: now - int64(perWorker-r), ReceivedAt: now,
						BodySHA256: fmt.Sprintf("%064d", worker*100+r),
						Payload:    []byte(`{"v":1,"type":"snapshot","load":true}`)})
					return err
				})
				lat.add(time.Since(begin))
				if err != nil {
					failures.Add(1)
					continue
				}
				accepted.Add(1)
				// Replay the exact same report: it must be a duplicate, never a
				// second row.
				err = st.WithTx(ctx, func(tx *Tx) error {
					disp, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
						NodeClass: NodeClassLinuxVPS, ReportID: reportID,
						CollectedAt: now - int64(perWorker-r), ReceivedAt: now,
						BodySHA256: fmt.Sprintf("%064d", worker*100+r),
						Payload:    []byte(`{"v":1,"type":"snapshot","load":true}`)})
					if err == nil && disp == DispositionDuplicate {
						duplicates.Add(1)
					}
					return err
				})
				if err != nil {
					failures.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(started)
	p50, p95, p99, n := lat.stats()

	if failures.Load() > 0 {
		t.Fatalf("%d ingest failures under concurrency", failures.Load())
	}
	if got := accepted.Load(); got != workers*perWorker {
		t.Fatalf("accepted = %d, want %d", got, workers*perWorker)
	}
	if got := duplicates.Load(); got != workers*perWorker {
		t.Fatalf("duplicate replays = %d, want %d", got, workers*perWorker)
	}
	// Exactly-once: one row per (node, report), nothing duplicated.
	var rows int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE event_id = $1`, eventID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != workers*perWorker {
		t.Fatalf("stored rows = %d, want %d (exactly-once violated)", rows, workers*perWorker)
	}
	throughput := float64(accepted.Load()+duplicates.Load()) / elapsed.Seconds()
	t.Logf("concurrent ingest: workers=%d commits=%d+%d replays in %s (%.0f tx/s); commit p50=%.1fms p95=%.1fms p99=%.1fms n=%d; rows=%d",
		workers, accepted.Load(), duplicates.Load(), elapsed.Round(time.Millisecond),
		throughput, p50, p95, p99, n, rows)
}

// TestPostgresIngestUnderQueryPressure proves ingest latency stays bounded while
// monitoring queries run concurrently on the same bounded pool.
func TestPostgresIngestUnderQueryPressure(t *testing.T) {
	if os.Getenv("UM_E_LOAD") != "1" {
		t.Skip("UM_E_LOAD not set: E4 pressure gate NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "c0000000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID, "Pressure", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "c0000000-3333-4333-8333-000000000003"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// Seed some history so the queries do real work.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < 500; i++ {
			at := now - int64(i*60)
			if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass:   NodeClassLinuxVPS,
				ReportID:    fmt.Sprintf("e0000000-4444-4444-8444-%012d", i),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: fmt.Sprintf("%064d", i),
				Payload: []byte(`{"v":1,"type":"snapshot"}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	stop := make(chan struct{})
	var queryLat latencies
	var queries atomic.Int64
	var qwg sync.WaitGroup
	for w := 0; w < 6; w++ {
		qwg.Add(1)
		go func(worker int) {
			defer qwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				begin := time.Now()
				switch worker % 3 {
				case 0:
					_, _ = st.MonitoringMetricHistory(ctx, nil, eventID, nodeID, now-86400, now, 60, 600)
				case 1:
					_, _ = st.MonitoringLatestSnapshots(ctx, nil, eventID, 500)
				default:
					_, _ = st.ListMonitoringNodes(ctx, nil, eventID, 500)
				}
				queryLat.add(time.Since(begin))
				queries.Add(1)
				time.Sleep(5 * time.Millisecond)
			}
		}(w)
	}

	var ingestLat latencies
	var ingestCount atomic.Int64
	for i := 0; i < 200; i++ {
		at := now - int64(i)
		begin := time.Now()
		err := st.WithTx(ctx, func(tx *Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass:   NodeClassLinuxVPS,
				ReportID:    fmt.Sprintf("f0000000-5555-4555-8555-%012d", i),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: fmt.Sprintf("%064d", 100000+i),
				Payload: []byte(`{"v":1,"type":"snapshot","pressure":true}`)})
			return err
		})
		ingestLat.add(time.Since(begin))
		if err != nil {
			close(stop)
			qwg.Wait()
			t.Fatalf("ingest %d under pressure failed: %v", i, err)
		}
		ingestCount.Add(1)
	}
	close(stop)
	qwg.Wait()

	ip50, ip95, ip99, in := ingestLat.stats()
	qp50, qp95, qp99, qn := queryLat.stats()
	t.Logf("ingest under query pressure: ingest n=%d p50=%.1fms p95=%.1fms p99=%.1fms", in, ip50, ip95, ip99)
	t.Logf("                         queries n=%d p50=%.1fms p95=%.1fms p99=%.1fms", qn, qp50, qp95, qp99)
	health, err := st.PGHealth(ctx)
	if err == nil {
		t.Logf("pool: max=%d open=%d in_use=%d waits=%d; deadlocks=%d",
			health.PoolMax, health.PoolOpen, health.PoolInUse, health.PoolWaitCount, health.DeadlocksTotal)
	}
	// A commit must never be starved by read load on a properly bounded pool.
	if ip99 > 2000 {
		t.Fatalf("ingest p99 %.1fms under query pressure exceeds 2000ms", ip99)
	}
}

// TestPostgresAmbiguousCommitRecovery proves the idempotence protocol recovers
// when a commit outcome is unknown: the retry re-reads report_dedupe and reports
// duplicate instead of writing a second payload.
func TestPostgresAmbiguousCommitRecovery(t *testing.T) {
	if os.Getenv("UM_E_LOAD") != "1" {
		t.Skip("UM_E_LOAD not set: E4 ambiguity gate NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "c0000000-6666-4666-8666-000000000006"
	if _, err := st.CreateEvent(ctx, eventID, "Ambiguous", now-86400); err != nil {
		t.Fatal(err)
	}
	nodeID := "c0000000-7777-4777-8777-000000000007"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	attempt := protocol.Attempt{Gen: 1, BootID: "boot-ambiguous", Seq: 1, Fingerprint: "fp-amb"}
	apply := func(tx *Tx) (ReportDisposition, error) {
		return tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, ReportID: "a0000000-8888-4888-8888-000000000008",
			CollectedAt: now, ReceivedAt: now + 1, BodySHA256: "sha-ambiguous",
			Payload: []byte(`{"v":1,"type":"snapshot","ambiguous":true}`)})
	}
	// First commit succeeds.
	if _, _, err := st.ApplyIngest(ctx, nodeID, attempt, "fp-amb", nil, apply); err != nil {
		t.Fatalf("first commit: %v", err)
	}
	// Simulate "the ACK was lost and the client retries with a NEW seq/nonce" —
	// the frozen outcome is `duplicate`, never a second payload write.
	attempt2 := protocol.Attempt{Gen: 1, BootID: "boot-ambiguous", Seq: 2, Fingerprint: "fp-amb"}
	result, disposition, err := st.ApplyIngest(ctx, nodeID, attempt2, "fp-amb", nil, apply)
	if err != nil {
		t.Fatalf("retry after ambiguous commit: %v", err)
	}
	if disposition != DispositionDuplicate {
		t.Fatalf("retry disposition = %q, want duplicate", disposition)
	}
	if result.Outcome != protocol.Duplicate && result.Outcome != protocol.Accepted {
		t.Fatalf("retry outcome = %q", result.Outcome)
	}
	var rows int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1`, nodeID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("ambiguous-commit retry wrote %d payload rows, want 1", rows)
	}
	t.Logf("ambiguous commit recovery: retry classified %q, payload rows still %d", disposition, rows)
}

// TestPostgresDuplicateAfterDedupeExpiryStaysHealthy is the regression for the
// defect the implementation review found: when `report_dedupe` has expired but the
// `snapshots` row is still present, the insert hits the unique constraint. On
// PostgreSQL an aborted transaction would turn the frozen `duplicate` disposition
// into a 503, because the durable high-water commit happens later in the SAME
// transaction. The transaction must stay healthy and the ACK must still commit.
func TestPostgresDuplicateAfterDedupeExpiryStaysHealthy(t *testing.T) {
	if os.Getenv("UM_E_LOAD") != "1" {
		t.Skip("UM_E_LOAD not set: duplicate-after-expiry gate NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "cd000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "DedupeExpiry", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "cd000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	reportID := "cd000000-3333-4333-8333-000000000003"
	record := SnapshotRecord{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, ReportID: reportID,
		CollectedAt: now - 60, ReceivedAt: now, BodySHA256: "sha-dedupe-expiry",
		Payload: []byte(`{"v":1,"type":"snapshot"}`)}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, record)
		return err
	}); err != nil {
		t.Fatalf("first store: %v", err)
	}
	// Expire the dedupe row exactly as the 8-day retention pass would, leaving the
	// 30-day snapshot row in place.
	if _, err := st.DBForTest().ExecContext(ctx,
		`DELETE FROM report_dedupe WHERE node_id = $1 AND report_id = $2`, nodeID, reportID); err != nil {
		t.Fatalf("expire dedupe: %v", err)
	}
	// The replay must classify as duplicate AND the transaction must still accept
	// subsequent statements and commit.
	var disposition ReportDisposition
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		disposition, err = tx.StoreSnapshotTx(ctx, record)
		if err != nil {
			return err
		}
		// A statement AFTER the duplicate would fail on an aborted transaction.
		var one int
		if err := tx.tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("transaction did not survive the duplicate: %v", err)
	}
	if disposition != DispositionDuplicate {
		t.Fatalf("disposition = %q, want duplicate", disposition)
	}
	var rows int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1 AND report_id = $2`,
		nodeID, reportID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("payload rows = %d, want 1 (duplicate wrote a second row)", rows)
	}
	t.Log("duplicate-after-dedupe-expiry: transaction healthy, disposition duplicate, single row")
}
