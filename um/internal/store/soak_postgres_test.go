//go:build linux || windows || darwin

package store

// E4 — sustained soak against PostgreSQL.
//
// The short load tests prove correctness under concurrency; a soak proves the
// system does not DEGRADE: the pool does not leak connections, deadlocks do not
// accumulate, dead tuples stay bounded because autovacuum keeps up, latency does
// not trend upward, and committed data is never lost while retention concurrently
// prunes.
//
// Duration is explicit and recorded, so a short run is never reported as the
// contract's 1-hour/24-hour gate.
//
//	UM_E_SOAK=1                  enable
//	UM_E_SOAK_SECONDS=1800       duration (default 600)
//	UM_TEST_POSTGRES_DSN         required

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestPostgresSoak runs continuous ingest, monitoring reads and retention while
// sampling health, then asserts the system did not degrade.
func TestPostgresSoak(t *testing.T) {
	if os.Getenv("UM_E_SOAK") != "1" {
		t.Skip("UM_E_SOAK not set: E4 soak gate NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	duration := 10 * time.Minute
	if raw := os.Getenv("UM_E_SOAK_SECONDS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			duration = time.Duration(parsed) * time.Second
		}
	}
	st := OpenForTestOnly(t)
	ctx, cancel := context.WithTimeout(context.Background(), duration+2*time.Minute)
	defer cancel()
	now := time.Now().Unix()
	eventID := "50a00000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Soak", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	const nodes = 8
	nodeIDs := make([]string, nodes)
	for i := 0; i < nodes; i++ {
		nodeIDs[i] = fmt.Sprintf("50a00000-%04d-4000-8000-%012d", i+2, i)
		if err := st.CreateNode(ctx, Node{NodeID: nodeIDs[i], EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}

	var (
		wg        sync.WaitGroup
		committed atomic.Int64
		failed    atomic.Int64
		reads     atomic.Int64
		pruned    atomic.Int64
	)
	stop := make(chan struct{})
	deadline := time.Now().Add(duration)

	// Ingest writers: continuous, bounded by the deadline.
	for w := 0; w < nodes; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			seq := 0
			for time.Now().Before(deadline) {
				select {
				case <-stop:
					return
				case <-ctx.Done():
					return
				default:
				}
				seq++
				at := time.Now().Unix()
				reportID := fmt.Sprintf("50b00000-%04d-4000-8000-%012d", worker, seq)
				err := st.WithTx(ctx, func(tx *Tx) error {
					_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeIDs[worker],
						EventID: eventID, NodeClass: NodeClassLinuxVPS, ReportID: reportID,
						CollectedAt: at, ReceivedAt: at + 1,
						BodySHA256: fmt.Sprintf("%064d", worker*100000+seq),
						Payload:    []byte(`{"v":1,"type":"snapshot","soak":true}`)})
					return err
				})
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					failed.Add(1)
					continue
				}
				committed.Add(1)
				time.Sleep(20 * time.Millisecond)
			}
		}(w)
	}

	// Monitoring readers: continuous.
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for time.Now().Before(deadline) {
				select {
				case <-stop:
					return
				case <-ctx.Done():
					return
				default:
				}
				switch worker % 3 {
				case 0:
					_, _ = st.MonitoringMetricHistory(ctx, nil, eventID, nodeIDs[0],
						time.Now().Unix()-86400, time.Now().Unix(), 60, 600)
				case 1:
					_, _ = st.MonitoringLatestSnapshots(ctx, nil, eventID, 500)
				default:
					_, _ = st.ListMonitoringNodes(ctx, nil, eventID, 500)
				}
				reads.Add(1)
				time.Sleep(50 * time.Millisecond)
			}
		}(r)
	}

	// Retention: run periodically so pruning competes with ingest.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				result, err := st.RunRetentionB2PolicyB(ctx, time.Now().Unix())
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				total := int64(0)
				for _, n := range result {
					total += n
				}
				pruned.Add(total)
			}
		}
	}()

	// BASELINE the cumulative server counters. `pg_stat_database.deadlocks` is
	// cluster-wide and monotonic: reading it absolutely counts deadlocks caused by ANY
	// earlier test in the same cluster. That produced false soak failures (and a false
	// "production deadlock") when a separate test deliberately induced one to prove its
	// detector works. The gate must judge the DELTA across this run.
	baseline, err := st.PGHealth(ctx)
	if err != nil {
		t.Fatalf("baseline health: %v", err)
	}
	baselineDeadlocks := baseline.DeadlocksTotal
	baselineWaits := baseline.PoolWaitCount

	// Sample health every 10s and track the worst values.
	type sample = soakSample
	var (
		samplesMu sync.Mutex
		samples   []sample
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		start := time.Now()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				health, err := st.PGHealth(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				samplesMu.Lock()
				samples = append(samples, sample{
					at: time.Since(start), poolInUse: health.PoolInUse,
					waits:     health.PoolWaitCount - baselineWaits,
					deadlocks: health.DeadlocksTotal - baselineDeadlocks,
					deadTup:   health.DeadTuples, longestMS: health.LongestQueryMS,
				})
				samplesMu.Unlock()
			}
		}
	}()

	time.Sleep(duration)
	close(stop)
	wg.Wait()

	samplesMu.Lock()
	defer samplesMu.Unlock()
	if len(samples) == 0 {
		t.Fatal("no health samples were collected")
	}
	var maxInUse int
	var maxWaits, maxDeadlocks, maxDeadTup, maxLongest int64
	for _, s := range samples {
		if s.poolInUse > maxInUse {
			maxInUse = s.poolInUse
		}
		if s.waits > maxWaits {
			maxWaits = s.waits
		}
		if s.deadlocks > maxDeadlocks {
			maxDeadlocks = s.deadlocks
		}
		if s.deadTup > maxDeadTup {
			maxDeadTup = s.deadTup
		}
		if s.longestMS > maxLongest {
			maxLongest = s.longestMS
		}
	}
	// Latency trend: compare the first third against the last third of samples.
	firstMed, lastMed := medianLongest(samples[:len(samples)/3]), medianLongest(samples[len(samples)*2/3:])
	finalHealth, err := st.PGHealth(ctx)
	if err != nil {
		t.Fatalf("final health: %v", err)
	}
	t.Logf("SOAK %s: committed=%d failed=%d reads=%d pruned=%d rows; samples=%d",
		duration, committed.Load(), failed.Load(), reads.Load(), pruned.Load(), len(samples))
	t.Logf("         pool: max_in_use=%d/%d final_open=%d waits=%d deadlocks=%d",
		maxInUse, finalHealth.PoolMax, finalHealth.PoolOpen, maxWaits, maxDeadlocks)
	t.Logf("         dead tuples: max=%d final=%d; longest query: max=%dms trend (median) %.1fms -> %.1fms",
		maxDeadTup, finalHealth.DeadTuples, maxLongest, firstMed, lastMed)

	// Degradation gates.
	if failed.Load() > 0 {
		t.Fatalf("%d ingest failures during soak", failed.Load())
	}
	if committed.Load() == 0 {
		t.Fatal("no commits were made during the soak")
	}
	if finalHealth.PoolOpen > finalHealth.PoolMax {
		t.Fatalf("pool leaked connections: open=%d max=%d", finalHealth.PoolOpen, finalHealth.PoolMax)
	}
	// Delta only: deadlocks that occurred DURING this soak.
	soakDeadlocks := finalHealth.DeadlocksTotal - baselineDeadlocks
	if soakDeadlocks > 0 {
		t.Fatalf("%d deadlock(s) occurred during this soak (baseline %d, final %d)",
			soakDeadlocks, baselineDeadlocks, finalHealth.DeadlocksTotal)
	}
	if maxDeadlocks > 0 {
		t.Fatalf("%d deadlocks occurred during soak", maxDeadlocks)
	}
	// A bounded pool WILL occasionally have a waiter when concurrent demand briefly
	// exceeds the limit; that is sizing, not starvation. The defect this gate must
	// catch is PERSISTENT waiting, so the budget scales with run length instead of
	// demanding zero (which made a 2-core CI runner fail on 2 waits out of 34,819
	// commits).
	waitBudget := int64(duration / (10 * time.Second))
	if waitBudget < 5 {
		waitBudget = 5
	}
	if maxWaits > waitBudget {
		t.Fatalf("pool waiting is persistent: %d waiters over %s (budget %d); the pool is undersized",
			maxWaits, duration, waitBudget)
	}
	if maxLongest > 30_000 {
		t.Fatalf("longest query %dms exceeded 30s during soak", maxLongest)
	}
	// A monotonic blow-up would indicate a leak. The comparison uses the MEDIAN of each
	// third rather than the mean, because `longestMS` is the longest CURRENTLY-RUNNING
	// query at sample time (`pg_stat_activity`), so a single unlucky sample — a checkpoint,
	// an autovacuum, a scheduler hiccup — moves a 4-sample mean by tens of milliseconds.
	// With a mean and a 3x band this legitimately flaked CI at 7.5ms -> 73.5ms while the
	// pool, dead tuples, waits and deadlock counters were all healthy. A real leak raises
	// the FLOOR, which the median tracks; a single spike does not.
	if firstMed > 0 && lastMed > firstMed*3 {
		t.Fatalf("latency degraded %.1fms -> %.1fms (median of first/last third) during soak; "+
			"a genuine leak raises the floor, not one sample", firstMed, lastMed)
	}
	// Dead tuples must not run away: autovacuum has to keep up with the churn.
	if maxDeadTup > 500_000 {
		t.Fatalf("dead tuples reached %d; autovacuum is not keeping up", maxDeadTup)
	}
}

// soakSample is one periodic health observation.
type soakSample struct {
	at        time.Duration
	poolInUse int
	waits     int64
	deadlocks int64
	deadTup   int64
	longestMS int64
}

// medianLongest returns the median of the per-sample longest-query readings.
//
// The median is used for the degradation trend because the underlying metric is a
// point-in-time maximum (see the trend assertion); a mean over 4 samples is dominated by
// any single spike.
func medianLongest(samples []soakSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	values := make([]int64, 0, len(samples))
	for _, s := range samples {
		values = append(values, s.longestMS)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	mid := len(values) / 2
	if len(values)%2 == 1 {
		return float64(values[mid])
	}
	return float64(values[mid-1]+values[mid]) / 2
}
