//go:build linux || windows || darwin

package store

// E1 — rev-7 TRAFFIC capacity, MEASURED with the ring semantics respected.
//
// The earlier version of this measurement was WRONG in two ways, and both made the
// traffic cost look smaller than it is:
//
//  1. It wrote an observation only every 4th 900 s bucket, while labelling the shape
//     "96 buckets/day". That under-sampled the bucket table by 4x.
//  2. It projected `traffic_observation_reports` (and its cascading child rows) as if
//     they grew for 30 days. They do NOT: the store keeps a bounded recent raw ring of
//     **64 reports per node** and CASCADE-deletes the child observations with them
//     (see `prune traffic raw ring` in b2_traffic.go). Only the BUCKET table grows with
//     time, capped per (node, inbound, bucket) by `trafficMaxEpochsPerBucket`.
//
// This version writes every bucket, drives the ring past its bound so the pruning is
// actually exercised, and projects each table according to its real growth law.
//
//	UM_E_CAPACITY=1

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// trafficRingReports is the per-node raw report ring bound enforced by the store.
const trafficRingReports = 64

func TestPostgresTrafficCapacityMeasurement(t *testing.T) {
	if os.Getenv("UM_E_CAPACITY") != "1" {
		t.Skip("UM_E_CAPACITY not set: rev-7 traffic capacity NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "7a000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "TrafficCapacity", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}

	// Shape: 150 nodes x 2 inbounds, ONE report per 900 s bucket for a full day = 96
	// reports per node. That is > 64, so the ring pruning runs.
	const nodes = 150
	const inbounds = 2
	const bucketsPerDay = 86400 / 900 // 96
	const days = 1
	const reportsPerNode = bucketsPerDay * days

	seedStart := now - 86400
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("7a%06d-2222-4222-8222-%012d", n, n)
		if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
			t.Fatalf("create node %d: %v", n, err)
		}
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for b := 0; b < reportsPerNode; b++ {
				at := seedStart + int64(b)*900
				reportID := fmt.Sprintf("7a%06d-3333-4333-8333-%012d", n, b)
				upBytes, downBytes := int64(12345678), int64(987654321)
				upRate, downRate := 1024.0, 4096.0
				observation := &TrafficObservationRecord{
					Source:       "monitor_readonly_export",
					SourceEpoch:  strings.Repeat("a", 32),
					Sequence:     int64(b),
					ObservedAt:   at,
					CollectedAt:  at,
					ReceivedAt:   at + 1,
					Availability: "ok",
					Freshness:    "fresh",
					// The store validates the closed observation vocabulary before the
					// constrained insert; these are the tokens the contract requires.
					CounterScope: "observation_epoch",
					Exactness:    "lower_bound",
					Inbounds:     make([]TrafficInboundRecord, 0, inbounds),
				}
				for i := 0; i < inbounds; i++ {
					observation.Inbounds = append(observation.Inbounds, TrafficInboundRecord{
						InboundTag:                      fmt.Sprintf("in-%d", i),
						Kind:                            []string{"reality", "hysteria2"}[i%2],
						ObservedAt:                      at,
						Availability:                    "ok",
						Quality:                         "lower_bound",
						UplinkObservedLowerBoundBytes:   &upBytes,
						DownlinkObservedLowerBoundBytes: &downBytes,
						UplinkObservedRateBps:           &upRate,
						DownlinkObservedRateBps:         &downRate,
						ActiveConnections:               7,
					})
				}
				payload, _ := json.Marshal(map[string]any{"v": 1, "type": "snapshot",
					"collected_at": at, "traffic_observation": true})
				if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
					NodeClass: NodeClassLinuxVPS, ReportID: reportID,
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: fmt.Sprintf("%064d", n*1000+b),
					Payload: payload, TrafficObservation: observation}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed node %d: %v", n, err)
		}
	}

	count := func(relation string) int64 {
		t.Helper()
		var n int64
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM `+relation).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", relation, err)
		}
		return n
	}
	size := func(relation string) int64 {
		t.Helper()
		var bytes int64
		if err := st.DBForTest().QueryRowContext(ctx, `
			SELECT pg_total_relation_size(c.oid)
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = $1 AND n.nspname = current_schema()`, relation).Scan(&bytes); err != nil {
			t.Fatalf("size %s: %v", relation, err)
		}
		return bytes
	}

	reports := count("traffic_observation_reports")
	buckets := count("traffic_observation_buckets")
	observations := count("traffic_observations")

	// ---- ASSERT the ring, instead of pretending the table grows forever -----------
	// Each node wrote 96 reports but the store keeps only the newest 64.
	if want := int64(nodes * trafficRingReports); reports != want {
		t.Fatalf("traffic_observation_reports = %d, want the ring bound %d "+
			"(nodes %d x %d); the ring pruning did not behave as modelled",
			reports, want, nodes, trafficRingReports)
	}
	// Buckets DO grow with time: one per (node, inbound, 900 s bucket).
	if want := int64(nodes * inbounds * bucketsPerDay * days); buckets != want {
		t.Fatalf("traffic_observation_buckets = %d, want %d (nodes x inbounds x buckets/day)",
			buckets, want)
	}
	// Observations cascade with their reports, so they are ring-bounded too.
	if observations > int64(nodes*trafficRingReports*inbounds) {
		t.Fatalf("traffic_observations = %d exceeds the ring bound %d",
			observations, nodes*trafficRingReports*inbounds)
	}

	bucketBytes := size("traffic_observation_buckets")
	reportBytes := size("traffic_observation_reports")
	bucketPerRow := float64(bucketBytes) / float64(buckets)
	reportPerRow := float64(reportBytes) / float64(reports)

	// ---- Project each table by its REAL growth law -------------------------------
	// buckets grow linearly with time; reports/observations are ring-bounded constants.
	monthBuckets := float64(nodes*inbounds*bucketsPerDay) * 30
	bucketGiB := monthBuckets * bucketPerRow / (1 << 30)
	// The ring is already at steady state after one day, so the month holds the SAME
	// number of report/observation rows — not 30x.
	reportGiB := float64(reports) * reportPerRow / (1 << 30)

	t.Logf("traffic shape: %d nodes x %d inbounds x %d buckets/day (1 day seeded)", nodes, inbounds, bucketsPerDay)
	t.Logf("  traffic_observation_buckets: rows=%d bytes=%d per_row=%.1f B  [GROWS with time]",
		buckets, bucketBytes, bucketPerRow)
	t.Logf("  traffic_observation_reports: rows=%d bytes=%d per_row=%.1f B  [RING, %d/node]",
		reports, reportBytes, reportPerRow, trafficRingReports)
	t.Logf("  traffic_observations:        rows=%d  [cascade-bounded by the report ring]", observations)
	t.Logf("  30-day projection: buckets=%.0f rows ≈ %.2f GiB; ring tables ≈ %.2f GiB; traffic total ≈ %.2f GiB",
		monthBuckets, bucketGiB, reportGiB, bucketGiB+reportGiB)

	// The bucket table must be the dominant traffic cost; if it is not, the model is wrong.
	if bucketGiB < reportGiB {
		t.Fatalf("traffic model is wrong: the ring-bounded report table (%.2f GiB) costs more "+
			"than the time-growing bucket table (%.2f GiB)", reportGiB, bucketGiB)
	}
	// Sanity on the published claim: traffic must stay a minor share of the snapshot cost.
	const snapshotCostAt120sGiB = 3.68 // measured by TestPostgresCapacityFullThirtyDays
	if total := bucketGiB + reportGiB; total > 0.25*snapshotCostAt120sGiB {
		t.Fatalf("traffic cost %.2f GiB is more than a quarter of the measured snapshot cost "+
			"(%.2f GiB); the 'traffic is not the bottleneck' claim no longer holds",
			total, snapshotCostAt120sGiB)
	}
	t.Logf("  VERDICT: traffic is NOT the capacity bottleneck (buckets dominate, and the "+
		"whole traffic side is < %.0f%% of the 120 s snapshot cost)",
		100*0.25)
}
