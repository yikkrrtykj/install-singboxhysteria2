//go:build linux || windows || darwin

package store

// E1 — rev-7 TRAFFIC capacity, MEASURED.
//
// The capacity model so far covered `snapshots` only. The rev-7 contract adds two
// tables whose cost was never measured:
//
//	traffic_observation_reports  one row per report that carried an export
//	traffic_observation_buckets  one row per (inbound, 900 s bucket)
//
// The bucket table is the one that grows with node count x inbound count x time, so
// it is the capacity risk. This measures its real per-row cost on PostgreSQL and
// projects the 30-day shape, so the traffic side of the budget is evidence rather
// than a guess.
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

	// Shape: 150 nodes, 2 inbounds each, one day of 900 s buckets.
	// That is 150 * 2 * 96 = 28,800 bucket rows/day; 30 days = 864,000 rows.
	const nodes = 150
	const inbounds = 2
	const bucketsPerDay = 86400 / 900 // 96
	const days = 1

	seedStart := now - 86400
	bucketRows := 0
	reportRows := 0
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("7a%06d-2222-4222-8222-%012d", n, n)
		if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 86400}); err != nil {
			t.Fatalf("create node %d: %v", n, err)
		}
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for b := 0; b < bucketsPerDay*days; b++ {
				at := seedStart + int64(b)*900
				reportID := fmt.Sprintf("7a%06d-3333-4333-8333-%012d", n, b)
				var observation *TrafficObservationRecord
				if b%4 == 0 { // every 15 min the report carries an export
					upBytes, downBytes := int64(12345678), int64(987654321)
					upRate, downRate := 1024.0, 4096.0
					observation = &TrafficObservationRecord{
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
				}
				payload, _ := json.Marshal(map[string]any{"v": 1, "type": "snapshot",
					"collected_at": at, "traffic_observation": observation != nil})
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

	// Count what actually landed.
	var reports, buckets int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM traffic_observation_reports`).Scan(&reports); err != nil {
		t.Fatalf("count reports: %v", err)
	}
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM traffic_observation_buckets`).Scan(&buckets); err != nil {
		t.Fatalf("count buckets: %v", err)
	}
	reportRows = int(reports)
	bucketRows = int(buckets)
	if bucketRows == 0 {
		t.Fatal("fixture error: no traffic bucket rows were written")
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
	bucketBytes := size("traffic_observation_buckets")
	reportBytes := size("traffic_observation_reports")

	bucketPerRow := float64(bucketBytes) / float64(bucketRows)
	reportPerRow := 0.0
	if reportRows > 0 {
		reportPerRow = float64(reportBytes) / float64(reportRows)
	}

	// 30-day projection at the same shape.
	monthBuckets := float64(bucketRows) * 30
	monthReports := float64(reportRows) * 30
	bucketGiB := monthBuckets * bucketPerRow / (1 << 30)
	reportGiB := monthReports * reportPerRow / (1 << 30)

	t.Logf("traffic shape: %d nodes x %d inbounds x %d buckets/day", nodes, inbounds, bucketsPerDay)
	t.Logf("  traffic_observation_buckets: rows=%d bytes=%d per_row=%.1f B",
		bucketRows, bucketBytes, bucketPerRow)
	t.Logf("  traffic_observation_reports: rows=%d bytes=%d per_row=%.1f B",
		reportRows, reportBytes, reportPerRow)
	t.Logf("  30-day projection: buckets=%.0f rows ≈ %.2f GiB; reports=%.0f rows ≈ %.2f GiB; total ≈ %.2f GiB",
		monthBuckets, bucketGiB, monthReports, reportGiB, bucketGiB+reportGiB)
	t.Logf("  NOTE: MEASURED SAMPLE (1 day) with an explicit 30-day projection, not a full-month PASS.")

	// Sanity: the bucket table must be the dominant traffic cost, as the model claims.
	if bucketGiB < reportGiB {
		t.Logf("  UNEXPECTED: reports cost more than buckets (%.2f vs %.2f GiB); revisit the model",
			reportGiB, bucketGiB)
	}
}
