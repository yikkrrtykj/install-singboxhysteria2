package store

// Reproducible SQLite capacity & index-overhead measurement for rev-7 traffic
// storage (L3 closure). Opt-in via UM_LT_CAPACITY=1 because it populates
// tens of thousands of synthetic rows.
//
// Measures actual SQLite `dbstat` bytes for BOTH table B-trees AND all
// secondary/unique indexes, explicitly separating:
//   1. New rev-7 traffic tables (table pages vs index pages vs total), under
//      both stable source_epoch and high-frequency monitor restart / epoch-churn;
//   2. Existing B1-C data (snapshots base projection, metrics, events, core);
//   3. Full SQLite database file + WAL + SHM (pre/post WAL checkpoint);
//   4. Policy-B active + archive overlap (2x active basis).
//
// IMPORTANT: Keeping traffic tables inside the active planning basis is NOT a whole-Center
// capacity acceptance PASS. Full production capacity and backup/restore
// acceptance remains UM-E.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUMTLTrafficCapacityMeasurement(t *testing.T) {
	if os.Getenv("UM_LT_CAPACITY") != "1" {
		t.Skip("set UM_LT_CAPACITY=1 to run the opt-in SQLite capacity measurement")
	}
	ctx := context.Background()
	base := time.Now().Unix() - 86400
	const (
		nodes       = 150
		reportsEach = 96 // 48 minutes at 30 s worst-case cadence (4x 900 s buckets)
	)
	baseSnapshotPayload := []byte(`{"v":1,"type":"snapshot","report_id":"7c1e4b9a-2d3f-4e5a-8b6c-9d0e1f2a3b4c","collected_at":1795622400,"agent":{"version":"1.1.0","uptime_s":86400},"host":{"os":"linux","kernel":"6.8.0-45-generic","arch":"amd64"},"availability":{"system":"ok","services":"ok","protocols":"ok","traffic":"partial","clients":"unavailable"},"counter_epoch":"5f0c2d7a91b4e6c8a3d1f9052b7e4c6a","system":{"cpu_pct":12.5,"load1":0.42,"mem_total_bytes":4294967296,"mem_used_bytes":1610612736,"disk_total_bytes":42949672960,"disk_used_bytes":10737418240,"net_rx_bytes":123456789,"net_tx_bytes":987654321},"services":[{"name":"sing-box","state":"active"}],"protocols":[{"kind":"reality","inbound_tag":"vless-in","state":"up","reason":"ok","observed_at":1795622399}],"traffic":[],"clients":{"active":null,"tracked":null,"summaries":[]}}`)

	type scenario struct {
		name            string
		inbounds        int64
		epochsPerBucket int64 // 1 = stable epoch; >1 = frequent monitor restarts inside one 900 s bucket
	}
	scenarios := []scenario{
		{name: "stable_2in", inbounds: 2, epochsPerBucket: 1},
		{name: "stable_8in", inbounds: 8, epochsPerBucket: 1},
		{name: "churn_4epochs_per_bucket_2in", inbounds: 2, epochsPerBucket: 4},
		{name: "churn_4epochs_per_bucket_8in", inbounds: 8, epochsPerBucket: 4},
	}

	for sIdx, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "private", "capacity.db")
			s := openTestStore(t, path)

			for node := 0; node < nodes; node++ {
				nodeID := fmt.Sprintf("%08x-1111-4111-8111-%012x", node+1, node+1)
				eventID := fmt.Sprintf("%08x-2222-4222-8222-%012x", (node%2)+1, (node%2)+1)
				for report := 0; report < reportsEach; report++ {
					at := base + int64(report*30)
					bucketIdx := int64(report) / 30 // 30 reports per 900 s bucket at 30 s cadence
					// Rotate source_epoch epochsPerBucket times evenly across each 900 s bucket.
					epochSlot := (int64(report%30) * sc.epochsPerBucket) / 30
					epochID := int64(node+1)*100000 + bucketIdx*100 + epochSlot + 1
					obs := &TrafficObservationRecord{
						Source: "monitor_readonly_export", SourceEpoch: fmt.Sprintf("%032x", epochID),
						Sequence: int64(report), ObservedAt: at, CollectedAt: at, ReceivedAt: at,
						Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
						Exactness: "lower_bound", BytesEstimate: sc.inbounds * 128,
					}
					for inbound := int64(0); inbound < sc.inbounds; inbound++ {
						tag := fmt.Sprintf("in-%d", inbound)
						uplink := int64(report*1000) + inbound
						downlink := int64(report*5000) + inbound
						rateUp := 12500.5
						rateDown := 62500.25
						obs.Inbounds = append(obs.Inbounds, TrafficInboundRecord{
							InboundTag: tag, Kind: "reality", ObservedAt: at,
							Availability: "ok", Quality: "lower_bound",
							UplinkObservedLowerBoundBytes:   &uplink,
							DownlinkObservedLowerBoundBytes: &downlink,
							UplinkObservedRateBps:           &rateUp,
							DownlinkObservedRateBps:         &rateDown,
							ActiveConnections:               2,
						})
					}
					rec := SnapshotRecord{
						NodeID: nodeID, EventID: eventID, NodeClass: "linux_vps",
						ReportID: fmt.Sprintf("%08x-3333-4333-8333-%012x",
							int64(sIdx)*1000000+int64(node)*1000+int64(report)+1,
							int64(sIdx)*1000000+int64(node)*1000+int64(report)+1),
						CollectedAt: at, ReceivedAt: at,
						BodySHA256:         fmt.Sprintf("%064x", int64(sIdx)*1000000+int64(node)*1000+int64(report)+1),
						Payload:            baseSnapshotPayload,
						TrafficObservation: obs,
					}
					if err := s.SeedTrafficObservationForTest(ctx, rec); err != nil {
						t.Fatal(err)
					}
				}
			}

			dbPre, walPre, shmPre := dbFilesBreakdown(path)
			if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				t.Fatalf("wal checkpoint: %v", err)
			}
			dbPost, walPost, shmPost := dbFilesBreakdown(path)

			reports, rawObs, buckets := trafficRowCounts(t, s)
			if reports > nodes*64 {
				t.Fatalf("raw ring not bounded: reports=%d cap=%d", reports, nodes*64)
			}
			if rawObs <= 0 || buckets <= 0 {
				t.Fatalf("scenario did not populate raw ring and buckets")
			}

			// Category 1: New rev-7 traffic tables (table pages vs index pages).
			bucketTable, bucketIdx := tableAndIndexBytesForCapacity(t, s, "traffic_observation_buckets")
			rawRepTable, rawRepIdx := tableAndIndexBytesForCapacity(t, s, "traffic_observation_reports")
			rawObsTable, rawObsIdx := tableAndIndexBytesForCapacity(t, s, "traffic_observations")
			trafficTableTotal := bucketTable + rawRepTable + rawObsTable
			trafficIndexTotal := bucketIdx + rawRepIdx + rawObsIdx
			bucketTotalPerRow := float64(bucketTable+bucketIdx) / float64(buckets)
			rawRingTotal := rawRepTable + rawRepIdx + rawObsTable + rawObsIdx

			// Category 2: Existing B1-C data in this sample (snapshots base projection + nodes/other).
			snapTable, snapIdx := tableAndIndexBytesForCapacity(t, s, "snapshots")
			var snapCount int64
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM snapshots`).Scan(&snapCount); err != nil {
				t.Fatal(err)
			}
			snapBytesPerRow := float64(snapTable+snapIdx) / float64(snapCount)

			// 30-day steady-state projections at 150 nodes, 30 s cadence:
			//   - 96 buckets/day * 30 days = 2880 bucket windows/node/inbound
			//   - the store keeps at most trafficMaxEpochsPerBucket epoch samples
			//     per window, so pathological restart churn is storage-bounded
			//   - 2880 snapshots/day * 30 days = 86,400 snapshots/node -> 12,960,000 snapshots/150 nodes
			epochsPerWindow := sc.epochsPerBucket
			if epochsPerWindow > trafficMaxEpochsPerBucket {
				epochsPerWindow = trafficMaxEpochsPerBucket
			}
			projectedBuckets := int64(nodes) * 96 * 30 * sc.inbounds * epochsPerWindow
			projectedTrafficTableOnly := int64(float64(bucketTable)/float64(buckets)*float64(projectedBuckets)) + rawRepTable + rawObsTable
			projectedTrafficWithIndexes := int64(bucketTotalPerRow*float64(projectedBuckets)) + rawRingTotal
			projectedSnapshots30d := int64(snapBytesPerRow * float64(int64(nodes)*2880*30))
			projectedCombinedActive := projectedTrafficWithIndexes + projectedSnapshots30d
			projectedOverlap2xTraffic := projectedTrafficWithIndexes * OverlapBudgetMultiplier
			projectedOverlap2xCombined := projectedCombinedActive * OverlapBudgetMultiplier

			// Category 3 & 4 logged explicitly (never claiming single-module <5GiB == Center PASS).
			t.Logf("CAPACITY[%s] rows(raw_reports=%d raw_obs=%d buckets=%d snapshots=%d)",
				sc.name, reports, rawObs, buckets, snapCount)
			t.Logf("  [1. Traffic tables measured] bucket_table=%d bucket_indexes=%d (%.1f B/bucket incl idx) raw_ring_total=%d (tables=%d indexes=%d)",
				bucketTable, bucketIdx, bucketTotalPerRow, rawRingTotal, trafficTableTotal, trafficIndexTotal)
			t.Logf("  [1b. Traffic 30d projection] buckets=%d table_only=%d B (%.2f GiB) with_indexes=%d B (%.2f GiB)",
				projectedBuckets,
				projectedTrafficTableOnly, float64(projectedTrafficTableOnly)/(1024*1024*1024),
				projectedTrafficWithIndexes, float64(projectedTrafficWithIndexes)/(1024*1024*1024))
			t.Logf("  [2. Existing B1-C snapshots measured] snap_table=%d snap_indexes=%d (%.1f B/snap incl idx) 30d_at_30s_proj=%d B (%.2f GiB)",
				snapTable, snapIdx, snapBytesPerRow,
				projectedSnapshots30d, float64(projectedSnapshots30d)/(1024*1024*1024))
			t.Logf("  [3. Full DB+WAL sample] pre_ckpt(db=%d wal=%d shm=%d) post_ckpt(db=%d wal=%d shm=%d)",
				dbPre, walPre, shmPre, dbPost, walPost, shmPost)
			t.Logf("  [4. Active/Archive 2x overlap] traffic_2x=%.2f GiB combined_active=%.2f GiB combined_2x=%.2f GiB (NOT whole-Center UM-E PASS)",
				float64(projectedOverlap2xTraffic)/(1024*1024*1024),
				float64(projectedCombinedActive)/(1024*1024*1024),
				float64(projectedOverlap2xCombined)/(1024*1024*1024))

			// Stable-epoch traffic tables (including all indexes!) must stay inside the amended
			// active planning basis (32 GiB per 15-postgresql-capacity-amendment.md).
			if sc.epochsPerBucket == 1 && projectedTrafficWithIndexes > ActiveOnlyPlanningPayloadBytes {
				t.Fatalf("stable-epoch traffic tables+indexes exceed the active planning basis (%d B): %d", ActiveOnlyPlanningPayloadBytes, projectedTrafficWithIndexes)
			}
		})
	}
}

func dbFilesBreakdown(path string) (dbBytes, walBytes, shmBytes int64) {
	if info, err := os.Stat(path); err == nil {
		dbBytes = info.Size()
	}
	if info, err := os.Stat(path + "-wal"); err == nil {
		walBytes = info.Size()
	}
	if info, err := os.Stat(path + "-shm"); err == nil {
		shmBytes = info.Size()
	}
	return dbBytes, walBytes, shmBytes
}

func tableAndIndexBytesForCapacity(t *testing.T, s *Store, table string) (tableBytes, indexBytes int64) {
	t.Helper()
	var tb, ib sql.NullInt64
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(pgsize),0) FROM dbstat WHERE name=?`, table).Scan(&tb); err != nil {
		t.Fatalf("dbstat table %s: %v", table, err)
	}
	if err := s.db.QueryRow(`
		SELECT COALESCE(SUM(pgsize),0) FROM dbstat
		WHERE name IN (SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?)`, table).Scan(&ib); err != nil {
		t.Fatalf("dbstat indexes %s: %v", table, err)
	}
	return tb.Int64, ib.Int64
}

func trafficRowCounts(t *testing.T, s *Store) (reports, rawObservations, buckets int64) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observation_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observations`).Scan(&rawObservations); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observation_buckets`).Scan(&buckets); err != nil {
		t.Fatal(err)
	}
	return reports, rawObservations, buckets
}
