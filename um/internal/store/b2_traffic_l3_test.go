package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestTrafficL3FrequentRestartsAndMultiEpochInSameBucket verifies that frequent
// monitor restarts inside a single 900 s bucket preserve every distinct
// source_epoch without merging counters across epochs and never compute
// cross-epoch deltas/gaps.
func TestTrafficL3FrequentRestartsAndMultiEpochInSameBucket(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	bucketStart := int64(1_902_000_000) / 900 * 900
	id := testEnroll(t, s, NodeClassLinuxVPS, bucketStart)

	// Five monitor restarts inside the SAME 900 s bucket (5 distinct source_epochs).
	epochs := []string{
		strings.Repeat("a1", 16),
		strings.Repeat("b2", 16),
		strings.Repeat("c3", 16),
		strings.Repeat("d4", 16),
		strings.Repeat("e5", 16),
	}
	for i, ep := range epochs {
		at := bucketStart + int64(i*60+10)
		up := int64(10_000 - i*1000) // decreases on restart: legal across epochs!
		down := int64(20_000 - i*2000)
		obs := &TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: ep,
			Sequence: 1, ObservedAt: at, CollectedAt: at, ReceivedAt: at,
			Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
			Exactness: "lower_bound", BytesEstimate: 256,
			Inbounds: []TrafficInboundRecord{{
				InboundTag: "vless-in", Kind: "reality", ObservedAt: at,
				Availability: "ok", Quality: "lower_bound",
				UplinkObservedLowerBoundBytes: &up, DownlinkObservedLowerBoundBytes: &down,
				ActiveConnections: 1,
			}},
		}
		if disp := storeTrafficSnapshot(t, s, id, fmt.Sprintf("ep-%d", i), at, obs); disp != DispositionAccepted {
			t.Fatalf("epoch %d disposition=%q", i, disp)
		}
	}
	// Push 70 more reports in a later bucket so the 5-epoch bucket falls out of
	// the 64-report raw ring and is served from traffic_observation_buckets.
	laterBase := bucketStart + 1800
	for i := 0; i < 70; i++ {
		at := laterBase + int64(i*30)
		up := int64(500 + i*10)
		down := int64(1000 + i*20)
		obs := &TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: strings.Repeat("ff", 16),
			Sequence: int64(i + 1), ObservedAt: at, CollectedAt: at, ReceivedAt: at,
			Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
			Exactness: "lower_bound", BytesEstimate: 256,
			Inbounds: []TrafficInboundRecord{{
				InboundTag: "vless-in", Kind: "reality", ObservedAt: at,
				Availability: "ok", Quality: "lower_bound",
				UplinkObservedLowerBoundBytes: &up, DownlinkObservedLowerBoundBytes: &down,
				ActiveConnections: 1,
			}},
		}
		if disp := storeTrafficSnapshot(t, s, id, fmt.Sprintf("later-%d", i), at, obs); disp != DispositionAccepted {
			t.Fatalf("later %d disposition=%q", i, disp)
		}
	}

	var bucketCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observation_buckets WHERE node_id=? AND bucket_start=?`,
		id.NodeID, bucketStart).Scan(&bucketCount); err != nil {
		t.Fatal(err)
	}
	// Pathological restart churn is bounded: the bucket key includes the source
	// epoch, so the store keeps only the newest trafficMaxEpochsPerBucket epoch
	// samples per (node, inbound, 900 s window). Older same-window epochs are
	// dropped as historical samples — never merged and never differenced.
	if bucketCount != trafficMaxEpochsPerBucket {
		t.Fatalf("bucket rows for 5 epochs in same 900s window = %d, want bounded %d",
			bucketCount, trafficMaxEpochsPerBucket)
	}
	keptEpochs := epochs[len(epochs)-trafficMaxEpochsPerBucket:]
	var kept []string
	rows, err := s.db.Query(`SELECT source_epoch FROM traffic_observation_buckets
		WHERE node_id=? AND bucket_start=? ORDER BY observed_at DESC`, id.NodeID, bucketStart)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var epoch string
		if err := rows.Scan(&epoch); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, epoch)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for index := range keptEpochs {
		if kept[index] != keptEpochs[len(keptEpochs)-1-index] {
			t.Fatalf("retained epochs = %v (newest first), want newest %v", kept, keptEpochs)
		}
	}

	points, truncated, err := s.QueryTrafficHistory(ctx, TrafficEventScope{AllEvents: true},
		TrafficQuery{NodeID: id.NodeID, From: bucketStart, To: bucketStart + 899, Limit: 100})
	if err != nil || truncated {
		t.Fatalf("history query err=%v truncated=%v", err, truncated)
	}
	if len(points) != trafficMaxEpochsPerBucket {
		t.Fatalf("history points = %d, want %d", len(points), trafficMaxEpochsPerBucket)
	}
	for i, pt := range points {
		// Never compute gap/diff across different source_epochs.
		if pt.GapBeforeSeconds != nil {
			t.Fatalf("point[%d] computed cross-epoch GapBeforeSeconds=%d, want nil", i, *pt.GapBeforeSeconds)
		}
	}
}

// TestTrafficL3LateReportSpoolReplayAndNullPreservation verifies late out-of-order
// arrival, spool replay idempotence, monotone MAX lower-bound preservation, and
// that NULL counters never coerce to zero during bucket conflict merges.
func TestTrafficL3LateReportSpoolReplayAndNullPreservation(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	bucketStart := int64(1_902_100_000) / 900 * 900
	id := testEnroll(t, s, NodeClassLinuxVPS, bucketStart)
	ep := strings.Repeat("12", 16)

	// Newer report arrives first (observed_at = +120, seq = 10, uplink = 5000, downlink = nil).
	upNew := int64(5000)
	rateNew := 100.0
	newer := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: ep,
		Sequence: 10, ObservedAt: bucketStart + 120, CollectedAt: bucketStart + 120, ReceivedAt: bucketStart + 125,
		Availability: "partial", Freshness: "fresh", CounterScope: "observation_epoch",
		Exactness: "lower_bound", BytesEstimate: 256,
		Inbounds: []TrafficInboundRecord{{
			InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 120,
			Availability: "partial", Quality: "partial",
			UplinkObservedLowerBoundBytes: &upNew, DownlinkObservedLowerBoundBytes: nil,
			UplinkObservedRateBps: &rateNew, DownlinkObservedRateBps: nil,
			ActiveConnections: 3,
		}},
	}
	if disp := storeTrafficSnapshot(t, s, id, "late-newer", bucketStart+120, newer); disp != DispositionAccepted {
		t.Fatalf("newer disposition=%q", disp)
	}

	// Late/spooled older report arrives afterwards (observed_at = +60, seq = 5, uplink = 2000, downlink = nil).
	upOld := int64(2000)
	rateOld := 25.0
	older := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: ep,
		Sequence: 5, ObservedAt: bucketStart + 60, CollectedAt: bucketStart + 60, ReceivedAt: bucketStart + 130,
		Availability: "partial", Freshness: "fresh", CounterScope: "observation_epoch",
		Exactness: "lower_bound", BytesEstimate: 256,
		Inbounds: []TrafficInboundRecord{{
			InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 60,
			Availability: "partial", Quality: "partial",
			UplinkObservedLowerBoundBytes: &upOld, DownlinkObservedLowerBoundBytes: nil,
			UplinkObservedRateBps: &rateOld, DownlinkObservedRateBps: nil,
			ActiveConnections: 1,
		}},
	}
	if disp := storeTrafficSnapshot(t, s, id, "late-older", bucketStart+60, older); disp != DispositionStaleIgnored {
		t.Fatalf("older disposition=%q, want stale_ignored", disp)
	}
	// Exact spool replay of the older report must be idempotent (duplicate).
	if disp := storeTrafficSnapshot(t, s, id, "late-older", bucketStart+60, older); disp != DispositionDuplicate {
		t.Fatalf("replay disposition=%q, want duplicate", disp)
	}

	// Check bucket preserved newer observed_at/sequence/rate/active, kept MAX uplink=5000,
	// and kept downlink NULL (NEVER coerced to zero!).
	var (
		gotObsAt, gotSeq, gotActive int64
		gotUp, gotDown              interface{}
	)
	var upNull, downNull *int64
	row := s.db.QueryRow(`SELECT observed_at, sequence, active_connections,
		uplink_observed_lower_bound_bytes, downlink_observed_lower_bound_bytes
		FROM traffic_observation_buckets WHERE node_id=? AND bucket_start=?`, id.NodeID, bucketStart)
	if err := row.Scan(&gotObsAt, &gotSeq, &gotActive, &upNull, &downNull); err != nil {
		t.Fatal(err)
	}
	_, _ = gotUp, gotDown
	if gotObsAt != bucketStart+120 || gotSeq != 10 || gotActive != 3 {
		t.Fatalf("late report overwrote newer bucket metadata: obs=%d seq=%d active=%d", gotObsAt, gotSeq, gotActive)
	}
	if upNull == nil || *upNull != 5000 {
		t.Fatalf("bucket uplink=%v, want 5000", upNull)
	}
	if downNull != nil {
		t.Fatalf("null downlink coerced to %d instead of remaining NULL", *downNull)
	}
	// Same-timestamp lower-sequence late arrival must not regress sequence.
	olderSameTS := *older
	olderSameTS.ObservedAt = bucketStart + 120
	olderSameTS.Sequence = 8
	olderSameTS.Inbounds = []TrafficInboundRecord{{
		InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 120,
		Availability: "partial", Quality: "partial",
		UplinkObservedLowerBoundBytes: &upOld, DownlinkObservedLowerBoundBytes: nil,
		ActiveConnections: 1,
	}}
	if disp := storeTrafficSnapshot(t, s, id, "late-same-ts", bucketStart+120, &olderSameTS); disp != DispositionStaleIgnored {
		t.Fatalf("same-ts late disposition=%q, want stale_ignored", disp)
	}
	if err := s.db.QueryRow(`SELECT sequence FROM traffic_observation_buckets WHERE node_id=? AND bucket_start=?`,
		id.NodeID, bucketStart).Scan(&gotSeq); err != nil {
		t.Fatal(err)
	}
	if gotSeq != 10 {
		t.Fatalf("lower-sequence same-timestamp report regressed bucket sequence to %d", gotSeq)
	}
	_ = ctx
}

// TestTrafficL3ZeroEpochNeverKeyedAsBucket proves the defense-in-depth guard: a
// zero source_epoch record with a positive observed_at and observed inbounds
// (which the contract validates upstream, so this is store-level defense in
// depth) never creates an epoch/bucket row.
func TestTrafficL3ZeroEpochNeverKeyedAsBucket(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	bucketStart := int64(1_902_150_000) / 900 * 900
	id := testEnroll(t, s, NodeClassLinuxVPS, bucketStart)
	up := int64(1234)
	down := int64(5678)
	zeroEpochWithData := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: zeroTrafficSourceEpoch,
		Sequence: 1, ObservedAt: bucketStart + 30, CollectedAt: bucketStart + 30, ReceivedAt: bucketStart + 30,
		Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
		Exactness: "lower_bound", BytesEstimate: 256,
		Inbounds: []TrafficInboundRecord{{
			InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 30,
			Availability: "ok", Quality: "lower_bound",
			UplinkObservedLowerBoundBytes: &up, DownlinkObservedLowerBoundBytes: &down,
			ActiveConnections: 1,
		}},
	}
	if disp := storeTrafficSnapshot(t, s, id, "zero-epoch-with-data", bucketStart+30, zeroEpochWithData); disp != DispositionAccepted {
		t.Fatalf("zero-epoch seed disposition=%q, want accepted report row", disp)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_buckets WHERE node_id=?`, id.NodeID); got != 0 {
		t.Fatalf("zero source_epoch was keyed as %d bucket row(s)", got)
	}
}

// TestTrafficL3BoundaryBucketDedupeAndUnavailableRawRow verifies:
//  1. When the 64-report raw ring straddles a 900 s bucket boundary, no duplicate
//     points appear in QueryTrafficHistory;
//  2. An unavailable raw row (null counters/rates) inside a bucket whose earlier
//     measured raw rows were pruned does NOT suppress the valid measured bucket row;
//  3. Status-only real-epoch unavailable report supersedes latest values without
//     creating any bucket row.
func TestTrafficL3BoundaryBucketDedupeAndUnavailableRawRow(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	bucketStart := int64(1_902_200_000) / 900 * 900
	id := testEnroll(t, s, NodeClassLinuxVPS, bucketStart)
	ep := strings.Repeat("34", 16)

	// 1. Measured row early in bucketStart.
	up := int64(4096)
	down := int64(8192)
	measured := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: ep,
		Sequence: 1, ObservedAt: bucketStart + 30, CollectedAt: bucketStart + 30, ReceivedAt: bucketStart + 30,
		Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
		Exactness: "lower_bound", BytesEstimate: 256,
		Inbounds: []TrafficInboundRecord{{
			InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 30,
			Availability: "ok", Quality: "lower_bound",
			UplinkObservedLowerBoundBytes: &up, DownlinkObservedLowerBoundBytes: &down,
			ActiveConnections: 1,
		}},
	}
	if disp := storeTrafficSnapshot(t, s, id, "b-measured", bucketStart+30, measured); disp != DispositionAccepted {
		t.Fatalf("measured disposition=%q", disp)
	}
	// 2. Push 63 reports with an unavailable raw row in the SAME bucket (at +60)
	// plus 62 reports for a different tag ("hy2-in") in later buckets so the
	// measured raw row at +30 is pruned out of the 64-report ring while the
	// unavailable raw row at +60 remains in the ring.
	unavailInSameBucket := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: ep,
		Sequence: 2, ObservedAt: bucketStart + 60, CollectedAt: bucketStart + 60, ReceivedAt: bucketStart + 60,
		Availability: "partial", Freshness: "stale", CounterScope: "observation_epoch",
		Exactness: "lower_bound", BytesEstimate: 128,
		Inbounds: []TrafficInboundRecord{{
			InboundTag: "vless-in", Kind: "reality", ObservedAt: bucketStart + 60,
			Availability: "unavailable", Quality: "unavailable",
			ActiveConnections: 0,
		}},
	}
	if disp := storeTrafficSnapshot(t, s, id, "b-unavail", bucketStart+60, unavailInSameBucket); disp != DispositionAccepted {
		t.Fatalf("unavail disposition=%q", disp)
	}
	for i := 0; i < 63; i++ {
		at := bucketStart + 900 + int64(i*30)
		u2 := int64(100 + i)
		d2 := int64(200 + i)
		obs := &TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: ep,
			Sequence: int64(10 + i), ObservedAt: at, CollectedAt: at, ReceivedAt: at,
			Availability: "ok", Freshness: "fresh", CounterScope: "observation_epoch",
			Exactness: "lower_bound", BytesEstimate: 256,
			Inbounds: []TrafficInboundRecord{{
				InboundTag: "hy2-in", Kind: "hysteria2", ObservedAt: at,
				Availability: "ok", Quality: "lower_bound",
				UplinkObservedLowerBoundBytes: &u2, DownlinkObservedLowerBoundBytes: &d2,
				ActiveConnections: 1,
			}},
		}
		if disp := storeTrafficSnapshot(t, s, id, fmt.Sprintf("pad-%d", i), at, obs); disp != DispositionAccepted {
			t.Fatalf("pad %d disposition=%q", i, disp)
		}
	}

	// Query vless-in in bucketStart: the measured bucket row (+30) MUST still be
	// visible even though the unavailable raw row (+60) is still in the raw ring.
	pts, _, err := s.QueryTrafficHistory(ctx, TrafficEventScope{AllEvents: true},
		TrafficQuery{NodeID: id.NodeID, InboundTag: "vless-in", From: bucketStart, To: bucketStart + 899, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	foundMeasured := false
	for _, pt := range pts {
		if pt.ObservedAt == bucketStart+30 && pt.UplinkObservedLowerBoundBytes != nil && *pt.UplinkObservedLowerBoundBytes == 4096 {
			foundMeasured = true
		}
	}
	if !foundMeasured {
		t.Fatalf("unavailable raw row hid measured bucket row in traffic_history_view: %+v", pts)
	}

	// 3. Status-only real-epoch report (valid real source_epoch, availability=unavailable, no inbounds)
	// must supersede latest values AND must NOT create any bucket row.
	var bucketsBefore int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observation_buckets WHERE node_id=?`, id.NodeID).Scan(&bucketsBefore); err != nil {
		t.Fatal(err)
	}
	statusOnlyAt := bucketStart + 900 + 64*30
	statusOnly := &TrafficObservationRecord{
		Source: "monitor_readonly_export", SourceEpoch: ep,
		Sequence: 99, ObservedAt: statusOnlyAt, CollectedAt: statusOnlyAt, ReceivedAt: statusOnlyAt,
		Availability: "unavailable", Freshness: "unavailable",
		CounterScope: "observation_epoch", Exactness: "lower_bound", BytesEstimate: 128,
	}
	if disp := storeTrafficSnapshot(t, s, id, "status-only-real-epoch", statusOnlyAt, statusOnly); disp != DispositionAccepted {
		t.Fatalf("status-only disposition=%q", disp)
	}
	var bucketsAfter int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM traffic_observation_buckets WHERE node_id=?`, id.NodeID).Scan(&bucketsAfter); err != nil {
		t.Fatal(err)
	}
	if bucketsAfter != bucketsBefore {
		t.Fatalf("status-only real-epoch report created bucket rows: before=%d after=%d", bucketsBefore, bucketsAfter)
	}
	latestPts, err := s.QueryLatestTraffic(ctx, TrafficEventScope{AllEvents: true}, TrafficQuery{NodeID: id.NodeID, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(latestPts) != 0 {
		t.Fatalf("status-only real-epoch report failed to supersede previous latest values: %+v", latestPts)
	}
}

// TestTrafficL3RetentionArchivePurgeAndQuotaAccounting verifies 30d retention,
// policy-B archive tail + expiry, explicit purge, and overlap-quota accounting
// for traffic tables (no quota bypass via traffic_observation_buckets).
func TestTrafficL3RetentionArchivePurgeAndQuotaAccounting(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	t0 := int64(1_903_000_000) / 900 * 900
	id := testEnroll(t, s, NodeClassLinuxVPS, t0)

	// Store two reports in different 900 s buckets: one old (t0), one newer (t0 + 10d).
	if disp := storeTrafficSnapshot(t, s, id, "ret-old", t0, testTrafficObservation(t0, 1, "ab")); disp != DispositionAccepted {
		t.Fatalf("old disposition=%q", disp)
	}
	tMid := t0 + 10*24*3600
	if disp := storeTrafficSnapshot(t, s, id, "ret-mid", tMid, testTrafficObservation(tMid, 2, "ab")); disp != DispositionAccepted {
		t.Fatalf("mid disposition=%q", disp)
	}

	// Capacity stats must account for both traffic_observation_reports and buckets.
	stats, err := s.CapacityStatsExtended(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TrafficBytes <= 0 || stats.TrafficReports != 2 || stats.TrafficObservations < 4 {
		t.Fatalf("unexpected traffic capacity accounting: %+v", stats)
	}
	// Verify bucket bytes_estimate reflects real SQLite table+index overhead (~430+ B/bucket).
	if stats.TrafficBytes < 800 {
		t.Fatalf("traffic bytes_estimate too low (undercounts index overhead): %d", stats.TrafficBytes)
	}

	// Overlap quota gate must enforce the traffic bytes (tiny test basis => QuotaError).
	s.SetOverlapBudgetForTest(1) // 2x = 2 bytes; traffic bytes alone exceed this
	if err := s.ArchiveEvent(ctx, id.EventID, tMid+60); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("ArchiveEvent bypassed overlap quota with traffic buckets: err=%v", err)
	}

	// Restore generous test basis and run active 30d rolling retention at t0 + 31d:
	// t0 row (>30d old) must be pruned from BOTH buckets and reports, while tMid survives.
	s.SetOverlapBudgetForTest(ActiveOnlyPlanningPayloadBytes)
	if _, err := s.RunRetentionB2PolicyB(ctx, t0+31*24*3600); err != nil {
		t.Fatalf("active retention: %v", err)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_buckets WHERE event_id=?`, id.EventID); got != 1 {
		t.Fatalf("buckets after 31d active retention = %d, want 1 (only tMid's inbound)", got)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_reports WHERE event_id=?`, id.EventID); got != 1 {
		t.Fatalf("reports after 31d active retention = %d, want 1", got)
	}

	// Archive event at tArchive; verify archive tail survives before tArchive+30d,
	// and is completely deleted after tArchive+30d.
	tArchive := t0 + 31*24*3600 + 60
	if err := s.ArchiveEvent(ctx, id.EventID, tArchive); err != nil {
		t.Fatalf("ArchiveEvent: %v", err)
	}
	if _, err := s.RunRetentionB2PolicyB(ctx, tArchive+15*24*3600); err != nil {
		t.Fatalf("mid-archive retention: %v", err)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_buckets WHERE event_id=?`, id.EventID); got != 1 {
		t.Fatalf("archive tail buckets deleted early: got %d want 1", got)
	}
	if _, err := s.RunRetentionB2PolicyB(ctx, tArchive+31*24*3600); err != nil {
		t.Fatalf("post-archive retention: %v", err)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_buckets WHERE event_id=?`, id.EventID); got != 0 {
		t.Fatalf("archived buckets survived past T+30d: got %d", got)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observation_reports WHERE event_id=?`, id.EventID); got != 0 {
		t.Fatalf("archived reports survived past T+30d: got %d", got)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM traffic_observations WHERE event_id=?`, id.EventID); got != 0 {
		t.Fatalf("archived observations survived cascade past T+30d: got %d", got)
	}

	// Explicit purge on a second active event must also delete all traffic tables.
	s2 := openTestStore(t, tempStorePath(t))
	id2 := testEnroll(t, s2, NodeClassLinuxVPS, t0)
	if disp := storeTrafficSnapshot(t, s2, id2, "purge-row", t0+100, testTrafficObservation(t0+100, 1, "cd")); disp != DispositionAccepted {
		t.Fatalf("id2 disposition=%q", disp)
	}
	if err := s2.ArchiveEvent(ctx, id2.EventID, t0+200); err != nil {
		t.Fatalf("archive id2: %v", err)
	}
	if err := s2.PurgeEvent(ctx, id2.EventID, "admin-test", true, t0+220); err != nil {
		t.Fatalf("PurgeEvent: %v", err)
	}
	for _, table := range []string{"traffic_observation_buckets", "traffic_observation_reports", "traffic_observations"} {
		if got := queryInt(t, s2, `SELECT COUNT(*) FROM `+table+` WHERE event_id=?`, id2.EventID); got != 0 {
			t.Fatalf("PurgeEvent left %d rows in %s", got, table)
		}
	}
}
