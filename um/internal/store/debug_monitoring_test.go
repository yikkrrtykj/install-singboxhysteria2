//go:build linux || windows || darwin

package store

// Diagnostic harness for the PostgreSQL parity work: it exercises the monitoring
// queries that fail on PostgreSQL and surfaces the raw storage error instead of
// the sanitised HTTP 503. Removed once E0 parity is green.

import (
	"context"
	"testing"
	"time"
)

func TestDebugMonitoringQueries(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	nodeID := "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	if _, err := st.CreateEvent(ctx, eventID, "Debug", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 7200}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	payload := []byte(`{"v":1,"type":"snapshot","report_id":"r1","collected_at":` +
		itoa(now-600) + `,"counter_epoch":"epoch-one","system":{"cpu_pct":5.0}}`)
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, ReportID: "cccccccc-3333-4333-8333-000000000001",
			CollectedAt: now - 600, ReceivedAt: now - 599, BodySHA256: "sha1", Payload: payload})
		return err
	}); err != nil {
		t.Fatalf("store snapshot: %v", err)
	}
	if _, err := st.MonitoringCounterEpochs(ctx, nil, eventID, nodeID, now-3600, now, 10); err != nil {
		t.Fatalf("counter epochs on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringMetricHistory(ctx, nil, eventID, nodeID, now-3600, now, 60, 100); err != nil {
		t.Fatalf("metric history on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringSnapshotAsOf(ctx, nil, eventID, nodeID, now-300); err != nil {
		t.Fatalf("snapshot as-of on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringLatestSnapshotsAsOf(ctx, nil, eventID, now-300, 100); err != nil {
		t.Fatalf("latest snapshots as-of on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringEventRows(ctx, nil, eventID, now-86400, now, 100); err != nil {
		t.Fatalf("event rows on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringObservationGaps(ctx, nil, eventID, now-86400, now, 100); err != nil {
		t.Fatalf("observation gaps on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringMappingChanges(ctx, eventID, now-86400, now, 100); err != nil {
		t.Fatalf("mapping changes on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringConfigChanges(ctx, nil, eventID, now-86400, now, 100); err != nil {
		t.Fatalf("config changes on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.MonitoringEpochResets(ctx, nil, eventID, now-86400, now, 100); err != nil {
		t.Fatalf("epoch resets on %s: %v", st.RuntimeDialect(), err)
	}
	if _, err := st.ListMonitoringNodes(ctx, nil, eventID, 100); err != nil {
		t.Fatalf("list nodes on %s: %v", st.RuntimeDialect(), err)
	}
	t.Logf("engine=%s monitoring queries ok", st.RuntimeDialect())
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	negative := v < 0
	if negative {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
