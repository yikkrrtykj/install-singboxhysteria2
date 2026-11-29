//go:build linux || windows || darwin

package monitoring

// Expanded UM-D performance acceptance (D-F6).
//
// Run with:
//   UM_D_PERF=1 go test ./internal/monitoring -run TestMonitoringPerformanceFull -v -timeout 30m
//
// Scope of this synthetic dataset (never claimed as a full capacity acceptance):
//   - 2 events (A: 100 Linux + 150 Windows nodes, B: 25 + 25 nodes);
//   - 30 days of 900 s metric buckets for the 100 Linux nodes of event A;
//   - a high-density 30 s sample subset (10 Linux nodes x 7 days);
//   - non-empty timeline (agent events, config changes, node revocation,
//     mapping changes, epoch resets and derived observation gaps);
//   - multi-protocol rev-7 traffic observations (Reality + Hysteria2, epochs);
//   - concurrent bounded queries while metrics ingest writes concurrently.
//
// The test records p50/p95, iterations, hardware, response bytes, runtime
// memory, query plans and concurrency counts. It fails if a query's p95 or
// response size exceeds the bounded budget.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

type fullPerfSample struct {
	mu      sync.Mutex
	latency []float64
	bytes   int
	points  int
	errs    int
}

func (s *fullPerfSample) record(started time.Time, size, points int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.errs++
		return
	}
	s.latency = append(s.latency, float64(time.Since(started).Microseconds())/1000.0)
	if size > s.bytes {
		s.bytes = size
	}
	if points > s.points {
		s.points = points
	}
}

func (s *fullPerfSample) stats() (count int, p50, p95 float64, bytes, points, errs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.latency) == 0 {
		return 0, 0, 0, s.bytes, s.points, s.errs
	}
	sorted := append([]float64(nil), s.latency...)
	sort.Float64s(sorted)
	p50 = sorted[len(sorted)/2]
	p95 = sorted[int(float64(len(sorted)-1)*0.95)]
	return len(sorted), p50, p95, s.bytes, s.points, s.errs
}

func TestMonitoringPerformanceFull(t *testing.T) {
	if os.Getenv("UM_D_PERF") != "1" {
		t.Skip("set UM_D_PERF=1 to run the expanded real-SQLite performance test")
	}
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "private", "perf-full.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now().Unix()
	eventA := "ffffffff-ffff-4fff-8fff-ffffffffffff"
	eventB := "ffffffff-fffb-4ffb-8ffb-ffffffffffff"
	for _, eventID := range []string{eventA, eventB} {
		if _, err := st.CreateEvent(ctx, eventID, "perf-"+eventID[:8], now-40*86400); err != nil {
			t.Fatal(err)
		}
	}
	type fixtureNode struct {
		id    string
		event string
		class string
	}
	var linuxA []string
	var windowsA []string
	var allNodes []fixtureNode
	createNode := func(eventID, class string, index int) string {
		nodeID := fmt.Sprintf("ffff%04d-%s-4%s-8%s-ffffffffffff", index, eventID[9:13], eventID[14:17], eventID[19:22])
		lastSeen := now - int64(index%5)*30
		node := store.Node{NodeID: nodeID, EventID: eventID, NodeClass: class,
			State: store.NodeActive, CreatedAt: now - 30*86400, LastSeenAt: &lastSeen}
		if err := st.CreateNode(ctx, node); err != nil {
			t.Fatalf("create node: %v", err)
		}
		allNodes = append(allNodes, fixtureNode{id: nodeID, event: eventID, class: class})
		return nodeID
	}
	for index := 0; index < 100; index++ {
		linuxA = append(linuxA, createNode(eventA, store.NodeClassLinuxVPS, index))
	}
	for index := 0; index < 150; index++ {
		windowsA = append(windowsA, createNode(eventA, store.NodeClassWindowsTerminal, 1000+index))
	}
	for index := 0; index < 25; index++ {
		createNode(eventB, store.NodeClassLinuxVPS, 2000+index)
		createNode(eventB, store.NodeClassWindowsTerminal, 3000+index)
	}
	// Seed node configs only where config history is queried (a handful).
	for index := 0; index < 5; index++ {
		if err := st.SeedNodeConfigForTest(ctx, linuxA[index], now-30*86400); err != nil {
			t.Fatal(err)
		}
	}

	linuxSnapshot := func(index int, collectedAt int64, cpu float64) []byte {
		body, _ := json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("ffff%04d-aaaa-4111-8111-ffffffffffff", index),
			"collected_at":  collectedAt,
			"agent":         map[string]any{"version": "1.1.0", "uptime_s": 3600},
			"host":          map[string]any{"os": "linux", "kernel": "6.8.0", "arch": "amd64"},
			"availability":  map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"},
			"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{"cpu_pct": cpu, "load1": 0.4, "mem_total_bytes": int64(4294967296),
				"mem_used_bytes": int64(1610612736), "disk_total_bytes": int64(42949672960), "disk_used_bytes": int64(10737418240),
				"net_rx_bytes": int64(1), "net_tx_bytes": int64(2)},
			"services":  []map[string]any{{"name": "sing-box", "state": "active"}},
			"protocols": []map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": collectedAt}},
			"traffic":   []any{},
			"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
		})
		return body
	}
	windowsSnapshot := func(index int, collectedAt int64, route string) []byte {
		body, _ := json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("ffff%04d-bbbb-4111-8111-ffffffffffff", index),
			"collected_at":  collectedAt,
			"agent":         map[string]any{"version": "1.1.0", "uptime_s": 3600},
			"host":          map[string]any{"os": "windows", "kernel": "10.0.26100", "arch": "amd64"},
			"availability":  map[string]string{"system": "ok", "services": "unavailable", "protocols": "unavailable", "traffic": "unavailable", "clients": "unavailable"},
			"counter_epoch": "9a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{"cpu_pct": nil, "load1": nil, "mem_total_bytes": nil, "mem_used_bytes": nil,
				"disk_total_bytes": nil, "disk_used_bytes": nil, "net_rx_bytes": nil, "net_tx_bytes": nil},
			"services": []any{}, "protocols": []any{}, "traffic": []any{},
			"clients": map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
			"terminal": map[string]any{
				"selection": map[string]any{"availability": "ok", "sampled_at": collectedAt, "route": route, "reason_code": nil},
				"active_connections": map[string]any{"availability": "ok", "sampled_at": collectedAt, "total": 2,
					"by_route": map[string]any{"a_reality": 2, "a_hy2": 0, "b_reality": 0, "b_hy2": 0, "direct": 0, "unknown": 0}},
			},
		})
		return body
	}
	storeSnapshot := func(rec store.SnapshotRecord) {
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, rec)
			return err
		}); err != nil {
			t.Fatalf("store snapshot: %v", err)
		}
	}
	for index, nodeID := range linuxA {
		storeSnapshot(store.SnapshotRecord{NodeID: nodeID, EventID: eventA, NodeClass: store.NodeClassLinuxVPS,
			ReportID: fmt.Sprintf("ffff%04d-aaaa-4111-8111-ffffffffffff", index), CollectedAt: now - 10,
			ReceivedAt: now - 9, BodySHA256: "sha-full-linux", Payload: linuxSnapshot(index, now-10, 12.5)})
	}
	for index, nodeID := range windowsA {
		route := []string{"a_reality", "b_hy2", "direct"}[index%3]
		storeSnapshot(store.SnapshotRecord{NodeID: nodeID, EventID: eventA, NodeClass: store.NodeClassWindowsTerminal,
			ReportID: fmt.Sprintf("ffff%04d-bbbb-4111-8111-ffffffffffff", index), CollectedAt: now - 10,
			ReceivedAt: now - 9, BodySHA256: "sha-full-win", Payload: windowsSnapshot(index, now-10, route)})
	}

	// 30 days of 900 s buckets for the 100 Linux nodes.
	const step = int64(900)
	start := now - 30*86400
	buckets := (30 * 86400) / step
	for nodeIndex, nodeID := range linuxA {
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			for sequence := int64(0); sequence < int64(buckets); sequence++ {
				at := start + sequence*step
				payload, _ := json.Marshal(map[string]any{
					"v": 1, "type": "metrics", "report_id": fmt.Sprintf("ffff%04d-cccc-4111-8111-%012d", nodeIndex, sequence),
					"collected_at": at,
					"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
					"samples": []map[string]any{{
						"at": at, "cpu_pct": float64(10 + sequence%20), "load1": 0.4,
						"mem_used_bytes": int64(1500000000 + sequence*100), "disk_used_bytes": int64(9000000000),
						"net_rx_bytes_total": int64(1000000 + sequence*6000), "net_tx_bytes_total": int64(2000000 + sequence*6000),
						"active_connections": 3,
					}},
				})
				if _, err := tx.StoreMetricsTx(ctx, store.ReportRecord{NodeID: nodeID, EventID: eventA,
					ReportID:    fmt.Sprintf("ffff%04d-cccc-4111-8111-%012d", nodeIndex, sequence),
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-full-metrics", Payload: payload}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("store metrics: %v", err)
		}
	}
	// 30 days of retained snapshot history for 20 Linux nodes: exercises the
	// bounded per-node as-of query at realistic retention volume.
	const snapshotStep = int64(900)
	snapshotStart := now - 30*86400
	snapshotCount := (30 * 86400) / snapshotStep
	for nodeIndex := 0; nodeIndex < 20; nodeIndex++ {
		nodeID := linuxA[nodeIndex]
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			for sequence := int64(0); sequence < int64(snapshotCount); sequence++ {
				at := snapshotStart + sequence*snapshotStep
				body := linuxSnapshot(nodeIndex, at, float64(5+sequence%40))
				reportID := fmt.Sprintf("ffff%04d-aaaa-4111-8111-h%010d", nodeIndex, sequence)
				if _, err := tx.StoreSnapshotTx(ctx, store.SnapshotRecord{NodeID: nodeID, EventID: eventA,
					NodeClass: store.NodeClassLinuxVPS, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
					BodySHA256: "sha-hist-" + reportID, Payload: body}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("store historical snapshots: %v", err)
		}
	}
	t.Logf("historical snapshot history: 20 nodes x %d snapshots (%d rows)", snapshotCount, 20*snapshotCount)

	// High-density 30 s subset: 10 nodes x 7 days.
	const denseStep = int64(30)
	denseStart := now - 7*86400
	for nodeIndex := 0; nodeIndex < 10; nodeIndex++ {
		nodeID := linuxA[nodeIndex]
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			for sequence := int64(0); sequence < (7*86400)/denseStep; sequence++ {
				at := denseStart + sequence*denseStep
				payload, _ := json.Marshal(map[string]any{
					"v": 1, "type": "metrics", "report_id": fmt.Sprintf("ffff%04d-dddd-4111-8111-%012d", nodeIndex, sequence),
					"collected_at": at,
					"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
					"samples": []map[string]any{{
						"at": at, "cpu_pct": 30.0, "load1": 0.5, "mem_used_bytes": int64(1600000000),
						"disk_used_bytes": int64(9000000000), "net_rx_bytes_total": int64(5000000),
						"net_tx_bytes_total": int64(6000000), "active_connections": 2,
					}},
				})
				if _, err := tx.StoreMetricsTx(ctx, store.ReportRecord{NodeID: nodeID, EventID: eventA,
					ReportID:    fmt.Sprintf("ffff%04d-dddd-4111-8111-%012d", nodeIndex, sequence),
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-full-dense", Payload: payload}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("store dense metrics: %v", err)
		}
	}

	// Non-empty timeline: agent events, config changes, revocations, mapping
	// changes, traffic epochs and derived observation gaps.
	for index := 0; index < 120; index++ {
		nodeID := linuxA[index%len(linuxA)]
		at := now - int64(86400) + int64(index*300)
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreEventsTx(ctx, store.ReportRecord{NodeID: nodeID, EventID: eventA,
				ReportID:    fmt.Sprintf("ffff%04d-eeee-4111-8111-%012d", index, index),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-full-events", Payload: []byte("{}")},
				[]store.ReportEventRecord{{
					EventID: fmt.Sprintf("ffff%04d-eeee-4111-8111-%012d", index, index), At: at,
					Kind:        []string{"protocol_outage", "protocol_recovery", "service_failure", "agent_started"}[index%4],
					Severity:    []string{"warning", "info", "critical", "info"}[index%4],
					DetailsJSON: `{"inbound_tag":"vless-in","reason":"timeout"}`,
				}})
			return err
		}); err != nil {
			t.Fatalf("store events: %v", err)
		}
	}
	for index := 0; index < 5; index++ {
		if _, err := st.UpdateNodeConfig(ctx, linuxA[index], nil, nil, 30, now-int64(index*600)-600); err != nil {
			t.Fatalf("config change: %v", err)
		}
	}
	for index := 0; index < 3; index++ {
		if err := st.RevokeNode(ctx, linuxA[90+index], now-int64(index*300)-300); err != nil {
			t.Fatalf("revoke: %v", err)
		}
	}
	// Immutable mapping history: v1 for two terminals, then a v2 change on the
	// first terminal (effective later), so historical resolution is exercised.
	for index := 0; index < 2; index++ {
		entries := map[string]string{"a_reality": linuxA[index], "a_hy2": linuxA[index],
			"b_reality": linuxA[index+1], "b_hy2": linuxA[index+1]}
		if err := st.SeedMappingVersionForTest(ctx, eventA, windowsA[index], 1, now-2400-int64(index*300),
			"perf", entries, now-3000); err != nil {
			t.Fatalf("mapping v1: %v", err)
		}
	}
	if err := st.SeedMappingVersionForTest(ctx, eventA, windowsA[0], 2, now-600, "perf",
		map[string]string{"b_reality": linuxA[2], "b_hy2": linuxA[3]}, now-1200); err != nil {
		t.Fatalf("mapping v2: %v", err)
	}
	// Multi-protocol traffic (Reality + Hysteria2) across epochs for 20 nodes.
	trafficUplink := int64(4096)
	trafficDownlink := int64(8192)
	trafficRate := 128.5
	trafficWindow := 60.0
	trafficActive := int64(2)
	for index := 0; index < 20; index++ {
		nodeID := linuxA[index]
		for epochIndex, epoch := range []string{"abababababababababababababababab", "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"} {
			for rowIndex := 0; rowIndex < 3; rowIndex++ {
				at := now - int64(3600) + int64(epochIndex*900) + int64(rowIndex*60)
				for _, inbound := range []struct{ tag, kind string }{
					{"vless-in", "reality"}, {"hy2-in", "hysteria2"},
				} {
					reportID := fmt.Sprintf("ffff%04d-abcd-4111-8111-%03d%03d%s", index, epochIndex, rowIndex, inbound.kind[:3])
					if err := st.SeedTrafficObservationForTest(ctx, store.SnapshotRecord{
						NodeID: nodeID, EventID: eventA, ReportID: reportID, CollectedAt: at + 1,
						ReceivedAt: at + 2, BodySHA256: "sha-" + reportID, Payload: linuxSnapshot(index, at+1, 12.5),
						TrafficObservation: &store.TrafficObservationRecord{
							Source: "monitor_readonly_export", SourceEpoch: epoch, Sequence: int64(epochIndex*10 + rowIndex),
							ObservedAt: at, CollectedAt: at + 1, ReceivedAt: at + 2, Availability: "ok",
							Freshness: "fresh", ActiveConnections: &trafficActive, RateWindowSeconds: &trafficWindow,
							CounterScope: "observation_epoch", Exactness: "lower_bound", BytesEstimate: 512,
							Inbounds: []store.TrafficInboundRecord{{
								InboundTag: inbound.tag, Kind: inbound.kind, ObservedAt: at, Availability: "ok",
								Quality: "lower_bound", UplinkObservedLowerBoundBytes: &trafficUplink,
								DownlinkObservedLowerBoundBytes: &trafficDownlink,
								UplinkObservedRateBps:           &trafficRate, ActiveConnections: 2,
							}},
						},
					}); err != nil {
						t.Fatalf("seed traffic: %v", err)
					}
				}
			}
		}
	}
	_ = allNodes

	svc, err := NewServiceWithClock(st, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	principal := management.Principal{ID: "perf-full-admin", Role: management.RolePlatformAdmin}
	windowFrom := now - 30*86400
	windowTo := now
	samples := map[string]*fullPerfSample{}
	record := func(name string, iterations int, fn func() (int, int, error)) {
		sample := samples[name]
		if sample == nil {
			sample = &fullPerfSample{}
			samples[name] = sample
		}
		for iteration := 0; iteration < iterations; iteration++ {
			started := time.Now()
			size, points, err := fn()
			sample.record(started, size, points, err)
		}
	}
	record("overview-A", 10, func() (int, int, error) {
		view, err := svc.Overview(ctx, principal, eventA, windowFrom, windowTo)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), int(view.Nodes.Total), nil
	})
	record("overview-B", 10, func() (int, int, error) {
		view, err := svc.Overview(ctx, principal, eventB, windowFrom, windowTo)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), int(view.Nodes.Total), nil
	})
	record("nodes-500", 10, func() (int, int, error) {
		view, err := svc.Nodes(ctx, principal, eventA, NodeFilter{Limit: 500})
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), int(view.Total), nil
	})
	record("node-detail", 20, func() (int, int, error) {
		view, err := svc.Node(ctx, principal, eventA, linuxA[0], 0)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), 0, nil
	})
	record("metrics-30d", 10, func() (int, int, error) {
		view, err := svc.MetricsHistory(ctx, principal, eventA, linuxA[0], windowFrom, windowTo, 0)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), len(view.Points), nil
	})
	record("metrics-30s-7d", 10, func() (int, int, error) {
		view, err := svc.MetricsHistory(ctx, principal, eventA, linuxA[0], now-7*86400, now, 30)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), len(view.Points), nil
	})
	record("overview-historical-15d", 10, func() (int, int, error) {
		view, err := svc.Overview(ctx, principal, eventA, now-15*86400-3600, now-15*86400)
		if err != nil {
			return 0, 0, err
		}
		if view.CoverageBasis != "as_of" {
			return 0, 0, fmt.Errorf("historical overview coverage basis = %q", view.CoverageBasis)
		}
		raw, _ := json.Marshal(view)
		return len(raw), int(view.Nodes.Total), nil
	})
	record("traffic-latest", 20, func() (int, int, error) {
		points, err := st.QueryLatestTraffic(ctx, store.TrafficEventScope{AllEvents: true},
			store.TrafficQuery{EventID: eventA, Limit: 2000})
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(points)
		return len(raw), len(points), nil
	})
	record("traffic-history-30d", 10, func() (int, int, error) {
		points, _, err := st.QueryTrafficHistory(ctx, store.TrafficEventScope{AllEvents: true},
			store.TrafficQuery{EventID: eventA, From: windowFrom, To: windowTo, Limit: 2000, StepSeconds: 3600})
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(points)
		return len(raw), len(points), nil
	})
	record("timeline-nonempty-30d", 10, func() (int, int, error) {
		view, err := svc.Timeline(ctx, principal, eventA, windowFrom, windowTo, 500)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), len(view.Items), nil
	})
	record("windows-wall-150", 10, func() (int, int, error) {
		view, err := svc.WindowsWall(ctx, principal, eventA, 0, NodeFilter{Limit: 500})
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), int(view.Total), nil
	})
	record("topology-150", 10, func() (int, int, error) {
		view, err := svc.Topology(ctx, principal, eventA, now-1000)
		if err != nil {
			return 0, 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), len(view.Edges), nil
	})

	// Concurrent bounded queries while metrics ingest writes concurrently.
	concurrent := &fullPerfSample{}
	var ingestWrites atomic.Int64
	var ingestWG sync.WaitGroup
	ingestCtx, cancelIngest := context.WithCancel(ctx)
	ingestWG.Add(1)
	go func() {
		defer ingestWG.Done()
		sequence := 0
		for {
			select {
			case <-ingestCtx.Done():
				return
			default:
			}
			at := now - 120 + int64(sequence)
			payload, _ := json.Marshal(map[string]any{
				"v": 1, "type": "metrics", "report_id": fmt.Sprintf("ffff0999-ffff-4111-8111-%012d", sequence),
				"collected_at": at,
				"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
				"samples": []map[string]any{{
					"at": at, "cpu_pct": 11.0, "load1": 0.3, "mem_used_bytes": int64(1500000000),
					"disk_used_bytes": int64(9000000000), "net_rx_bytes_total": int64(1),
					"net_tx_bytes_total": int64(2), "active_connections": 1,
				}},
			})
			_ = st.WithTx(ctx, func(tx *store.Tx) error {
				_, err := tx.StoreMetricsTx(ctx, store.ReportRecord{NodeID: linuxA[0], EventID: eventA,
					ReportID:    fmt.Sprintf("ffff0999-ffff-4111-8111-%012d", sequence),
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-ingest", Payload: payload})
				return err
			})
			ingestWrites.Add(1)
			sequence++
			time.Sleep(2 * time.Millisecond)
		}
	}()
	var queryWG sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		queryWG.Add(1)
		go func(workerIndex int) {
			defer queryWG.Done()
			for iteration := 0; iteration < 20; iteration++ {
				started := time.Now()
				var err error
				switch (workerIndex + iteration) % 4 {
				case 0:
					_, err = svc.Overview(ctx, principal, eventA, windowFrom, windowTo)
				case 1:
					_, err = svc.MetricsHistory(ctx, principal, eventA, linuxA[workerIndex%10], windowFrom, windowTo, 0)
				case 2:
					_, err = svc.WindowsWall(ctx, principal, eventA, 0, NodeFilter{Limit: 500})
				case 3:
					_, err = svc.Timeline(ctx, principal, eventA, windowFrom, windowTo, 200)
				}
				concurrent.record(started, 0, 0, err)
			}
		}(worker)
	}
	queryWG.Wait()
	cancelIngest()
	ingestWG.Wait()

	hardware := fmt.Sprintf("%s/%s cpus=%d gomaxprocs=%d", runtime.GOOS, runtime.GOARCH,
		runtime.NumCPU(), runtime.GOMAXPROCS(0))
	t.Logf("hardware: %s; dataset: events=2 nodes=300 linuxA=100 windowsA=150 metrics900s=%d nodes x %d buckets; dense30s=10 nodes x 7d; non-empty timeline; multiprotocol traffic",
		hardware, len(linuxA), buckets)
	limits := map[string]float64{
		"overview-A": 2500, "overview-B": 1500, "nodes-500": 2000, "node-detail": 1200,
		"metrics-30d": 2500, "metrics-30s-7d": 2500, "timeline-nonempty-30d": 2000,
		"windows-wall-150": 1500, "topology-150": 2500, "overview-historical-15d": 1500,
		"traffic-latest": 500, "traffic-history-30d": 1500,
	}
	names := make([]string, 0, len(samples))
	for name := range samples {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		count, p50, p95, bytes, points, errs := samples[name].stats()
		t.Logf("%-20s iterations=%d p50=%7.1fms p95=%7.1fms maxBytes=%8d points=%d errors=%d",
			name, count, p50, p95, bytes, points, errs)
		if errs > 0 {
			t.Fatalf("%s returned %d errors", name, errs)
		}
		if p95 > limits[name] {
			t.Fatalf("%s p95 %.1fms exceeds %.0fms", name, p95, limits[name])
		}
		if bytes > 8*1024*1024 {
			t.Fatalf("%s response size %d exceeds 8 MiB", name, bytes)
		}
	}
	// Served resolution honesty: the 600-point contract raises long-window
	// buckets, so record the step actually served rather than the requested one.
	if history, err := svc.MetricsHistory(ctx, principal, eventA, linuxA[0], windowFrom, windowTo, 0); err == nil {
		t.Logf("metrics served: 30d requested_step=900 served_step=%ds points=%d", history.StepSeconds, len(history.Points))
	}
	if history, err := svc.MetricsHistory(ctx, principal, eventA, linuxA[0], now-7*86400, now, 30); err == nil {
		t.Logf("metrics served: 7d requested_step=30 served_step=%ds points=%d", history.StepSeconds, len(history.Points))
	}
	count, p50, p95, _, _, errs := concurrent.stats()
	t.Logf("concurrent-with-ingest    iterations=%d p50=%7.1fms p95=%7.1fms errors=%d ingestWrites=%d",
		count, p50, p95, errs, ingestWrites.Load())
	if errs > 0 {
		t.Fatalf("concurrent queries returned %d errors", errs)
	}
	if p95 > 3000 {
		t.Fatalf("concurrent p95 %.1fms exceeds 3000ms", p95)
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	t.Logf("runtime heap: alloc=%dMiB heapInUse=%dMiB sys=%dMiB",
		mem.Alloc/(1<<20), mem.HeapInuse/(1<<20), mem.Sys/(1<<20))

	// Query-plan evidence for both the bucket and dense paths.
	for _, plan := range []struct {
		label string
		query string
		args  []any
	}{
		{"metrics-30d", `SELECT collected_at FROM report_metrics WHERE node_id = ? AND collected_at >= ? AND collected_at <= ? ORDER BY collected_at`,
			[]any{linuxA[0], windowFrom, windowTo}},
		{"timeline", `SELECT event_at FROM report_events WHERE event_id = ? AND event_at >= ? AND event_at <= ? ORDER BY event_at`,
			[]any{eventA, windowFrom, windowTo}},
	} {
		rows, err := st.QueryPlanForTest(ctx, plan.query, plan.args...)
		if err != nil {
			t.Fatalf("query plan %s: %v", plan.label, err)
		}
		joined := ""
		for _, line := range rows {
			joined += "\n        " + line
		}
		t.Logf("query plan %s:%s", plan.label, joined)
	}
}
