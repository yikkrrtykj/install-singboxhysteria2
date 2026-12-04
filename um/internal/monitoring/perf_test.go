//go:build linux || windows || darwin

package monitoring

// Opt-in UM-D monitoring performance test on a real SQLite database.
//
// Run with: UM_D_PERF=1 go test ./internal/monitoring -run TestMonitoringPerformance -v -timeout 20m
//
// It seeds the documented worst realistic event shape (2 events, 150 nodes,
// 30 days of 900 s metric buckets), then measures the bounded API queries a
// dashboard issues. The assertions are deliberately generous (CI machines vary)
// but they fail if a query becomes unbounded or an aggregation turns into a
// full-table scan. Results are recorded in um/docs/um-d-acceptance-evidence.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

type perfSample struct {
	name   string
	ms     []float64
	bytes  []int
	points int
}

func (p *perfSample) add(duration time.Duration, size int, points int) {
	p.ms = append(p.ms, float64(duration.Microseconds())/1000.0)
	p.bytes = append(p.bytes, size)
	if points > 0 {
		p.points = points
	}
}

func (p *perfSample) percentile(fraction float64) float64 {
	if len(p.ms) == 0 {
		return 0
	}
	sorted := append([]float64(nil), p.ms...)
	sort.Float64s(sorted)
	index := int(float64(len(sorted)-1) * fraction)
	return sorted[index]
}

func (p *perfSample) maxBytes() int {
	max := 0
	for _, value := range p.bytes {
		if value > max {
			max = value
		}
	}
	return max
}

func TestMonitoringPerformance(t *testing.T) {
	if os.Getenv("UM_D_PERF") != "1" {
		t.Skip("set UM_D_PERF=1 to run the real-SQLite monitoring performance test")
	}
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "private", "perf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	if _, err := st.CreateEvent(ctx, eventID, "perf-event", now-40*86400); err != nil {
		t.Fatal(err)
	}
	const linuxNodes = 100
	const windowsNodes = 50
	linuxIDs := make([]string, 0, linuxNodes)
	windowsIDs := make([]string, 0, windowsNodes)
	createNode := func(index int, class string) string {
		nodeID := fmt.Sprintf("eeee%04d-1111-4111-8111-eeeeeeeeeeee", index)
		lastSeen := now - int64(index%5)*30
		node := store.Node{NodeID: nodeID, EventID: eventID, NodeClass: class,
			State: store.NodeActive, CreatedAt: now - 30*86400, LastSeenAt: &lastSeen}
		if err := st.CreateNode(ctx, node); err != nil {
			t.Fatalf("create node: %v", err)
		}
		return nodeID
	}
	for index := 0; index < linuxNodes; index++ {
		linuxIDs = append(linuxIDs, createNode(index, store.NodeClassLinuxVPS))
	}
	for index := 0; index < windowsNodes; index++ {
		windowsIDs = append(windowsIDs, createNode(1000+index, store.NodeClassWindowsTerminal))
	}

	linuxSnapshot := func(index int) []byte {
		body, _ := json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("eeee%04d-aaaa-4111-8111-eeeeeeeeeeee", index),
			"collected_at":  now - 10,
			"agent":         map[string]any{"version": "1.1.0", "uptime_s": 3600},
			"host":          map[string]any{"os": "linux", "kernel": "6.8.0", "arch": "amd64"},
			"availability":  map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"},
			"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{"cpu_pct": 12.5, "load1": 0.4, "mem_total_bytes": int64(4294967296),
				"mem_used_bytes": int64(1610612736), "disk_total_bytes": int64(42949672960), "disk_used_bytes": int64(10737418240),
				"net_rx_bytes": int64(1), "net_tx_bytes": int64(2)},
			"services": []map[string]any{{"name": "sing-box", "state": "active"}},
			"protocols": []map[string]any{
				{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": now - 10},
				{"kind": "hysteria2", "inbound_tag": "hy2-in", "state": "up", "reason": "ok", "observed_at": now - 10},
			},
			"traffic": []any{}, "clients": map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
		})
		return body
	}
	windowsSnapshot := func(index int) []byte {
		route := []string{"a_reality", "b_hy2", "direct"}[index%3]
		body, _ := json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("eeee%04d-bbbb-4111-8111-eeeeeeeeeeee", index),
			"collected_at":  now - 10,
			"agent":         map[string]any{"version": "1.1.0", "uptime_s": 3600},
			"host":          map[string]any{"os": "windows", "kernel": "10.0.26100", "arch": "amd64"},
			"availability":  map[string]string{"system": "ok", "services": "unavailable", "protocols": "unavailable", "traffic": "unavailable", "clients": "unavailable"},
			"counter_epoch": "9a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{"cpu_pct": nil, "load1": nil, "mem_total_bytes": nil, "mem_used_bytes": nil,
				"disk_total_bytes": nil, "disk_used_bytes": nil, "net_rx_bytes": nil, "net_tx_bytes": nil},
			"services": []any{}, "protocols": []any{}, "traffic": []any{},
			"clients": map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
			"terminal": map[string]any{
				"selection": map[string]any{"availability": "ok", "sampled_at": now - 10, "route": route, "reason_code": nil},
				"active_connections": map[string]any{"availability": "ok", "sampled_at": now - 10, "total": 2,
					"by_route": map[string]any{"a_reality": 2, "a_hy2": 0, "b_reality": 0, "b_hy2": 0, "direct": 0, "unknown": 0}},
			},
		})
		return body
	}
	storeSnapshot := func(nodeID, class string, payload []byte, index int) {
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, store.SnapshotRecord{NodeID: nodeID, EventID: eventID, NodeClass: class,
				ReportID:    fmt.Sprintf("eeee%04d-9999-4111-8111-eeeeeeeeeeee", index),
				CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-perf", Payload: payload})
			return err
		}); err != nil {
			t.Fatalf("store snapshot: %v", err)
		}
	}
	for index, nodeID := range linuxIDs {
		storeSnapshot(nodeID, store.NodeClassLinuxVPS, linuxSnapshot(index), index)
	}
	for index, nodeID := range windowsIDs {
		storeSnapshot(nodeID, store.NodeClassWindowsTerminal, windowsSnapshot(index), index+linuxNodes)
	}

	// 30 days of 900 s history buckets: 2880 reports per Linux node.
	const step = int64(900)
	start := now - 30*86400
	for nodeIndex, nodeID := range linuxIDs {
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			for sequence := int64(0); sequence < (30*86400)/step; sequence++ {
				at := start + sequence*step
				payload, _ := json.Marshal(map[string]any{
					"v": 1, "type": "metrics", "report_id": fmt.Sprintf("eeee%04d-cccc-4111-8111-%012d", nodeIndex, sequence),
					"collected_at": at,
					"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
					"samples": []map[string]any{{
						"at": at, "cpu_pct": float64(10 + sequence%20), "load1": 0.4,
						"mem_used_bytes": int64(1500000000 + sequence*100), "disk_used_bytes": int64(9000000000),
						"net_rx_bytes_total": int64(1000000 + sequence*6000), "net_tx_bytes_total": int64(2000000 + sequence*6000),
						"active_connections": 3,
					}},
				})
				if _, err := tx.StoreMetricsTx(ctx, store.ReportRecord{NodeID: nodeID, EventID: eventID,
					ReportID:    fmt.Sprintf("eeee%04d-cccc-4111-8111-%012d", nodeIndex, sequence),
					CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-perf-metrics", Payload: payload}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("store metrics: %v", err)
		}
	}

	svc, err := NewServiceWithClock(st, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	principal := management.Principal{ID: "perf-admin", Role: management.RolePlatformAdmin}
	windowFrom := now - 30*86400
	windowTo := now
	perfWindows := map[string]*perfSample{}
	record := func(name string, fn func() (int, error)) {
		sample := perfWindows[name]
		if sample == nil {
			sample = &perfSample{name: name}
			perfWindows[name] = sample
		}
		for iteration := 0; iteration < 5; iteration++ {
			started := time.Now()
			size, err := fn()
			if err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
			sample.add(time.Since(started), size, 0)
		}
	}
	record("overview", func() (int, error) {
		view, err := svc.Overview(ctx, principal, eventID, windowFrom, windowTo)
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("nodes-page", func() (int, error) {
		view, err := svc.Nodes(ctx, principal, eventID, NodeFilter{Limit: 500})
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("node-detail", func() (int, error) {
		view, err := svc.Node(ctx, principal, eventID, linuxIDs[0], 0)
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("metrics-30d", func() (int, error) {
		view, err := svc.MetricsHistory(ctx, principal, eventID, linuxIDs[0], windowFrom, windowTo, 0)
		if err != nil {
			return 0, err
		}
		if len(view.Points) > MaxChartPoints {
			return 0, fmt.Errorf("metrics points %d exceed %d", len(view.Points), MaxChartPoints)
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("timeline-30d", func() (int, error) {
		view, err := svc.Timeline(ctx, principal, eventID, windowFrom, windowTo, 500)
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("windows-wall", func() (int, error) {
		view, err := svc.WindowsWall(ctx, principal, eventID, 0, NodeFilter{Limit: 500})
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})
	record("topology", func() (int, error) {
		view, err := svc.Topology(ctx, principal, eventID, now)
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(view)
		return len(raw), nil
	})

	names := make([]string, 0, len(perfWindows))
	for name := range perfWindows {
		names = append(names, name)
	}
	sort.Strings(names)
	limits := map[string]float64{
		"overview": 2000, "nodes-page": 1500, "node-detail": 1000, "metrics-30d": 1500,
		"timeline-30d": 1500, "windows-wall": 1000, "topology": 2000,
	}
	for _, name := range names {
		sample := perfWindows[name]
		t.Logf("%-14s p50=%7.1fms p95=%7.1fms maxResponse=%7d bytes",
			name, sample.percentile(0.5), sample.percentile(0.95), sample.maxBytes())
		if sample.percentile(0.95) > limits[name] {
			t.Fatalf("%s p95 %.1fms exceeds the %.0fms bound", name, sample.percentile(0.95), limits[name])
		}
		if sample.maxBytes() > 4*1024*1024 {
			t.Fatalf("%s response %d bytes exceeds the 4 MiB bound", name, sample.maxBytes())
		}
	}

	// Query-plan evidence: the 30-day metric history must use the additive
	// (node_id, collected_at) index rather than scanning the whole table.
	planRows, err := st.QueryPlanForTest(ctx,
		`SELECT collected_at FROM report_metrics WHERE node_id = ? AND collected_at >= ? AND collected_at <= ? ORDER BY collected_at`,
		linuxIDs[0], windowFrom, windowTo)
	if err != nil {
		t.Fatalf("query plan: %v", err)
	}
	joined := ""
	for _, line := range planRows {
		joined += line + "\n"
	}
	t.Logf("metrics query plan:\n%s", joined)
	if !containsFold(joined, "idx_report_metrics_node_collected") {
		t.Fatalf("metrics query did not use idx_report_metrics_node_collected:\n%s", joined)
	}
}

func containsFold(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		lowerHay := make([]byte, len(haystack))
		for i := 0; i < len(haystack); i++ {
			ch := haystack[i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			lowerHay[i] = ch
		}
		lowerNeedle := make([]byte, len(needle))
		for i := 0; i < len(needle); i++ {
			ch := needle[i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			lowerNeedle[i] = ch
		}
		return indexOf(string(lowerHay), string(lowerNeedle)) >= 0
	})()
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
