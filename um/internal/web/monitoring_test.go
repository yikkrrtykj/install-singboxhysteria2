package web_test

// UM-D monitoring API acceptance through the real Web handler: real SQLite,
// real session/RBAC/event-scope enforcement, real monitoring aggregation.
// Fixtures are synthetic and contract-shaped; no production data is used.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

const (
	monEventA  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	monEventB  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	monLinuxA  = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	monLinuxB  = "bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb"
	monLinuxC  = "cccccccc-1111-4111-8111-cccccccccccc"
	monWinA    = "aaaaaaaa-2222-4222-8222-aaaaaaaaaaaa"
	monWinB    = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	monWinC    = "cccccccc-2222-4222-8222-cccccccccccc"
	monLinuxEB = "dddddddd-1111-4111-8111-dddddddddddd"
)

func monLinuxSnapshot(t *testing.T, reportID string, collectedAt int64, availability map[string]string,
	services []map[string]any, protocols []map[string]any, cpu float64) []byte {
	t.Helper()
	doc := map[string]any{
		"v": 1, "type": "snapshot", "report_id": reportID, "collected_at": collectedAt,
		"agent":         map[string]any{"version": "1.1.0", "uptime_s": 3600},
		"host":          map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
		"availability":  availability,
		"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system": map[string]any{
			"cpu_pct": cpu, "load1": 0.42, "mem_total_bytes": 4294967296, "mem_used_bytes": 1610612736,
			"disk_total_bytes": 42949672960, "disk_used_bytes": 10737418240,
			"net_rx_bytes": 123456789, "net_tx_bytes": 987654321,
		},
		"services":  services,
		"protocols": protocols,
		"traffic":   []any{},
		"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func monWindowsSnapshot(t *testing.T, reportID string, collectedAt int64,
	selection map[string]any, active map[string]any) []byte {
	t.Helper()
	doc := map[string]any{
		"v": 1, "type": "snapshot", "report_id": reportID, "collected_at": collectedAt,
		"agent":         map[string]any{"version": "1.1.0", "uptime_s": 7200},
		"host":          map[string]any{"os": "windows", "kernel": "10.0.26100", "arch": "amd64"},
		"availability":  map[string]string{"system": "ok", "services": "unavailable", "protocols": "unavailable", "traffic": "unavailable", "clients": "unavailable"},
		"counter_epoch": "7a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system": map[string]any{
			"cpu_pct": nil, "load1": nil, "mem_total_bytes": nil, "mem_used_bytes": nil,
			"disk_total_bytes": nil, "disk_used_bytes": nil, "net_rx_bytes": nil, "net_tx_bytes": nil,
		},
		"services":  []any{},
		"protocols": []any{},
		"traffic":   []any{},
		"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
		"terminal":  map[string]any{"selection": selection, "active_connections": active},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func monMetricsReport(t *testing.T, reportID string, collectedAt int64, samples []map[string]any) []byte {
	t.Helper()
	doc := map[string]any{
		"v": 1, "type": "metrics", "report_id": reportID, "collected_at": collectedAt,
		"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
		"samples":      samples,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func monSample(at int64, cpu float64, rx, tx int64) map[string]any {
	return map[string]any{
		"at": at, "cpu_pct": cpu, "load1": 0.5, "mem_used_bytes": int64(1500000000 + rx),
		"disk_used_bytes": int64(9000000000), "net_rx_bytes_total": rx, "net_tx_bytes_total": tx,
		"active_connections": 3,
	}
}

// seedMonitoringWorld creates two events with Linux nodes (online/stale/revoked),
// Windows terminals (bound/mismatch/unavailable), snapshots, metrics, events,
// config history, route mappings and rev-7 traffic observations.
func seedMonitoringWorld(t *testing.T, tw *testWeb) int64 {
	t.Helper()
	now := time.Now().Unix()
	*tw.clock = time.Unix(now, 0)
	ctx := context.Background()
	for _, eventID := range []string{monEventA, monEventB} {
		if _, err := tw.store.CreateEvent(ctx, eventID, "Event "+eventID[:8], now); err != nil {
			t.Fatalf("create event: %v", err)
		}
	}
	recent := now - 10
	nodes := []store.Node{
		{NodeID: monLinuxA, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: monLinuxB, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: int64ptr(now - 10000)},
		{NodeID: monLinuxC, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now - 86400},
		{NodeID: monWinA, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal, State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: monWinB, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal, State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: monWinC, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal, State: store.NodeActive, CreatedAt: now - 86400},
		{NodeID: monLinuxEB, EventID: monEventB, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
	}
	for _, node := range nodes {
		if err := tw.store.CreateNode(ctx, node); err != nil {
			t.Fatalf("create node %s: %v", node.NodeID, err)
		}
		if err := tw.store.SeedNodeConfigForTest(ctx, node.NodeID, node.CreatedAt); err != nil {
			t.Fatalf("seed node config %s: %v", node.NodeID, err)
		}
	}
	if err := tw.store.RevokeNode(ctx, monLinuxC, now-100); err != nil {
		t.Fatalf("revoke node: %v", err)
	}

	storeSnapshot := func(rec store.SnapshotRecord) {
		t.Helper()
		if err := tw.store.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, rec)
			return err
		}); err != nil {
			t.Fatalf("store snapshot %s: %v", rec.NodeID, err)
		}
	}
	storeMetrics := func(rec store.ReportRecord) {
		t.Helper()
		if err := tw.store.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreMetricsTx(ctx, rec)
			return err
		}); err != nil {
			t.Fatalf("store metrics %s: %v", rec.NodeID, err)
		}
	}
	storeEvents := func(rec store.ReportRecord, events []store.ReportEventRecord) {
		t.Helper()
		if err := tw.store.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreEventsTx(ctx, rec, events)
			return err
		}); err != nil {
			t.Fatalf("store events %s: %v", rec.NodeID, err)
		}
	}
	availabilityOK := map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"}
	availabilityStale := map[string]string{"system": "ok", "services": "partial", "protocols": "unavailable", "traffic": "unavailable", "clients": "unavailable"}
	storeSnapshot(store.SnapshotRecord{NodeID: monLinuxA, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS,
		ReportID: "aaaa1111-1111-4111-8111-aaaaaaaaaaaa", CollectedAt: now - 10, ReceivedAt: now - 9,
		BodySHA256: "sha-linux-a", Payload: monLinuxSnapshot(t, "aaaa1111-1111-4111-8111-aaaaaaaaaaaa", now-10, availabilityOK,
			[]map[string]any{{"name": "sing-box", "state": "active"}},
			[]map[string]any{
				{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": now - 10},
				{"kind": "hysteria2", "inbound_tag": "hy2-in", "state": "up", "reason": "ok", "observed_at": now - 10},
			}, 12.5)})
	storeSnapshot(store.SnapshotRecord{NodeID: monLinuxB, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS,
		ReportID: "bbbb1111-1111-4111-8111-bbbbbbbbbbbb", CollectedAt: now - 10000, ReceivedAt: now - 9999,
		BodySHA256: "sha-linux-b", Payload: monLinuxSnapshot(t, "bbbb1111-1111-4111-8111-bbbbbbbbbbbb", now-10000, availabilityStale,
			[]map[string]any{{"name": "sing-box", "state": "failed"}},
			[]map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "down", "reason": "service_inactive", "observed_at": now - 10000}}, 88.0)})
	storeSnapshot(store.SnapshotRecord{NodeID: monLinuxEB, EventID: monEventB, NodeClass: store.NodeClassLinuxVPS,
		ReportID: "dddd1111-1111-4111-8111-dddddddddddd", CollectedAt: now - 10, ReceivedAt: now - 9,
		BodySHA256: "sha-linux-eb", Payload: monLinuxSnapshot(t, "dddd1111-1111-4111-8111-dddddddddddd", now-10, availabilityOK,
			[]map[string]any{}, []map[string]any{}, 5.0)})

	terminalSelection := func(route any, availability string, reason any, sampledAt int64) map[string]any {
		return map[string]any{"availability": availability, "sampled_at": sampledAt, "route": route, "reason_code": reason}
	}
	terminalActive := func(total any, values map[string]any, availability string, sampledAt int64) map[string]any {
		byRoute := map[string]any{"a_reality": nil, "a_hy2": nil, "b_reality": nil, "b_hy2": nil, "direct": nil, "unknown": nil}
		for key, value := range values {
			byRoute[key] = value
		}
		return map[string]any{"availability": availability, "sampled_at": sampledAt, "total": total, "by_route": byRoute}
	}
	storeSnapshot(store.SnapshotRecord{NodeID: monWinA, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "aaaa2222-2222-4222-8222-aaaaaaaaaaaa", CollectedAt: now - 10, ReceivedAt: now - 9,
		BodySHA256: "sha-win-a", Payload: monWindowsSnapshot(t, "aaaa2222-2222-4222-8222-aaaaaaaaaaaa", now-10,
			terminalSelection("a_reality", "ok", nil, now-10), terminalActive(3, map[string]any{"a_reality": 3}, "ok", now-10))})
	storeSnapshot(store.SnapshotRecord{NodeID: monWinB, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "bbbb2222-2222-4222-8222-bbbbbbbbbbbb", CollectedAt: now - 10, ReceivedAt: now - 9,
		BodySHA256: "sha-win-b", Payload: monWindowsSnapshot(t, "bbbb2222-2222-4222-8222-bbbbbbbbbbbb", now-10,
			terminalSelection("b_hy2", "ok", nil, now-10), terminalActive(2, map[string]any{"a_reality": 2}, "ok", now-10))})

	// Historical observation for the A/B mapping regression: a snapshot captured
	// before the mapping v2 became effective. Historical queries must use this
	// snapshot (not the current one) and the mapping effective at its sampled_at.
	storeSnapshot(store.SnapshotRecord{NodeID: monWinA, EventID: monEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "aaaa2222-2222-4222-8222-aaaaaaaaaaab", CollectedAt: now - 2000, ReceivedAt: now - 1999,
		BodySHA256: "sha-win-a-history", Payload: monWindowsSnapshot(t, "aaaa2222-2222-4222-8222-aaaaaaaaaaab", now-2000,
			terminalSelection("a_reality", "ok", nil, now-2000), terminalActive(4, map[string]any{"a_reality": 4}, "ok", now-2000))})

	// Host counter-epoch change inside the metrics window: the snapshot stream is
	// the only epoch marker (metrics reports do not carry counter_epoch), so the
	// chart/rates must break at this instant.
	storeSnapshot(store.SnapshotRecord{NodeID: monLinuxA, EventID: monEventA, NodeClass: store.NodeClassLinuxVPS,
		ReportID: "aaaa1111-1111-4111-8111-aaaaaaaaaaac", CollectedAt: now - 1950, ReceivedAt: now - 1949,
		BodySHA256: "sha-linux-a-epoch2", Payload: json.RawMessage(`{"v":1,"type":"snapshot","report_id":"aaaa1111-1111-4111-8111-aaaaaaaaaaac","collected_at":` + fmt.Sprint(now-1950) + `,"agent":{"version":"1.1.0","uptime_s":10},"host":{"os":"linux","kernel":"6.8.0","arch":"amd64"},"availability":{"system":"ok","services":"ok","protocols":"ok","traffic":"partial","clients":"unavailable"},"counter_epoch":"0f0c2d7a91b4e6c8a3d1f9052b7e4c6a","system":{"cpu_pct":5.0,"load1":0.1,"mem_total_bytes":1000,"mem_used_bytes":500,"disk_total_bytes":2000,"disk_used_bytes":1000,"net_rx_bytes":1,"net_tx_bytes":2},"services":[{"name":"sing-box","state":"active"}],"protocols":[],"traffic":[],"clients":{"active":null,"tracked":null,"summaries":[]}}`)})

	// Metrics for monLinuxA: four samples with increasing NIC totals, then one
	// counter reset (decrease) to prove the line breaks instead of a fake spike.
	reportBase := now - 2000
	storeMetrics(store.ReportRecord{NodeID: monLinuxA, EventID: monEventA, ReportID: "aaaa3333-3333-4333-8333-aaaaaaaaaaaa",
		CollectedAt: reportBase, ReceivedAt: reportBase + 1, BodySHA256: "sha-metrics-1",
		Payload: monMetricsReport(t, "aaaa3333-3333-4333-8333-aaaaaaaaaaaa", reportBase, []map[string]any{monSample(reportBase, 10, 1000, 2000)})})
	storeMetrics(store.ReportRecord{NodeID: monLinuxA, EventID: monEventA, ReportID: "aaaa3333-3333-4333-8333-aaaaaaaaaaab",
		CollectedAt: reportBase + 60, ReceivedAt: reportBase + 61, BodySHA256: "sha-metrics-2",
		Payload: monMetricsReport(t, "aaaa3333-3333-4333-8333-aaaaaaaaaaab", reportBase+60, []map[string]any{monSample(reportBase+60, 20, 1600, 2600)})})
	storeMetrics(store.ReportRecord{NodeID: monLinuxA, EventID: monEventA, ReportID: "aaaa3333-3333-4333-8333-aaaaaaaaaaac",
		CollectedAt: reportBase + 120, ReceivedAt: reportBase + 121, BodySHA256: "sha-metrics-3",
		Payload: monMetricsReport(t, "aaaa3333-3333-4333-8333-aaaaaaaaaaac", reportBase+120, []map[string]any{monSample(reportBase+120, 15, 300, 400)})})
	// A second node with an observation gap (bucket spacing > 2*900s).
	storeMetrics(store.ReportRecord{NodeID: monLinuxB, EventID: monEventA, ReportID: "bbbb3333-3333-4333-8333-bbbbbbbbbbbb",
		CollectedAt: now - 4000, ReceivedAt: now - 3999, BodySHA256: "sha-metrics-gap-1",
		Payload: monMetricsReport(t, "bbbb3333-3333-4333-8333-bbbbbbbbbbbb", now-4000, []map[string]any{monSample(now-4000, 30, 5000, 6000)})})
	storeMetrics(store.ReportRecord{NodeID: monLinuxB, EventID: monEventA, ReportID: "bbbb3333-3333-4333-8333-bbbbbbbbbbbc",
		CollectedAt: now - 1000, ReceivedAt: now - 999, BodySHA256: "sha-metrics-gap-2",
		Payload: monMetricsReport(t, "bbbb3333-3333-4333-8333-bbbbbbbbbbbc", now-1000, []map[string]any{monSample(now-1000, 35, 5100, 6100)})})

	storeEvents(store.ReportRecord{NodeID: monLinuxA, EventID: monEventA, ReportID: "aaaa4444-4444-4444-8444-aaaaaaaaaaaa",
		CollectedAt: now - 2000, ReceivedAt: now - 1999, BodySHA256: "sha-events-a", Payload: []byte("{}")},
		[]store.ReportEventRecord{{EventID: "aaaa4444-4444-4444-8444-aaaaaaaaaaaa", At: now - 2000,
			Kind: "protocol_outage", Severity: "warning", DetailsJSON: `{"inbound_tag":"vless-in","reason":"timeout"}`}})

	// Config history: a real config update records an effective-dated version row.
	if _, err := tw.store.UpdateNodeConfig(ctx, monLinuxA,
		map[string]bool{"system": true, "services": true, "singbox_api": false, "mihomo_api": false,
			"terminal": false, "events": true, "monitor_export": true},
		[]store.InboundTag{{InboundTag: "vless-in", Kind: "reality"}, {InboundTag: "hy2-in", Kind: "hysteria2"}}, 30, now-500); err != nil {
		t.Fatalf("update node config: %v", err)
	}

	// Route mappings: version 1 before `at`, version 2 after it.
	if err := tw.store.SeedMappingVersionForTest(ctx, monEventA, monWinA, 1, now-3000, "seed",
		map[string]string{"a_reality": monLinuxA, "a_hy2": monLinuxA, "b_reality": monLinuxB, "b_hy2": monLinuxB}, now-3600); err != nil {
		t.Fatalf("create mapping v1: %v", err)
	}
	if err := tw.store.SeedMappingVersionForTest(ctx, monEventA, monWinA, 2, now-500, "seed",
		map[string]string{"b_reality": monLinuxB}, now-1000); err != nil {
		t.Fatalf("create mapping v2: %v", err)
	}

	// Rev-7 traffic observation for monLinuxA.
	up := int64(4096)
	down := int64(8192)
	rate := 128.5
	window := 60.0
	active := int64(2)
	if err := tw.store.SeedTrafficObservationForTest(ctx, store.SnapshotRecord{
		NodeID: monLinuxA, EventID: monEventA, ReportID: "aaaa5555-5555-4555-8555-aaaaaaaaaaaa",
		CollectedAt: now - 5, ReceivedAt: now - 4, BodySHA256: "sha-traffic-a",
		Payload: monLinuxSnapshot(t, "aaaa5555-5555-4555-8555-aaaaaaaaaaaa", now-5, availabilityOK,
			[]map[string]any{{"name": "sing-box", "state": "active"}},
			[]map[string]any{
				{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": now - 5},
				{"kind": "hysteria2", "inbound_tag": "hy2-in", "state": "up", "reason": "ok", "observed_at": now - 5},
			}, 12.5),
		TrafficObservation: &store.TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: strings.Repeat("ab", 16), Sequence: 5,
			ObservedAt: now - 6, CollectedAt: now - 5, ReceivedAt: now - 4, Availability: "ok", Freshness: "fresh",
			ActiveConnections: &active, RateWindowSeconds: &window, CounterScope: "observation_epoch",
			Exactness: "lower_bound", BytesEstimate: 512,
			Inbounds: []store.TrafficInboundRecord{{
				InboundTag: "vless-in", Kind: "reality", ObservedAt: now - 6, Availability: "ok", Quality: "lower_bound",
				UplinkObservedLowerBoundBytes: &up, DownlinkObservedLowerBoundBytes: &down,
				UplinkObservedRateBps: &rate, ActiveConnections: 2,
			}},
		},
	}); err != nil {
		t.Fatalf("seed traffic: %v", err)
	}
	return now
}

func int64ptr(value int64) *int64 { return &value }

func monRequest(t *testing.T, tw *testWeb, path string) (int, map[string]any) {
	t.Helper()
	status, raw := tw.request(t, http.MethodGet, path, "", nil, tw.jwt)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err == nil {
		return status, doc
	}
	return status, map[string]any{"raw": string(raw)}
}

func TestMonitoringRequiresAccessAndSession(t *testing.T) {
	tw := newTestWeb(t)
	seedMonitoringWorld(t, tw)
	for _, path := range []string{
		"/web/api/monitoring/overview?event_id=" + monEventA,
		"/web/api/monitoring/nodes?event_id=" + monEventA,
		"/web/api/monitoring/windows?event_id=" + monEventA,
		"/web/api/monitoring/topology?event_id=" + monEventA,
		"/web/api/monitoring/timeline?event_id=" + monEventA,
	} {
		status, _ := tw.request(t, http.MethodGet, path, "", nil, "")
		if status != http.StatusUnauthorized {
			t.Fatalf("%s without Access JWT status=%d, want 401", path, status)
		}
		status, _ = tw.request(t, http.MethodGet, path, "", nil, tw.jwt)
		if status != http.StatusUnauthorized {
			t.Fatalf("%s without local session status=%d, want 401", path, status)
		}
	}
}

func TestMonitoringOverviewHonestAggregates(t *testing.T) {
	tw := newTestWeb(t)
	now := seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-admin", store.AuthRolePlatformAdmin, nil)

	status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/overview?event_id=%s&from=%d&to=%d",
		monEventA, now-6*3600, now))
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%v", status, doc)
	}
	if basis, _ := doc["coverage_basis"].(string); basis != "current_window" {
		t.Fatalf("live overview coverage_basis = %q", doc["coverage_basis"])
	}
	nodes, _ := doc["nodes"].(map[string]any)
	if nodes["total"].(float64) != 6 || nodes["linux_vps"].(float64) != 3 || nodes["windows_terminal"].(float64) != 3 {
		t.Fatalf("node totals = %v", nodes)
	}
	derived, _ := nodes["derived_status"].(map[string]any)
	if derived["online"].(float64) != 3 || derived["stale"].(float64) != 1 || derived["revoked"].(float64) != 1 || derived["never_reported"].(float64) != 1 {
		t.Fatalf("derived status = %v", derived)
	}
	sources, _ := doc["sources"].([]any)
	if len(sources) != 5 {
		t.Fatalf("sources = %v", sources)
	}
	sourceByKey := map[string]map[string]any{}
	for _, entry := range sources {
		item := entry.(map[string]any)
		sourceByKey[item["source"].(string)] = item
	}
	// Event A has four stored snapshots (two Linux + two Windows); event B is
	// excluded. system=ok for all four, while services mixes ok/partial/unavailable.
	if sourceByKey["system"]["nodes"].(float64) != 4 || sourceByKey["system"]["ok"].(float64) != 4 {
		t.Fatalf("system source aggregate = %v", sourceByKey["system"])
	}
	if sourceByKey["services"]["ok"].(float64) != 1 || sourceByKey["services"]["partial"].(float64) != 1 ||
		sourceByKey["services"]["unavailable"].(float64) != 2 {
		t.Fatalf("services source aggregate = %v", sourceByKey["services"])
	}
	services, _ := doc["services"].([]any)
	if len(services) != 1 {
		t.Fatalf("services = %v", services)
	}
	service := services[0].(map[string]any)
	if service["name"] != "sing-box" || service["active"].(float64) != 1 || service["failed"].(float64) != 1 {
		t.Fatalf("service aggregate = %v", service)
	}
	protocols, _ := doc["protocols"].([]any)
	if len(protocols) != 2 {
		t.Fatalf("protocols = %v", protocols)
	}
	traffic, _ := doc["traffic"].(map[string]any)
	if traffic["nodes_with_observation"].(float64) != 1 || traffic["inbounds_observed"].(float64) != 1 ||
		traffic["fresh"].(float64) != 1 {
		t.Fatalf("traffic summary = %v", traffic)
	}
	windows, _ := doc["windows"].(map[string]any)
	if windows["nodes"].(float64) != 3 || windows["mismatch"].(float64) != 1 ||
		windows["selection_unavailable"].(float64) != 1 {
		t.Fatalf("windows summary = %v", windows)
	}
	selected, _ := windows["selected"].(map[string]any)
	if selected["a_reality"].(float64) != 1 || selected["b_hy2"].(float64) != 1 {
		t.Fatalf("selected distribution = %v", selected)
	}
	active, _ := windows["active"].(map[string]any)
	if active["a_reality"].(float64) != 5 {
		t.Fatalf("active distribution = %v", active)
	}
	if len(doc["recent_events"].([]any)) == 0 {
		t.Fatalf("recent events empty: %v", doc["recent_events"])
	}
	// Honesty: no raw report/payload/credential field may appear in the payload.
	blob, _ := json.Marshal(doc)
	for _, forbidden := range []string{"payload_json", "traffic_observation", "signature", "public_key", "device_salt", "body_sha256"} {
		if strings.Contains(string(blob), forbidden) {
			t.Fatalf("monitoring overview leaked %q: %s", forbidden, blob)
		}
	}
}

func TestMonitoringNodesDetailAndMetrics(t *testing.T) {
	tw := newTestWeb(t)
	now := seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-admin2", store.AuthRolePlatformAdmin, nil)

	status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/nodes?event_id=%s&class=linux_vps", monEventA))
	if status != http.StatusOK {
		t.Fatalf("nodes status=%d body=%v", status, doc)
	}
	if doc["total"].(float64) != 3 {
		t.Fatalf("linux nodes total = %v", doc["total"])
	}
	list, _ := doc["nodes"].([]any)
	var aliasNode map[string]any
	for _, entry := range list {
		node := entry.(map[string]any)
		if node["node_id"] == monLinuxA {
			aliasNode = node
		}
	}
	if aliasNode == nil {
		t.Fatalf("monLinuxA missing from list: %v", list)
	}
	if aliasNode["derived_status"] != "online" || aliasNode["agent_version"] != "1.1.0" {
		t.Fatalf("linux node row = %v", aliasNode)
	}
	services, _ := aliasNode["services"].(map[string]any)
	if services["active"].(float64) != 1 {
		t.Fatalf("node service counts = %v", services)
	}
	protocols, _ := aliasNode["protocols"].(map[string]any)
	if protocols["up"].(float64) != 2 {
		t.Fatalf("node protocol counts = %v", protocols)
	}

	// status filter is honest.
	status, doc = monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/nodes?event_id=%s&status=stale", monEventA))
	if status != http.StatusOK || doc["total"].(float64) != 1 {
		t.Fatalf("stale filter status=%d total=%v", status, doc["total"])
	}

	status, detail := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/nodes/%s?event_id=%s", monLinuxA, monEventA))
	if status != http.StatusOK {
		t.Fatalf("node detail status=%d body=%v", status, detail)
	}
	node := detail["node"].(map[string]any)
	if node["node_id"] != monLinuxA {
		t.Fatalf("node detail node = %v", node)
	}
	snapshot, _ := detail["snapshot"].(map[string]any)
	if snapshot == nil || snapshot["agent_version"] != "1.1.0" {
		t.Fatalf("snapshot projection = %v", snapshot)
	}
	if idx := strings.Index(fmt.Sprint(detail), "traffic_observation"); idx >= 0 {
		t.Fatalf("node detail leaked raw traffic observation")
	}
	if history, _ := detail["config_history"].([]any); len(history) == 0 {
		t.Fatalf("config history empty")
	}

	// Metrics history: bounded points, derived NIC rates, reset marker.
	status, metrics := monRequest(t, tw, fmt.Sprintf(
		"/web/api/monitoring/nodes/%s/metrics?event_id=%s&from=%d&to=%d&step=60", monLinuxA, monEventA, now-3600, now))
	if status != http.StatusOK {
		t.Fatalf("metrics status=%d body=%v", status, metrics)
	}
	points, _ := metrics["points"].([]any)
	if len(points) != 3 {
		t.Fatalf("metrics points = %d: %v", len(points), points)
	}
	second := points[1].(map[string]any)
	if second["net_rx_rate_bps"].(float64) != 10 {
		t.Fatalf("derived rx rate = %v (want 10 B/s)", second["net_rx_rate_bps"])
	}
	third := points[2].(map[string]any)
	if third["reset_before"] != true || third["net_rx_rate_bps"] != nil {
		t.Fatalf("counter reset not marked: %v", third)
	}
	if metrics["step_seconds"].(float64) != 60 {
		t.Fatalf("step = %v", metrics["step_seconds"])
	}
	// Host counter-epoch transition is surfaced (from the snapshot stream) and
	// the affected sample is marked as a reset so no cross-epoch delta is drawn.
	epochChanges, _ := metrics["counter_epoch_changes"].([]any)
	if len(epochChanges) == 0 {
		t.Fatalf("counter epoch change not surfaced: %v", metrics)
	}
	sawEpoch := false
	for _, entry := range points {
		point := entry.(map[string]any)
		if point["counter_epoch"] != nil && point["counter_epoch"] != "" {
			sawEpoch = true
		}
	}
	if !sawEpoch {
		t.Fatalf("metric points missing counter_epoch: %v", points)
	}
	// A 30-day window must stay within the point cap by raising the bucket size
	// (4320 s), not by silently dropping points; truncated=true is surfaced.
	status, wide := monRequest(t, tw, fmt.Sprintf(
		"/web/api/monitoring/nodes/%s/metrics?event_id=%s&from=%d&to=%d", monLinuxA, monEventA, now-30*24*3600, now))
	if status != http.StatusOK {
		t.Fatalf("wide metrics status=%d body=%v", status, wide)
	}
	if wide["step_seconds"].(float64) < 4320 {
		t.Fatalf("wide metrics step = %v, want >= 4320 (30d/600)", wide["step_seconds"])
	}
	if wide["truncated"] != true {
		t.Fatalf("wide metrics did not report truncation")
	}
	if points, _ := wide["points"].([]any); len(points) > 600 {
		t.Fatalf("wide metrics points = %d, want <= 600", len(points))
	}
}

func TestMonitoringWindowsWall(t *testing.T) {
	tw := newTestWeb(t)
	seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-viewer-wall", store.AuthRoleViewer, []string{monEventA})
	status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/windows?event_id=%s", monEventA))
	if status != http.StatusOK {
		t.Fatalf("windows status=%d body=%v", status, doc)
	}
	if doc["total"].(float64) != 3 {
		t.Fatalf("windows total = %v", doc["total"])
	}
	nodes, _ := doc["nodes"].([]any)
	if len(nodes) != 3 {
		t.Fatalf("windows nodes = %v", nodes)
	}
	byID := map[string]map[string]any{}
	for _, entry := range nodes {
		node := entry.(map[string]any)
		byID[node["node_id"].(string)] = node
	}
	wallA := byID[monWinA]
	if wallA["selected_active_mismatch"] != false || wallA["direct"] != false || wallA["route_unbound"] != false {
		t.Fatalf("wall A flags = %v", wallA)
	}
	wallB := byID[monWinB]
	if wallB["selected_active_mismatch"] != true {
		t.Fatalf("wall B mismatch not detected: %v", wallB)
	}
	wallC := byID[monWinC]
	if wallC["source_unavailable"] != true {
		t.Fatalf("wall C should be source_unavailable: %v", wallC)
	}
	summary := doc["summary"].(map[string]any)
	if summary["mismatch"].(float64) != 1 {
		t.Fatalf("wall summary = %v", summary)
	}
}

func TestMonitoringTopologyHistoricalMapping(t *testing.T) {
	tw := newTestWeb(t)
	now := seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-admin3", store.AuthRolePlatformAdmin, nil)

	// Historical topology at now-2000 uses mapping v1 (full A/B binding).
	status, historical := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/topology?event_id=%s&at=%d", monEventA, now-2000))
	if status != http.StatusOK {
		t.Fatalf("historical topology status=%d body=%v", status, historical)
	}
	windows, _ := historical["windows"].([]any)
	var winA map[string]any
	for _, entry := range windows {
		node := entry.(map[string]any)
		if node["node_id"] == monWinA {
			winA = node
		}
	}
	if winA == nil || winA["mapping_version"].(float64) != 1 {
		t.Fatalf("historical mapping not resolved at v1: %v", winA)
	}
	if winA["selection_mapping_version"].(float64) != 1 || winA["active_connections_mapping_version"].(float64) != 1 {
		t.Fatalf("claim-specific mapping versions = %v", winA)
	}
	if winA["observation_at"].(float64) != float64(now-2000) {
		t.Fatalf("historical observation_at leaked current state: %v", winA["observation_at"])
	}
	if winA["selection_sampled_at"].(float64) != float64(now-2000) {
		t.Fatalf("selection sampled_at = %v", winA["selection_sampled_at"])
	}
	edges, _ := historical["edges"].([]any)
	if len(edges) != 4 {
		t.Fatalf("historical edges = %d: %v", len(edges), edges)
	}

	// No-future-leak: the newest stored snapshot is at now-2000 (historical) and
	// now-10 (current), so a query at now-2500 has no observation and must report
	// unavailable instead of substituting the newer current snapshot.
	status, before := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/topology?event_id=%s&at=%d", monEventA, now-2500))
	if status != http.StatusOK {
		t.Fatalf("no-future topology status=%d body=%v", status, before)
	}
	for _, entry := range before["windows"].([]any) {
		node := entry.(map[string]any)
		if node["node_id"] != monWinA {
			continue
		}
		if node["selection_state"] != "unavailable" || node["observation_at"] != nil {
			t.Fatalf("no-future topology leaked a later observation: %v", node)
		}
		if node["selection_mapping_version"].(float64) != 0 {
			t.Fatalf("no-future topology resolved a mapping without observation: %v", node)
		}
	}

	// Current topology uses v2, which only binds b_reality; the A tokens are
	// reported as unmapped (never guessed).
	status, current := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/topology?event_id=%s&at=%d", monEventA, now))
	if status != http.StatusOK {
		t.Fatalf("current topology status=%d body=%v", status, current)
	}
	windows, _ = current["windows"].([]any)
	winA = nil
	for _, entry := range windows {
		node := entry.(map[string]any)
		if node["node_id"] == monWinA {
			winA = node
		}
	}
	if winA["mapping_version"].(float64) != 2 {
		t.Fatalf("current mapping version = %v", winA["mapping_version"])
	}
	unmapped, _ := winA["unmapped_tokens"].([]any)
	if len(unmapped) != 3 {
		t.Fatalf("unmapped tokens = %v", unmapped)
	}
	linux, _ := current["linux"].([]any)
	if len(linux) != 3 {
		t.Fatalf("linux topology nodes = %v", linux)
	}
	// A logical association only; no physical-path claim is present.
	blob, _ := json.Marshal(current)
	for _, forbidden := range []string{"physical", "bandwidth_bytes", "per_terminal_bytes"} {
		if strings.Contains(string(blob), forbidden) {
			t.Fatalf("topology leaked unsupported claim %q", forbidden)
		}
	}
}

func TestMonitoringTimeline(t *testing.T) {
	tw := newTestWeb(t)
	now := seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-admin4", store.AuthRolePlatformAdmin, nil)
	status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/timeline?event_id=%s&from=%d&to=%d&limit=100",
		monEventA, now-6*3600, now))
	if status != http.StatusOK {
		t.Fatalf("timeline status=%d body=%v", status, doc)
	}
	items, _ := doc["items"].([]any)
	types := map[string]bool{}
	derivedGap := false
	for _, entry := range items {
		item := entry.(map[string]any)
		types[item["type"].(string)] = true
		if item["type"] == "observation_gap" {
			if item["derived"] != true || item["source"] != "metrics_cadence" {
				t.Fatalf("observed gap not marked derived: %v", item)
			}
			derivedGap = true
		}
	}
	for _, want := range []string{"agent_event", "config_change", "mapping_change", "node_revoked", "monitor_epoch_reset", "observation_gap"} {
		if !types[want] {
			t.Fatalf("timeline missing %q: types=%v", want, types)
		}
	}
	if !derivedGap {
		t.Fatal("observation gap marker missing")
	}
	// Sorted newest first.
	prev := int64(1 << 62)
	for _, entry := range items {
		at := int64(entry.(map[string]any)["at"].(float64))
		if at > prev {
			t.Fatalf("timeline not sorted desc")
		}
		prev = at
	}
	// Gaps are only derived for windows <= 7 days.
	status, farDoc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/timeline?event_id=%s&from=%d&to=%d&limit=100",
		monEventA, now-20*24*3600, now))
	if status != http.StatusOK {
		t.Fatalf("long timeline status=%d", status)
	}
	for _, entry := range farDoc["items"].([]any) {
		if entry.(map[string]any)["type"] == "observation_gap" {
			t.Fatalf("gap derived outside the bounded 7-day derivation window")
		}
	}
}

func TestMonitoringEventScopeRBAC(t *testing.T) {
	cases := []struct {
		role   string
		scopes []string
	}{
		{role: store.AuthRoleViewer, scopes: []string{monEventA}},
		{role: store.AuthRoleEventAdmin, scopes: []string{monEventA}},
	}
	for _, tcCase := range cases {
		t.Run(tcCase.role, func(t *testing.T) {
			tw := newTestWeb(t)
			seedMonitoringWorld(t, tw)
			trafficUserLogin(t, tw, "mon-scoped", tcCase.role, tcCase.scopes)
			status, doc := monRequest(t, tw, "/web/api/monitoring/overview?event_id="+monEventA)
			if status != http.StatusOK {
				t.Fatalf("in-scope overview status=%d body=%v", status, doc)
			}
			// Out-of-scope event is a consistent 403 on every monitoring route.
			for _, path := range []string{
				"/web/api/monitoring/overview?event_id=" + monEventB,
				"/web/api/monitoring/nodes?event_id=" + monEventB,
				"/web/api/monitoring/windows?event_id=" + monEventB,
				"/web/api/monitoring/topology?event_id=" + monEventB,
				"/web/api/monitoring/timeline?event_id=" + monEventB,
			} {
				status, _ := tw.request(t, http.MethodGet, path, "", nil, tw.jwt)
				if status != http.StatusForbidden {
					t.Fatalf("%s out-of-scope status=%d, want 403", path, status)
				}
			}
			// A node of the other event is not addressable through the allowed event.
			status, _ = tw.request(t, http.MethodGet,
				"/web/api/monitoring/nodes/"+monLinuxEB+"?event_id="+monEventA, "", nil, tw.jwt)
			if status != http.StatusNotFound {
				t.Fatalf("cross-event node status=%d, want 404", status)
			}
		})
	}
}

func TestMonitoringValidationAndBounds(t *testing.T) {
	tw := newTestWeb(t)
	now := seedMonitoringWorld(t, tw)
	trafficUserLogin(t, tw, "mon-bounds", store.AuthRolePlatformAdmin, nil)
	bad := []string{
		"/web/api/monitoring/overview",
		"/web/api/monitoring/overview?event_id=not-a-uuid",
		"/web/api/monitoring/overview?event_id=" + monEventA + "&from=100&to=200&limit=1",
		fmt.Sprintf("/web/api/monitoring/overview?event_id=%s&from=%d&to=%d", monEventA, now-31*24*3600, now),
		"/web/api/monitoring/nodes?event_id=" + monEventA + "&limit=501",
		"/web/api/monitoring/nodes?event_id=" + monEventA + "&offset=-1",
		"/web/api/monitoring/nodes?event_id=" + monEventA + "&class=bogus",
		"/web/api/monitoring/nodes?event_id=" + monEventA + "&status=bogus",
		"/web/api/monitoring/nodes?event_id=" + monEventA + "&search=" + strings.Repeat("x", 200),
		"/web/api/monitoring/timeline?event_id=" + monEventA + "&limit=501",
		"/web/api/monitoring/nodes/" + monLinuxA + "/metrics?event_id=" + monEventA + "&step=7200",
		"/web/api/monitoring/topology?event_id=" + monEventA + "&at=999999999999999",
		"/web/api/monitoring/overview?event_id=" + monEventA + "&unknown_parameter=1",
		"/web/api/monitoring/overview?event_id=" + monEventA + "&from=1&from=2",
	}
	for _, path := range bad {
		status, raw := tw.request(t, http.MethodGet, path, "", nil, tw.jwt)
		if status != http.StatusBadRequest {
			t.Fatalf("%s status=%d body=%s, want 400", path, status, raw)
		}
	}
	// Method and unknown-subpath handling.
	status, _ := tw.request(t, http.MethodPost, "/web/api/monitoring/overview?event_id="+monEventA, "", nil, tw.jwt)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("POST monitoring status=%d, want 405", status)
	}
	status, _ = tw.request(t, http.MethodGet, "/web/api/monitoring/overview/extra?event_id="+monEventA, "", nil, tw.jwt)
	if status != http.StatusNotFound {
		t.Fatalf("unknown monitoring subpath status=%d, want 404", status)
	}
	// A valid bounded request still succeeds.
	status, _ = tw.request(t, http.MethodGet, fmt.Sprintf("/web/api/monitoring/timeline?event_id=%s&from=%d&to=%d&limit=10",
		monEventA, now-3600, now), "", nil, tw.jwt)
	if status != http.StatusOK {
		t.Fatalf("bounded timeline status=%d", status)
	}
}
