package main

// Synthetic UM-D monitoring fixtures for the browser lab. They are contract
// shaped (rev-5 snapshots, rev-6 metrics, rev-7 observations), written through
// the real store with the lab clock, and never contain real data. The lab-only
// ids are also returned from /__lab/state so tests never hard-code them.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// labMonitoringFixtures are the synthetic node ids exposed to the browser lab.
type labMonitoringFixtures struct {
	LinuxOnline        string `json:"linux_online"`
	LinuxStale         string `json:"linux_stale"`
	LinuxRevoked       string `json:"linux_revoked"`
	WindowsBound       string `json:"windows_bound"`
	WindowsMismatch    string `json:"windows_mismatch"`
	WindowsUnavailable string `json:"windows_unavailable"`
	// Protocol traffic fixture metadata (rev-7 observations).
	RealityInbound    string `json:"reality_inbound"`
	HysteriaInbound   string `json:"hysteria_inbound"`
	RealityRateBps    int64  `json:"reality_rate_bps"`
	HysteriaRateBps   int64  `json:"hysteria_rate_bps"`
	TrafficEpochOne   string `json:"traffic_epoch_one"`
	TrafficEpochTwo   string `json:"traffic_epoch_two"`
	TrafficObservedAt int64  `json:"traffic_observed_at"`
	// Historical observation/mapping fixture (T1-T4 browser regression).
	HistoryWindows string `json:"history_windows"`
	HistoryLinux   string `json:"history_linux"`
	HistoryT1      int64  `json:"history_t1"`
	HistoryT2      int64  `json:"history_t2"`
	HistoryT3      int64  `json:"history_t3"`
}

func seedMonitoringFixtures(ctx context.Context, st *store.Store, now int64, eventID string) (*labMonitoringFixtures, error) {
	fixtures := &labMonitoringFixtures{
		LinuxOnline:        "e2e00001-1111-4111-8111-e2e000000001",
		LinuxStale:         "e2e00002-1111-4111-8111-e2e000000002",
		LinuxRevoked:       "e2e00003-1111-4111-8111-e2e000000003",
		WindowsBound:       "e2e00004-2222-4222-8222-e2e000000004",
		WindowsMismatch:    "e2e00005-2222-4222-8222-e2e000000005",
		WindowsUnavailable: "e2e00006-2222-4222-8222-e2e000000006",
	}
	recent := now - 10
	stale := now - 3*3600
	nodes := []store.Node{
		{NodeID: fixtures.LinuxOnline, EventID: eventID, NodeClass: store.NodeClassLinuxVPS,
			State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: fixtures.LinuxStale, EventID: eventID, NodeClass: store.NodeClassLinuxVPS,
			State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &stale},
		{NodeID: fixtures.LinuxRevoked, EventID: eventID, NodeClass: store.NodeClassLinuxVPS,
			State: store.NodeActive, CreatedAt: now - 86400},
		{NodeID: fixtures.WindowsBound, EventID: eventID, NodeClass: store.NodeClassWindowsTerminal,
			State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: fixtures.WindowsMismatch, EventID: eventID, NodeClass: store.NodeClassWindowsTerminal,
			State: store.NodeActive, CreatedAt: now - 86400, LastSeenAt: &recent},
		{NodeID: fixtures.WindowsUnavailable, EventID: eventID, NodeClass: store.NodeClassWindowsTerminal,
			State: store.NodeActive, CreatedAt: now - 86400},
	}
	for _, node := range nodes {
		if err := st.CreateNode(ctx, node); err != nil {
			return nil, fmt.Errorf("seed node: %w", err)
		}
		if err := st.SeedNodeConfigForTest(ctx, node.NodeID, node.CreatedAt); err != nil {
			return nil, fmt.Errorf("seed node config: %w", err)
		}
	}
	if err := st.RevokeNode(ctx, fixtures.LinuxRevoked, now-120); err != nil {
		return nil, fmt.Errorf("revoke node: %w", err)
	}

	// A real config update creates an effective-dated config history row.
	if _, err := st.UpdateNodeConfig(ctx, fixtures.LinuxOnline,
		map[string]bool{"system": true, "services": true, "singbox_api": false, "mihomo_api": false,
			"terminal": false, "events": true, "monitor_export": true},
		[]store.InboundTag{{InboundTag: "vless-in", Kind: "reality"}, {InboundTag: "hy2-in", Kind: "hysteria2"}},
		30, now-300); err != nil {
		return nil, fmt.Errorf("update node config: %w", err)
	}

	storeSnapshot := func(rec store.SnapshotRecord) error {
		return st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, rec)
			return err
		})
	}
	linuxOK, err := json.Marshal(map[string]any{
		"v": 1, "type": "snapshot", "report_id": "e2e10001-1111-4111-8111-e2e000000011",
		"collected_at": now - 10,
		"agent":        map[string]any{"version": "1.1.0", "uptime_s": 7200},
		"host":         map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
		"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok",
			"traffic": "partial", "clients": "unavailable"},
		"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system": map[string]any{
			"cpu_pct": 12.5, "load1": 0.42, "mem_total_bytes": int64(4294967296),
			"mem_used_bytes": int64(1610612736), "disk_total_bytes": int64(42949672960),
			"disk_used_bytes": int64(10737418240), "net_rx_bytes": int64(123456789),
			"net_tx_bytes": int64(987654321),
		},
		"services": []map[string]any{{"name": "sing-box", "state": "active"}},
		"protocols": []map[string]any{
			{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": now - 10},
			{"kind": "hysteria2", "inbound_tag": "hy2-in", "state": "up", "reason": "ok", "observed_at": now - 10},
		},
		"traffic": []any{},
		"clients": map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
	})
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: fixtures.LinuxOnline, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, ReportID: "e2e10001-1111-4111-8111-e2e000000011",
		CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-e2e-linux-ok", Payload: linuxOK}); err != nil {
		return nil, fmt.Errorf("store linux snapshot: %w", err)
	}
	linuxStale, err := json.Marshal(map[string]any{
		"v": 1, "type": "snapshot", "report_id": "e2e10002-1111-4111-8111-e2e000000012",
		"collected_at": stale,
		"agent":        map[string]any{"version": "1.0.9", "uptime_s": 600},
		"host":         map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
		"availability": map[string]string{"system": "ok", "services": "partial", "protocols": "unavailable",
			"traffic": "unavailable", "clients": "unavailable"},
		"counter_epoch": "7a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system": map[string]any{
			"cpu_pct": 88.0, "load1": 3.1, "mem_total_bytes": int64(2147483648),
			"mem_used_bytes": int64(1932735283), "disk_total_bytes": int64(21474836480),
			"disk_used_bytes": int64(20401094656), "net_rx_bytes": int64(1),
			"net_tx_bytes": int64(2),
		},
		"services": []map[string]any{{"name": "sing-box", "state": "failed"}},
		"protocols": []map[string]any{
			{"kind": "reality", "inbound_tag": "vless-in", "state": "down", "reason": "service_inactive", "observed_at": stale},
		},
		"traffic": []any{},
		"clients": map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
	})
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: fixtures.LinuxStale, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, ReportID: "e2e10002-1111-4111-8111-e2e000000012",
		CollectedAt: stale, ReceivedAt: stale + 1, BodySHA256: "sha-e2e-linux-stale", Payload: linuxStale}); err != nil {
		return nil, fmt.Errorf("store stale snapshot: %w", err)
	}

	windowsPayload := func(reportID string, collectedAt int64, selection, active map[string]any) ([]byte, error) {
		return json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": reportID, "collected_at": collectedAt,
			"agent": map[string]any{"version": "1.1.0", "uptime_s": 7200},
			"host":  map[string]any{"os": "windows", "kernel": "10.0.26100", "arch": "amd64"},
			"availability": map[string]string{"system": "ok", "services": "unavailable", "protocols": "unavailable",
				"traffic": "unavailable", "clients": "unavailable"},
			"counter_epoch": "9a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{
				"cpu_pct": nil, "load1": nil, "mem_total_bytes": nil, "mem_used_bytes": nil,
				"disk_total_bytes": nil, "disk_used_bytes": nil, "net_rx_bytes": nil, "net_tx_bytes": nil,
			},
			"services":  []any{},
			"protocols": []any{},
			"traffic":   []any{},
			"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
			"terminal":  map[string]any{"selection": selection, "active_connections": active},
		})
	}
	selectionOK := map[string]any{"availability": "ok", "sampled_at": now - 10,
		"route": "a_reality", "reason_code": nil}
	activeOK := map[string]any{"availability": "ok", "sampled_at": now - 10, "total": 3,
		"by_route": map[string]any{"a_reality": 3, "a_hy2": 0, "b_reality": 0, "b_hy2": 0, "direct": 0, "unknown": 0}}
	boundPayload, err := windowsPayload("e2e10004-2222-4222-8222-e2e000000014", now-10, selectionOK, activeOK)
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: fixtures.WindowsBound, EventID: eventID,
		NodeClass: store.NodeClassWindowsTerminal, ReportID: "e2e10004-2222-4222-8222-e2e000000014",
		CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-e2e-win-bound", Payload: boundPayload}); err != nil {
		return nil, fmt.Errorf("store windows snapshot: %w", err)
	}
	selectionMismatch := map[string]any{"availability": "ok", "sampled_at": now - 10,
		"route": "b_hy2", "reason_code": nil}
	activeMismatch := map[string]any{"availability": "ok", "sampled_at": now - 10, "total": 2,
		"by_route": map[string]any{"a_reality": 2, "a_hy2": 0, "b_reality": 0, "b_hy2": 0, "direct": 0, "unknown": 0}}
	mismatchPayload, err := windowsPayload("e2e10005-2222-4222-8222-e2e000000015", now-10, selectionMismatch, activeMismatch)
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: fixtures.WindowsMismatch, EventID: eventID,
		NodeClass: store.NodeClassWindowsTerminal, ReportID: "e2e10005-2222-4222-8222-e2e000000015",
		CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-e2e-win-mismatch", Payload: mismatchPayload}); err != nil {
		return nil, fmt.Errorf("store windows mismatch snapshot: %w", err)
	}

	// Metrics: one report per minute for the online node, plus a sparse pair for
	// the stale node so the derived observation gap is visible.
	storeMetrics := func(rec store.ReportRecord) error {
		return st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreMetricsTx(ctx, rec)
			return err
		})
	}
	for index := 0; index < 10; index++ {
		at := now - 600 + int64(index*60)
		reportID := fmt.Sprintf("e2e20000-1111-4111-8111-e2e%011d", index+1)
		payload, err := json.Marshal(map[string]any{
			"v": 1, "type": "metrics", "report_id": reportID, "collected_at": at,
			"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok",
				"traffic": "unavailable", "clients": "unavailable"},
			"samples": []map[string]any{{
				"at": at, "cpu_pct": float64(10 + index), "load1": 0.4,
				"mem_used_bytes": int64(1500000000 + index*1000), "disk_used_bytes": int64(9000000000),
				"net_rx_bytes_total": int64(1000000 + index*600000), "net_tx_bytes_total": int64(2000000 + index*600000),
				"active_connections": 3,
			}},
		})
		if err != nil {
			return nil, err
		}
		if err := storeMetrics(store.ReportRecord{NodeID: fixtures.LinuxOnline, EventID: eventID,
			ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-e2e-metrics",
			Payload: payload}); err != nil {
			return nil, fmt.Errorf("store metrics: %w", err)
		}
	}
	for index, at := range []int64{now - 4000, now - 1000} {
		reportID := fmt.Sprintf("e2e20001-1111-4111-8111-e2e%011d", index+1)
		payload, err := json.Marshal(map[string]any{
			"v": 1, "type": "metrics", "report_id": reportID, "collected_at": at,
			"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok",
				"traffic": "unavailable", "clients": "unavailable"},
			"samples": []map[string]any{{
				"at": at, "cpu_pct": 30.0, "load1": 0.8,
				"mem_used_bytes": int64(1700000000), "disk_used_bytes": int64(9000000000),
				"net_rx_bytes_total": int64(5000000), "net_tx_bytes_total": int64(6000000),
				"active_connections": 1,
			}},
		})
		if err != nil {
			return nil, err
		}
		if err := storeMetrics(store.ReportRecord{NodeID: fixtures.LinuxStale, EventID: eventID,
			ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-e2e-metrics-stale",
			Payload: payload}); err != nil {
			return nil, fmt.Errorf("store stale metrics: %w", err)
		}
	}

	// One normalized agent event for the timeline.
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.StoreEventsTx(ctx,
			store.ReportRecord{NodeID: fixtures.LinuxOnline, EventID: eventID,
				ReportID: "e2e30000-1111-4111-8111-e2e000000021", CollectedAt: now - 600,
				ReceivedAt: now - 599, BodySHA256: "sha-e2e-events", Payload: []byte("{}")},
			[]store.ReportEventRecord{{
				EventID: "e2e30000-1111-4111-8111-e2e000000021", At: now - 600,
				Kind: "protocol_outage", Severity: "warning",
				DetailsJSON: `{"inbound_tag":"vless-in","reason":"timeout"}`,
			}})
		return err
	}); err != nil {
		return nil, fmt.Errorf("store events: %w", err)
	}

	// Two immutable mapping versions: an immediate one before the window and a
	// narrower one that leaves the A tokens unmapped.
	if err := st.SeedMappingVersionForTest(ctx, eventID, fixtures.WindowsBound, 1, now-1800, "e2e-harness",
		map[string]string{
			"a_reality": fixtures.LinuxOnline, "a_hy2": fixtures.LinuxOnline,
			"b_reality": fixtures.LinuxStale, "b_hy2": fixtures.LinuxStale,
		}, now-3600); err != nil {
		return nil, fmt.Errorf("seed mapping v1: %w", err)
	}
	if err := st.SeedMappingVersionForTest(ctx, eventID, fixtures.WindowsBound, 2, now-300, "e2e-harness",
		map[string]string{"b_reality": fixtures.LinuxStale, "b_hy2": fixtures.LinuxStale}, now-1200); err != nil {
		return nil, fmt.Errorf("seed mapping v2: %w", err)
	}

	// One rev-7 observation so the traffic panel/timeline has honest metadata.
	uplink := int64(4096)
	downlink := int64(8192)
	rate := 128.5
	window := 60.0
	active := int64(2)
	if err := st.SeedTrafficObservationForTest(ctx, store.SnapshotRecord{
		NodeID: fixtures.LinuxOnline, EventID: eventID, ReportID: "e2e40000-1111-4111-8111-e2e000000031",
		CollectedAt: now - 240, ReceivedAt: now - 239, BodySHA256: "sha-e2e-traffic", Payload: linuxOK,
		TrafficObservation: &store.TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: strings.Repeat("ab", 16), Sequence: 5,
			ObservedAt: now - 241, CollectedAt: now - 240, ReceivedAt: now - 239, Availability: "ok",
			Freshness: "fresh", ActiveConnections: &active, RateWindowSeconds: &window,
			CounterScope: "observation_epoch", Exactness: "lower_bound", BytesEstimate: 512,
			Inbounds: []store.TrafficInboundRecord{{
				InboundTag: "vless-in", Kind: "reality", ObservedAt: now - 241, Availability: "ok",
				Quality: "lower_bound", UplinkObservedLowerBoundBytes: &uplink,
				DownlinkObservedLowerBoundBytes: &downlink, UplinkObservedRateBps: &rate, ActiveConnections: 2,
			}},
		},
	}); err != nil {
		return nil, fmt.Errorf("seed traffic: %w", err)
	}

	// ---- Protocol traffic fixtures (Reality + Hysteria2, epochs + stale) ----
	fixtures.RealityInbound = "vless-in"
	fixtures.HysteriaInbound = "hy2-in"
	fixtures.RealityRateBps = 2048
	fixtures.HysteriaRateBps = 4096
	fixtures.TrafficEpochOne = strings.Repeat("ab", 16)
	fixtures.TrafficEpochTwo = strings.Repeat("cd", 16)
	fixtures.TrafficObservedAt = now - 30
	seedTraffic := func(nodeID, reportID, tag, kind, epoch string, observedAt, sequence, upRate, downRate int64) error {
		uplink := int64(10000 + observedAt%1000)
		downlink := int64(20000 + observedAt%1000)
		rate := float64(upRate)
		downRateValue := float64(downRate)
		windowSeconds := 60.0
		active := int64(3)
		return st.SeedTrafficObservationForTest(ctx, store.SnapshotRecord{
			NodeID: nodeID, EventID: eventID, ReportID: reportID, CollectedAt: observedAt + 1,
			ReceivedAt: observedAt + 2, BodySHA256: "sha-" + reportID, Payload: linuxOK,
			TrafficObservation: &store.TrafficObservationRecord{
				Source: "monitor_readonly_export", SourceEpoch: epoch, Sequence: sequence,
				ObservedAt: observedAt, CollectedAt: observedAt + 1, ReceivedAt: observedAt + 2,
				Availability: "ok", Freshness: "fresh", ActiveConnections: &active,
				RateWindowSeconds: &windowSeconds, CounterScope: "observation_epoch",
				Exactness: "lower_bound", BytesEstimate: 512,
				Inbounds: []store.TrafficInboundRecord{{
					InboundTag: tag, Kind: kind, ObservedAt: observedAt, Availability: "ok",
					Quality: "lower_bound", UplinkObservedLowerBoundBytes: &uplink,
					DownlinkObservedLowerBoundBytes: &downlink,
					UplinkObservedRateBps:           &rate, DownlinkObservedRateBps: &downRateValue,
					ActiveConnections: 3,
				}},
			},
		})
	}
	// Reality: two rows in the first epoch, then a third row in a new epoch so the
	// chart must break the line and the UI must show an epoch marker.
	for index, observedAt := range []int64{now - 180, now - 120} {
		if err := seedTraffic(fixtures.LinuxOnline, fmt.Sprintf("e2e40001-1111-4111-8111-e2e%011d", index+1),
			fixtures.RealityInbound, "reality", fixtures.TrafficEpochOne, observedAt, int64(index+10),
			1024+int64(index)*1024, 2048+int64(index)*2048); err != nil {
			return nil, fmt.Errorf("seed reality traffic: %w", err)
		}
	}
	if err := seedTraffic(fixtures.LinuxOnline, "e2e40001-1111-4111-8111-e2e000000003",
		fixtures.RealityInbound, "reality", fixtures.TrafficEpochTwo, now-60, 20, fixtures.RealityRateBps, 8192); err != nil {
		return nil, fmt.Errorf("seed reality epoch traffic: %w", err)
	}
	// Hysteria2 on a second node with its own inbound tag.
	if err := seedTraffic(fixtures.LinuxStale, "e2e40002-1111-4111-8111-e2e000000001",
		fixtures.HysteriaInbound, "hysteria2", fixtures.TrafficEpochOne, now-45, 1, fixtures.HysteriaRateBps, 16384); err != nil {
		return nil, fmt.Errorf("seed hysteria2 traffic: %w", err)
	}

	// ---- Historical snapshot/mapping fixtures for the T1-T4 browser lab ----
	fixtures.HistoryWindows = "e2e00007-2222-4222-8222-e2e000000007"
	fixtures.HistoryLinux = fixtures.LinuxOnline
	fixtures.HistoryT1 = now - 7200
	fixtures.HistoryT2 = now - 3600
	fixtures.HistoryT3 = now - 1800
	historyNode := store.Node{NodeID: fixtures.HistoryWindows, EventID: eventID,
		NodeClass: store.NodeClassWindowsTerminal, State: store.NodeActive, CreatedAt: now - 86400,
		LastSeenAt: &recent}
	if err := st.CreateNode(ctx, historyNode); err != nil {
		return nil, fmt.Errorf("seed history node: %w", err)
	}
	if err := st.SeedNodeConfigForTest(ctx, historyNode.NodeID, historyNode.CreatedAt); err != nil {
		return nil, fmt.Errorf("seed history node config: %w", err)
	}
	historicalWindows := func(reportID string, collectedAt int64, selectionRoute string, selectionSampledAt int64,
		activeToken string, activeSampledAt int64) ([]byte, error) {
		return windowsPayload(reportID, collectedAt, map[string]any{
			"availability": "ok", "sampled_at": selectionSampledAt, "route": selectionRoute, "reason_code": nil,
		}, map[string]any{
			"availability": "ok", "sampled_at": activeSampledAt, "total": 2,
			"by_route": map[string]any{"a_reality": nil, "a_hy2": nil, "b_reality": nil, "b_hy2": nil,
				"direct": nil, "unknown": nil, activeToken: 2},
		})
	}
	historyPayloads := []struct {
		reportID    string
		collectedAt int64
		selection   string
		selectionAt int64
		activeToken string
		activeAt    int64
	}{
		{"e2e10007-2222-4222-8222-e2e000000071", fixtures.HistoryT1, "a_reality", fixtures.HistoryT1, "a_reality", fixtures.HistoryT1},
		{"e2e10007-2222-4222-8222-e2e000000072", fixtures.HistoryT2, "b_hy2", fixtures.HistoryT2, "a_reality", fixtures.HistoryT2},
		{"e2e10007-2222-4222-8222-e2e000000073", fixtures.HistoryT3, "a_reality", fixtures.HistoryT1, "a_reality", fixtures.HistoryT3},
	}
	for index, entry := range historyPayloads {
		payload, err := historicalWindows(entry.reportID, entry.collectedAt, entry.selection, entry.selectionAt,
			entry.activeToken, entry.activeAt)
		if err != nil {
			return nil, err
		}
		if err := storeSnapshot(store.SnapshotRecord{NodeID: historyNode.NodeID, EventID: eventID,
			NodeClass: store.NodeClassWindowsTerminal, ReportID: entry.reportID, CollectedAt: entry.collectedAt,
			ReceivedAt: entry.collectedAt + 1, BodySHA256: "sha-e2e-history-win-" + fmt.Sprint(index), Payload: payload}); err != nil {
			return nil, fmt.Errorf("store history windows snapshot: %w", err)
		}
	}
	currentHistoryPayload, err := historicalWindows("e2e10007-2222-4222-8222-e2e000000074", now-10,
		"b_reality", now-10, "b_reality", now-10)
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: historyNode.NodeID, EventID: eventID,
		NodeClass: store.NodeClassWindowsTerminal, ReportID: "e2e10007-2222-4222-8222-e2e000000074",
		CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-e2e-history-win-current",
		Payload: currentHistoryPayload}); err != nil {
		return nil, fmt.Errorf("store history current snapshot: %w", err)
	}
	if err := st.SeedMappingVersionForTest(ctx, eventID, fixtures.HistoryWindows, 1, fixtures.HistoryT1-600,
		"e2e-harness", map[string]string{
			"a_reality": fixtures.LinuxOnline, "a_hy2": fixtures.LinuxOnline,
			"b_reality": fixtures.LinuxStale, "b_hy2": fixtures.LinuxStale,
		}, fixtures.HistoryT1-1200); err != nil {
		return nil, fmt.Errorf("seed history mapping v1: %w", err)
	}
	if err := st.SeedMappingVersionForTest(ctx, eventID, fixtures.HistoryWindows, 2, fixtures.HistoryT2,
		"e2e-harness", map[string]string{
			"b_reality": fixtures.LinuxStale, "b_hy2": fixtures.LinuxStale,
		}, fixtures.HistoryT1); err != nil {
		return nil, fmt.Errorf("seed history mapping v2: %w", err)
	}
	// Historical rev-7 traffic observation exactly at T1: a historical traffic
	// panel must use this row (512 B/s), never the current 2 KiB/s observation.
	if err := seedTraffic(fixtures.LinuxOnline, "e2e40003-1111-4111-8111-e2e000000001",
		fixtures.RealityInbound, "reality", fixtures.TrafficEpochOne, fixtures.HistoryT1, 1, 512, 1024); err != nil {
		return nil, fmt.Errorf("seed historical traffic: %w", err)
	}

	// A historical Linux snapshot with a distinct CPU value proves the node
	// detail page does not use the current snapshot for a historical instant.
	historyLinuxPayload, err := json.Marshal(map[string]any{
		"v": 1, "type": "snapshot", "report_id": "e2e10008-1111-4111-8111-e2e000000081",
		"collected_at": fixtures.HistoryT1,
		"agent":        map[string]any{"version": "1.1.0", "uptime_s": 7200},
		"host":         map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
		"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok",
			"traffic": "partial", "clients": "unavailable"},
		"counter_epoch": "1a0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system": map[string]any{
			"cpu_pct": 7.5, "load1": 0.2, "mem_total_bytes": int64(4294967296),
			"mem_used_bytes": int64(1073741824), "disk_total_bytes": int64(42949672960),
			"disk_used_bytes": int64(10737418240), "net_rx_bytes": int64(1), "net_tx_bytes": int64(2),
		},
		"services":  []map[string]any{{"name": "sing-box", "state": "active"}},
		"protocols": []map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": fixtures.HistoryT1}},
		"traffic":   []any{},
		"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
	})
	if err != nil {
		return nil, err
	}
	if err := storeSnapshot(store.SnapshotRecord{NodeID: fixtures.LinuxOnline, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, ReportID: "e2e10008-1111-4111-8111-e2e000000081",
		CollectedAt: fixtures.HistoryT1, ReceivedAt: fixtures.HistoryT1 + 1,
		BodySHA256: "sha-e2e-history-linux", Payload: historyLinuxPayload}); err != nil {
		return nil, fmt.Errorf("store historical linux snapshot: %w", err)
	}

	_ = time.Now // keep the import explicit for future fixture timestamps
	return fixtures, nil
}
