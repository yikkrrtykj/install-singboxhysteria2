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

	windowsPayload := func(reportID string, selection, active map[string]any) ([]byte, error) {
		return json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": reportID, "collected_at": now - 10,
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
	boundPayload, err := windowsPayload("e2e10004-2222-4222-8222-e2e000000014", selectionOK, activeOK)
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
	mismatchPayload, err := windowsPayload("e2e10005-2222-4222-8222-e2e000000015", selectionMismatch, activeMismatch)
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
		CollectedAt: now - 5, ReceivedAt: now - 4, BodySHA256: "sha-e2e-traffic", Payload: []byte("{}"),
		TrafficObservation: &store.TrafficObservationRecord{
			Source: "monitor_readonly_export", SourceEpoch: strings.Repeat("ab", 16), Sequence: 5,
			ObservedAt: now - 6, CollectedAt: now - 5, ReceivedAt: now - 4, Availability: "ok",
			Freshness: "fresh", ActiveConnections: &active, RateWindowSeconds: &window,
			CounterScope: "observation_epoch", Exactness: "lower_bound", BytesEstimate: 512,
			Inbounds: []store.TrafficInboundRecord{{
				InboundTag: "vless-in", Kind: "reality", ObservedAt: now - 6, Availability: "ok",
				Quality: "lower_bound", UplinkObservedLowerBoundBytes: &uplink,
				DownlinkObservedLowerBoundBytes: &downlink, UplinkObservedRateBps: &rate, ActiveConnections: 2,
			}},
		},
	}); err != nil {
		return nil, fmt.Errorf("seed traffic: %w", err)
	}

	_ = time.Now // keep the import explicit for future fixture timestamps
	return fixtures, nil
}
