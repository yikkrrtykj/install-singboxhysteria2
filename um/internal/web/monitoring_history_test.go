package web_test

// UM-D D-F2 deterministic historical-regression suite (T1-T4).
//
// These tests exercise the real SQLite store and the real Web handler:
//
//	T1: start with a Windows selection of A-Reality;
//	T2: switch the selection to B-Hysteria2;
//	T3: an A/B route-mapping version changes between the two observations;
//	T4: the node is revoked afterwards.
//
// They prove that a historical query never uses a later snapshot, never uses a
// mapping version that was not yet effective at the observation's own sampled_at
// (selection and active connections are resolved independently), and never
// substitutes current state for historically unavailable state.

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

const (
	historyEventA = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	historyLinuxA = "eeeeeeee-1111-4111-8111-eeeeeeeeeeee"
	historyLinuxB = "eeeeeeee-2222-4222-8222-eeeeeeeeeeee"
	historyWin    = "eeeeeeee-3333-4333-8333-eeeeeeeeeeee"
)

func seedHistoryWorld(t *testing.T, tw *testWeb) (now int64) {
	t.Helper()
	ctx := context.Background()
	now = time.Now().Unix()
	*tw.clock = time.Unix(now, 0)
	base := now - 10000
	t1 := base + 1000 // T1 observation (A-Reality)
	t2 := base + 2000 // T2 observation (B-Hysteria2)
	t3 := base + 3000 // T3 observation: selection sampled at T1, active at T3
	_ = t3
	if _, err := tw.store.CreateEvent(ctx, historyEventA, "History Event", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	created := now - 86400
	for _, node := range []store.Node{
		{NodeID: historyLinuxA, EventID: historyEventA, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: created, LastSeenAt: &created},
		{NodeID: historyLinuxB, EventID: historyEventA, NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: created, LastSeenAt: &created},
		{NodeID: historyWin, EventID: historyEventA, NodeClass: store.NodeClassWindowsTerminal, State: store.NodeActive, CreatedAt: created, LastSeenAt: &created},
	} {
		if err := tw.store.CreateNode(ctx, node); err != nil {
			t.Fatalf("create node %s: %v", node.NodeID, err)
		}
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
	// Linux snapshots: t1 (CPU 11), t2 (CPU 22) and a later current one (CPU 99)
	// that must never leak into historical answers.
	for index, collected := range []int64{t1, t2, now - 10} {
		cpu := float64(11 + index*11)
		if index == 2 {
			cpu = 99
		}
		storeSnapshot(store.SnapshotRecord{NodeID: historyLinuxA, EventID: historyEventA, NodeClass: store.NodeClassLinuxVPS,
			ReportID: fmt.Sprintf("eeee1000-1111-4111-8111-eeeeeeeeee%02d", index), CollectedAt: collected,
			ReceivedAt: collected + 1, BodySHA256: fmt.Sprintf("sha-history-linux-%d", index),
			Payload: monLinuxSnapshot(t, fmt.Sprintf("eeee1000-1111-4111-8111-eeeeeeeeee%02d", index), collected,
				map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"},
				[]map[string]any{{"name": "sing-box", "state": "active"}},
				[]map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": collected}},
				cpu)})
	}
	// Windows observations:
	//   t1: selection a_reality sampled t1, active a_reality sampled t1
	//   t2: selection b_hy2 sampled t2, active a_reality sampled t2
	//   t3: selection sampled t1 but active sampled t3 (mapping changed between)
	makeSelection := func(route string, sampledAt int64) map[string]any {
		return map[string]any{"availability": "ok", "sampled_at": sampledAt, "route": route, "reason_code": nil}
	}
	makeActive := func(token string, count any, sampledAt int64) map[string]any {
		byRoute := map[string]any{"a_reality": nil, "a_hy2": nil, "b_reality": nil, "b_hy2": nil, "direct": nil, "unknown": nil}
		byRoute[token] = count
		return map[string]any{"availability": "ok", "sampled_at": sampledAt, "total": count, "by_route": byRoute}
	}
	storeSnapshot(store.SnapshotRecord{NodeID: historyWin, EventID: historyEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "eeee2000-3333-4333-8333-eeeeeeeeee01", CollectedAt: t1, ReceivedAt: t1 + 1, BodySHA256: "sha-history-win-t1",
		Payload: monWindowsSnapshot(t, "eeee2000-3333-4333-8333-eeeeeeeeee01", t1,
			makeSelection("a_reality", t1), makeActive("a_reality", 3, t1))})
	storeSnapshot(store.SnapshotRecord{NodeID: historyWin, EventID: historyEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "eeee2000-3333-4333-8333-eeeeeeeeee02", CollectedAt: t2, ReceivedAt: t2 + 1, BodySHA256: "sha-history-win-t2",
		Payload: monWindowsSnapshot(t, "eeee2000-3333-4333-8333-eeeeeeeeee02", t2,
			makeSelection("b_hy2", t2), makeActive("a_reality", 2, t2))})
	storeSnapshot(store.SnapshotRecord{NodeID: historyWin, EventID: historyEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "eeee2000-3333-4333-8333-eeeeeeeeee03", CollectedAt: t3, ReceivedAt: t3 + 1, BodySHA256: "sha-history-win-t3",
		Payload: monWindowsSnapshot(t, "eeee2000-3333-4333-8333-eeeeeeeeee03", t3,
			makeSelection("a_reality", t1), makeActive("a_reality", 5, t3))})
	// A current snapshot (later than every query in this test) proves historical
	// queries cannot see it.
	storeSnapshot(store.SnapshotRecord{NodeID: historyWin, EventID: historyEventA, NodeClass: store.NodeClassWindowsTerminal,
		ReportID: "eeee2000-3333-4333-8333-eeeeeeeeee04", CollectedAt: now - 10, ReceivedAt: now - 9, BodySHA256: "sha-history-win-now",
		Payload: monWindowsSnapshot(t, "eeee2000-3333-4333-8333-eeeeeeeeee04", now-10,
			makeSelection("b_reality", now-10), makeActive("b_reality", 9, now-10))})
	// Route mapping: v1 (all four tokens) effective before T1; v2 (B tokens only)
	// effective between T1 and T3.
	if err := tw.store.SeedMappingVersionForTest(ctx, historyEventA, historyWin, 1, t1-500, "history-test",
		map[string]string{
			"a_reality": historyLinuxA, "a_hy2": historyLinuxA,
			"b_reality": historyLinuxB, "b_hy2": historyLinuxB,
		}, t1-1000); err != nil {
		t.Fatalf("seed mapping v1: %v", err)
	}
	if err := tw.store.SeedMappingVersionForTest(ctx, historyEventA, historyWin, 2, t2, "history-test",
		map[string]string{"b_reality": historyLinuxB, "b_hy2": historyLinuxB}, t1); err != nil {
		t.Fatalf("seed mapping v2: %v", err)
	}
	return now
}

func historyTopologyWindow(t *testing.T, tw *testWeb, at int64, nodeID string) map[string]any {
	t.Helper()
	status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/topology?event_id=%s&at=%d", historyEventA, at))
	if status != http.StatusOK {
		t.Fatalf("topology at %d status=%d body=%v", at, status, doc)
	}
	for _, entry := range doc["windows"].([]any) {
		node := entry.(map[string]any)
		if node["node_id"] == nodeID {
			return node
		}
	}
	t.Fatalf("node %s missing from topology at %d", nodeID, at)
	return nil
}

func TestMonitoringHistoryT1T4(t *testing.T) {
	tw := newTestWeb(t)
	now := seedHistoryWorld(t, tw)
	trafficUserLogin(t, tw, "history-admin", store.AuthRolePlatformAdmin, nil)
	base := now - 10000
	t1 := base + 1000
	t2 := base + 2000
	t3 := base + 3000

	t.Run("T1 A-Reality selection resolves v1 and never uses later snapshots", func(t *testing.T) {
		node := historyTopologyWindow(t, tw, t1, historyWin)
		if node["selected_route"] != "a_reality" {
			t.Fatalf("T1 selected route = %v", node["selected_route"])
		}
		if node["selection_mapping_version"].(float64) != 1 || node["active_connections_mapping_version"].(float64) != 1 {
			t.Fatalf("T1 mapping versions = %v", node)
		}
		if node["observation_at"].(float64) != float64(t1) {
			t.Fatalf("T1 observation = %v, want %d", node["observation_at"], t1)
		}
		if node["existed_at"] != true {
			t.Fatalf("T1 existed_at = %v", node["existed_at"])
		}
	})

	t.Run("T2 B-Hysteria2 selection resolves v2", func(t *testing.T) {
		node := historyTopologyWindow(t, tw, t2, historyWin)
		if node["selected_route"] != "b_hy2" {
			t.Fatalf("T2 selected route = %v", node["selected_route"])
		}
		if node["selection_mapping_version"].(float64) != 2 {
			t.Fatalf("T2 selection mapping = %v", node["selection_mapping_version"])
		}
		// The active observation is still a_reality (sampled at t2), so the active
		// claim resolves the same v2 mapping but keeps its own observed token.
		active := node["active_by_route"].(map[string]any)
		if active["a_reality"].(float64) != 2 {
			t.Fatalf("T2 active a_reality = %v", active["a_reality"])
		}
	})

	t.Run("T3 selection/active across a mapping change resolve independently", func(t *testing.T) {
		node := historyTopologyWindow(t, tw, t3, historyWin)
		// Snapshot at t3: selection sampled_at=t1 (v1), active sampled_at=t3 (v2).
		if node["selection_mapping_version"].(float64) != 1 {
			t.Fatalf("T3 selection mapping = %v, want v1 (sampled at T1)", node["selection_mapping_version"])
		}
		if node["active_connections_mapping_version"].(float64) != 2 {
			t.Fatalf("T3 active mapping = %v, want v2 (sampled at T3)", node["active_connections_mapping_version"])
		}
		if node["selection_sampled_at"].(float64) != float64(t1) {
			t.Fatalf("T3 selection sampled_at = %v", node["selection_sampled_at"])
		}
		if node["active_connections_sampled_at"].(float64) != float64(t3) {
			t.Fatalf("T3 active sampled_at = %v", node["active_connections_sampled_at"])
		}
	})

	t.Run("T4 revoked node is unavailable after revocation, historical before", func(t *testing.T) {
		ctx := context.Background()
		revokedAt := base + 4000
		if err := tw.store.RevokeNode(ctx, historyWin, revokedAt); err != nil {
			t.Fatalf("revoke node: %v", err)
		}
		before := historyTopologyWindow(t, tw, base+3500, historyWin)
		if before["existed_at"] != true || before["selected_route"] != "a_reality" {
			t.Fatalf("pre-revoke topology = %v", before)
		}
		after := historyTopologyWindow(t, tw, revokedAt+10, historyWin)
		if after["existed_at"] != false {
			t.Fatalf("post-revoke existed_at = %v", after["existed_at"])
		}
		if after["selection_state"] != "unavailable" || after["observation_at"] != nil {
			t.Fatalf("post-revoke topology must not present an observation: %v", after)
		}
		if after["selection_mapping_version"].(float64) != 0 {
			t.Fatalf("post-revoke mapping version = %v", after["selection_mapping_version"])
		}
	})
}

func TestMonitoringHistoryNodeDetailNoFutureLeak(t *testing.T) {
	tw := newTestWeb(t)
	now := seedHistoryWorld(t, tw)
	trafficUserLogin(t, tw, "history-admin2", store.AuthRolePlatformAdmin, nil)
	base := now - 10000
	t1 := base + 1000
	t2 := base + 2000

	read := func(at int64) map[string]any {
		t.Helper()
		status, doc := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/nodes/%s?event_id=%s&at=%d", historyLinuxA, historyEventA, at))
		if status != http.StatusOK {
			t.Fatalf("node detail at %d status=%d body=%v", at, status, doc)
		}
		return doc
	}
	detailT1 := read(t1)
	if detailT1["snapshot_is_historical"] != true {
		t.Fatalf("historical node detail not marked: %v", detailT1["snapshot_is_historical"])
	}
	if detailT1["observation_at"].(float64) != float64(t1) {
		t.Fatalf("T1 node observation = %v", detailT1["observation_at"])
	}
	snapshot := detailT1["snapshot"].(map[string]any)
	system := snapshot["system"].(map[string]any)
	if system["cpu_pct"].(float64) != 11 {
		t.Fatalf("T1 snapshot cpu = %v, want 11 (no future leak)", system["cpu_pct"])
	}
	detailT2 := read(t2)
	if detailT2["observation_at"].(float64) != float64(t2) {
		t.Fatalf("T2 node observation = %v", detailT2["observation_at"])
	}
	if detailT2["snapshot"].(map[string]any)["system"].(map[string]any)["cpu_pct"].(float64) != 22 {
		t.Fatalf("T2 snapshot cpu wrong")
	}
	// Before the first stored observation: the node existed, but the snapshot
	// must be honestly unavailable instead of using a later/current snapshot.
	early := read(base)
	if early["snapshot"] != nil {
		t.Fatalf("pre-observation node detail must not expose a later snapshot: %v", early["snapshot"])
	}
	if early["observation_at"] != nil {
		t.Fatalf("pre-observation observation_at = %v", early["observation_at"])
	}
	if early["existed_at"] != true {
		t.Fatalf("existing node reported non-existent: %v", early["existed_at"])
	}
	// Before node registration the current node record must not stand in for the
	// historical state: the node did not exist and has no snapshot.
	beforeReg := read(base - 90000)
	if beforeReg["existed_at"] != false {
		t.Fatalf("pre-registration node existed_at = %v", beforeReg["existed_at"])
	}
	if beforeReg["snapshot"] != nil || beforeReg["observation_at"] != nil {
		t.Fatalf("pre-registration current state leaked: snapshot=%v observation_at=%v",
			beforeReg["snapshot"], beforeReg["observation_at"])
	}
	// Windows wall historical selection/log timestamps are as-of, not current.
	// Historical overview reports as-of coverage/freshness and never claims
	// current-window basis for a past window.
	if status, overview := monRequest(t, tw,
		fmt.Sprintf("/web/api/monitoring/overview?event_id=%s&from=%d&to=%d", historyEventA, t1-3600, t1)); status != http.StatusOK {
		t.Fatalf("historical overview status=%d body=%v", status, overview)
	} else if basis, _ := overview["coverage_basis"].(string); basis != "as_of" {
		t.Fatalf("historical overview coverage_basis = %v", overview["coverage_basis"])
	} else if coverage, _ := overview["coverage"].(map[string]any); coverage != nil {
		if reported, _ := coverage["reported_in_window"].(float64); reported <= 0 {
			t.Fatalf("historical overview reported_in_window = %v", coverage["reported_in_window"])
		}
	}
	status, wall := monRequest(t, tw, fmt.Sprintf("/web/api/monitoring/windows?event_id=%s&at=%d", historyEventA, t1))
	if status != http.StatusOK {
		t.Fatalf("historical wall status=%d body=%v", status, wall)
	}
	for _, entry := range wall["nodes"].([]any) {
		node := entry.(map[string]any)
		if node["node_id"] != historyWin {
			continue
		}
		if node["observation_at"].(float64) != float64(t1) {
			t.Fatalf("historical wall observation = %v", node["observation_at"])
		}
		selection := node["selection"].(map[string]any)
		if selection["sampled_at"].(float64) != float64(t1) || selection["route"] != "a_reality" {
			t.Fatalf("historical wall selection = %v", selection)
		}
	}
}
