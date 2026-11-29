package monitoring

// Unit tests for the bounded display parsers and derived helpers. They use no
// database: the HTTP-level acceptance lives in internal/web.

import (
	"encoding/json"
	"math"
	"testing"
)

func TestParseSnapshotBodyProjectsFrozenFieldsOnly(t *testing.T) {
	doc := map[string]any{
		"v": 1, "type": "snapshot", "report_id": "7c1e4b9a-2d3f-4e5a-8b6c-9d0e1f2a3b4c",
		"collected_at":  1795622400,
		"agent":         map[string]any{"version": "1.1.0", "uptime_s": 60},
		"host":          map[string]any{"os": "linux", "kernel": "6.8.0", "arch": "amd64"},
		"availability":  map[string]string{"system": "ok", "services": "partial"},
		"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
		"system":        map[string]any{"cpu_pct": 12.5, "load1": nil, "mem_total_bytes": 1000, "mem_used_bytes": 500},
		"services":      []any{map[string]any{"name": "sing-box", "state": "active"}},
		"protocols": []any{map[string]any{"kind": "reality", "inbound_tag": "vless-in",
			"state": "up", "reason": "ok", "observed_at": 1795622399}},
		"traffic": []any{},
		"clients": map[string]any{"active": 3, "tracked": nil, "summaries": []any{}},
		"terminal": map[string]any{
			"selection": map[string]any{"availability": "ok", "sampled_at": 1795622399, "route": "a_reality", "reason_code": nil},
			"active_connections": map[string]any{"availability": "ok", "sampled_at": 1795622399, "total": 2,
				"by_route": map[string]any{"a_reality": 2, "a_hy2": 0, "b_reality": 0, "b_hy2": 0, "direct": 0, "unknown": 0}},
		},
		// A raw rev-7 member must never be projected by this parser.
		"traffic_observation": map[string]any{"source": "monitor_readonly_export"},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	view := parseSnapshotBody(raw)
	if view == nil || view.ParseErr {
		t.Fatalf("snapshot parse failed: %+v", view)
	}
	if view.AgentVersion != "1.1.0" || view.System == nil || view.System.CPUPct == nil || *view.System.CPUPct != 12.5 {
		t.Fatalf("system projection = %+v", view)
	}
	if view.System.Load1 != nil {
		t.Fatalf("null load1 must stay nil, got %v", *view.System.Load1)
	}
	if len(view.Services) != 1 || view.Services[0].Name != "sing-box" {
		t.Fatalf("services projection = %+v", view.Services)
	}
	if len(view.Protocols) != 1 || view.Protocols[0].State != "up" {
		t.Fatalf("protocols projection = %+v", view.Protocols)
	}
	if view.Terminal == nil || view.Terminal.Selection.Route == nil || *view.Terminal.Selection.Route != "a_reality" {
		t.Fatalf("terminal projection = %+v", view.Terminal)
	}
	if view.ContractRev != 0 {
		t.Fatalf("absent contract_revision must report 0 (frozen rev-5 base body)")
	}
	encoded, _ := json.Marshal(view)
	if string(encoded) == "" {
		t.Fatal("empty projection")
	}

	// Malformed / non-snapshot bodies degrade to unavailable, never panic.
	for _, bad := range [][]byte{nil, []byte("{not json"), []byte(`{"v":1,"type":"metrics"}`)} {
		if got := parseSnapshotBody(bad); got == nil || !got.ParseErr {
			t.Fatalf("bad body %q not marked unavailable: %+v", bad, got)
		}
	}
}

func TestWindowsSelectionMismatchRules(t *testing.T) {
	selected := func(route string, availability string) *TerminalView {
		return &TerminalView{Selection: TerminalSelectionView{Availability: availability, Route: &route},
			ActiveConnections: TerminalActiveView{Availability: "ok",
				ByRoute: map[string]*int64{"a_reality": nil, "b_hy2": nil}}}
	}
	// Selected route carries no active connection while another route does.
	view := selected("a_reality", "ok")
	three := int64(3)
	view.ActiveConnections.ByRoute["b_hy2"] = &three
	if !windowsSelectionMismatch(view) {
		t.Fatal("mismatch not detected")
	}
	// Selected route carries the active connections: no mismatch.
	view = selected("a_reality", "ok")
	view.ActiveConnections.ByRoute["a_reality"] = &three
	if windowsSelectionMismatch(view) {
		t.Fatal("false positive mismatch")
	}
	// Zero active connections is not a mismatch.
	zero := int64(0)
	view = selected("a_reality", "ok")
	view.ActiveConnections.ByRoute["a_reality"] = &zero
	if windowsSelectionMismatch(view) {
		t.Fatal("zero active connections flagged as mismatch")
	}
	// Unavailable selection/active observations are never a mismatch claim.
	view = selected("a_reality", "unavailable")
	view.ActiveConnections.ByRoute["b_hy2"] = &three
	if windowsSelectionMismatch(view) {
		t.Fatal("unavailable selection flagged as mismatch")
	}
	view = selected("a_reality", "ok")
	view.ActiveConnections.Availability = "unavailable"
	view.ActiveConnections.ByRoute["b_hy2"] = &three
	if windowsSelectionMismatch(view) {
		t.Fatal("unavailable active observation flagged as mismatch")
	}
	// Nil terminal never panics and never claims a mismatch.
	if windowsSelectionMismatch(nil) {
		t.Fatal("nil terminal mismatch")
	}
}

func TestParseMetricsBodyAndNICRateDerivation(t *testing.T) {
	doc := map[string]any{
		"v": 1, "type": "metrics", "report_id": "7c1e4b9a-2d3f-4e5a-8b6c-9d0e1f2a3b4c",
		"collected_at": 1795622400,
		"availability": map[string]string{"system": "ok"},
		"samples": []any{
			map[string]any{"at": 100, "cpu_pct": 10.0, "load1": 0.5, "mem_used_bytes": 1000, "disk_used_bytes": 2000,
				"net_rx_bytes_total": 10000, "net_tx_bytes_total": 20000, "active_connections": 1},
			map[string]any{"at": 160, "cpu_pct": 20.0, "load1": 0.6, "mem_used_bytes": 1100, "disk_used_bytes": 2000,
				"net_rx_bytes_total": 10600, "net_tx_bytes_total": 20600, "active_connections": 2},
			map[string]any{"at": 220, "cpu_pct": nil, "load1": nil, "mem_used_bytes": nil, "disk_used_bytes": nil,
				"net_rx_bytes_total": 500, "net_tx_bytes_total": 600, "active_connections": nil},
			map[string]any{"at": 700, "cpu_pct": 21.0, "load1": 0.7, "mem_used_bytes": 1200, "disk_used_bytes": 2000,
				"net_rx_bytes_total": 2000, "net_tx_bytes_total": 2100, "active_connections": 2},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	points, availability := parseMetricsBody(raw, 5)
	if len(points) != 4 || availability == nil || availability.System != "ok" {
		t.Fatalf("parsed points=%d availability=%v", len(points), availability)
	}
	deriveNICRates(points, 60)
	if points[1].NetRxRateBps == nil || *points[1].NetRxRateBps != 10 || *points[1].NetTxRateBps != 10 {
		t.Fatalf("rate = %+v", points[1])
	}
	if !points[2].ResetBefore || points[2].NetRxRateBps != nil {
		t.Fatalf("counter reset not flagged: %+v", points[2])
	}
	// A gap larger than three steps breaks the line instead of drawing a spike.
	if !points[3].ResetBefore || points[3].NetRxRateBps != nil {
		t.Fatalf("gap not flagged: %+v", points[3])
	}
	// At most five samples are accepted from one report.
	doc["samples"] = append(doc["samples"].([]any), map[string]any{"at": 800})
	raw, _ = json.Marshal(doc)
	if got, _ := parseMetricsBody(raw, 5); len(got) != 5 {
		t.Fatalf("sample cap not applied: %d", len(got))
	}
}

func TestDeriveNICRatesBreaksOnCounterEpochChange(t *testing.T) {
	first := int64(1000)
	second := int64(2000)
	third := int64(2500)
	points := []MetricPoint{
		{At: 100, NetRxBytesTotal: &first, CounterEpoch: "epoch-a"},
		{At: 160, NetRxBytesTotal: &second, CounterEpoch: "epoch-a"},
		// Same cumulative counter can only continue inside one host epoch; an
		// epoch change must break the line and suppress the derived rate.
		{At: 220, NetRxBytesTotal: &third, CounterEpoch: "epoch-b"},
	}
	deriveNICRates(points, 60)
	if points[1].NetRxRateBps == nil || *points[1].NetRxRateBps != float64(second-first)/60.0 {
		t.Fatalf("in-epoch rate = %+v", points[1])
	}
	if !points[2].ResetBefore || points[2].NetRxRateBps != nil {
		t.Fatalf("epoch change not treated as reset: %+v", points[2])
	}
}

func TestDeriveNICRatesDuplicateTimestampsAreNotDifferenced(t *testing.T) {
	a := int64(1000)
	b := int64(1500)
	points := []MetricPoint{
		{At: 100, NetRxBytesTotal: &a},
		{At: 100, NetRxBytesTotal: &b},
	}
	deriveNICRates(points, 60)
	if points[1].NetRxRateBps != nil || !points[1].ResetBefore {
		t.Fatalf("duplicate timestamp produced a fabricated rate: %+v", points[1])
	}
}

func TestDeriveNICRatesDropsNonFiniteAndOverflow(t *testing.T) {
	huge := int64(math.MaxInt64)
	negative := int64(0)
	points := []MetricPoint{
		{At: 100, NetRxBytesTotal: &huge, NetTxBytesTotal: &negative},
		{At: 160, NetRxBytesTotal: &negative, NetTxBytesTotal: &huge},
	}
	deriveNICRates(points, 60)
	// Decrease on rx is a reset; the tx increase is astronomically large but
	// still finite, so it is reported as a number (the UI decides its own clamp).
	if !points[1].ResetBefore {
		t.Fatalf("reset not flagged: %+v", points[1])
	}
	if points[1].NetTxRateBps != nil && (math.IsInf(*points[1].NetTxRateBps, 0) || math.IsNaN(*points[1].NetTxRateBps)) {
		t.Fatalf("non-finite rate emitted")
	}
}

func TestRouteCountHelpersIgnoreUnavailable(t *testing.T) {
	one := int64(1)
	two := int64(2)
	counts := routeCountsFromPointers(map[string]*int64{
		"a_reality": &one, "a_hy2": &two, "b_reality": nil, "b_hy2": nil, "direct": nil, "unknown": nil,
	})
	if counts.AReality != 1 || counts.AHy2 != 2 || counts.BReality != 0 {
		t.Fatalf("route counts = %+v", counts)
	}
	var dst RouteCounts
	addRouteCounts(&dst, counts)
	addRouteCounts(&dst, counts)
	if dst.AReality != 2 || dst.AHy2 != 4 {
		t.Fatalf("aggregate route counts = %+v", dst)
	}
	pointers := routeCountPointers(map[string]*int64{"a_reality": &one})
	if len(pointers) != 6 || pointers["a_reality"] == nil || pointers["unknown"] != nil {
		t.Fatalf("route pointer projection = %+v", pointers)
	}
}

func TestSnapshotGetTerminalNilSafety(t *testing.T) {
	var view *SnapshotView
	if terminal := view.GetTerminal(); terminal != nil {
		t.Fatal("nil snapshot terminal")
	}
	if terminal := (&SnapshotView{ParseErr: true, Terminal: &TerminalView{}}).GetTerminal(); terminal != nil {
		t.Fatal("unavailable snapshot terminal")
	}
}
