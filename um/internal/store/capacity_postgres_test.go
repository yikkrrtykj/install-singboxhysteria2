//go:build linux || windows || darwin

package store

// E1 capacity measurement on PostgreSQL (UM-E).
//
// The SQLite basis (5 GiB active / 10 GiB overlap, rev-5 ≈13.5 GiB worst case,
// rev-7 1.40 GiB stable / 3.10 GiB churn, combined ≈16.6 GiB) is a PLANNING
// model, not a measurement — and it is SUPERSEDED for PostgreSQL by the dated
// amendment `docs/um/um-127/15-postgresql-capacity-amendment.md` (32 GiB active /
// 64 GiB combined). It is kept in this comment only because the numbers below
// were taken while it was still the basis; do not read them against it. PostgreSQL stores the same logical rows with
// different physical overhead (24-byte tuple headers, page fill factor, TOAST,
// WAL, index bloat), so the number must be measured, not extrapolated.
//
// This test seeds a realistic dataset through the REAL store API and reports
// PostgreSQL physical sizes per table (heap + indexes + TOAST) from the catalog.
// It is opt-in because it writes hundreds of thousands of rows:
//
//	UM_E_CAPACITY=1
//	UM_TEST_POSTGRES_DSN=postgres://...
//
// It does NOT claim a capacity PASS. It produces the measured bytes per class
// that the E1 model needs, and it fails only if the measurement itself is
// impossible (e.g. sizes come back as zero).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPostgresCapacityMeasurement(t *testing.T) {
	if os.Getenv("UM_E_CAPACITY") != "1" {
		t.Skip("UM_E_CAPACITY not set: PostgreSQL capacity measurement NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("PostgreSQL capacity measurement requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()

	// Dataset: 2 events, 150 active nodes (100 Linux + 50 Windows), 30 days of
	// snapshots at a 60 s planning cadence is far too large for a test run, so the
	// snapshot population uses a documented, clearly-labelled subset and the
	// per-row cost is reported so the full month can be projected explicitly.
	const (
		events      = 2
		linuxNodes  = 100
		winNodes    = 50
		snapshotDay = 1 // snapshots for one day only (see projection below)
		metricsPer  = 96
	)
	// cadenceS defaults to the 60 s planning cadence; UM_E_CAPACITY_CADENCE lets the
	// SAME harness measure a candidate cadence (120 / 300 s), so the capacity decision
	// rests on measurement rather than extrapolation.
	cadenceS := 60
	if raw := strings.TrimSpace(os.Getenv("UM_E_CAPACITY_CADENCE")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			cadenceS = parsed
		}
	}
	eventIDs := []string{
		"ca000000-1111-4111-8111-000000000001",
		"ca000000-2222-4222-8222-000000000002",
	}
	for _, eventID := range eventIDs {
		if _, err := st.CreateEvent(ctx, eventID, "Capacity "+eventID[:8], now-40*86400); err != nil {
			t.Fatalf("create event: %v", err)
		}
	}
	type nodeSpec struct{ id, class string }
	var nodes []nodeSpec
	mk := func(prefix, eventID, class string, index int) {
		// prefix already carries the UUIDv4 shape (8-4-4-8) up to the last group.
		id := fmt.Sprintf("%s%012d", prefix, index)
		if err := st.CreateNode(ctx, Node{NodeID: id, EventID: eventID, NodeClass: class,
			State: NodeActive, CreatedAt: now - 30*86400}); err != nil {
			t.Fatalf("create node: %v", err)
		}
		nodes = append(nodes, nodeSpec{id: id, class: class})
	}
	for i := 0; i < linuxNodes; i++ {
		mk("ca000000-1000-4000-8000-", eventIDs[i%events], NodeClassLinuxVPS, i)
	}
	for i := 0; i < winNodes; i++ {
		mk("ca000000-2000-4000-8000-", eventIDs[i%events], NodeClassWindowsTerminal, i)
	}

	snapshotPayload := func(index int, at int64) []byte {
		body, _ := json.Marshal(map[string]any{
			"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("cap%05d-4444-4444-8444-%012d", index, at),
			"collected_at":  at,
			"agent":         map[string]any{"version": "1.1.0", "uptime_s": 86400},
			"host":          map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
			"availability":  map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"},
			"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
			"system": map[string]any{"cpu_pct": 12.5, "load1": 0.42, "mem_total_bytes": int64(4294967296),
				"mem_used_bytes": int64(1610612736), "disk_total_bytes": int64(42949672960),
				"disk_used_bytes": int64(10737418240), "net_rx_bytes": int64(123456789), "net_tx_bytes": int64(987654321)},
			"services":  []map[string]any{{"name": "sing-box", "state": "active"}},
			"protocols": []map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": at}},
			"traffic":   []any{},
			"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
		})
		return body
	}
	// One day of snapshots per node at the planning cadence.
	perNode := int64(86400 / cadenceS)
	start := now - 86400
	snapshots := 0
	for index, node := range nodes {
		eventID := eventIDs[index%events]
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for seq := int64(0); seq < perNode*snapshotDay; seq++ {
				at := start + seq*int64(cadenceS)
				reportID := fmt.Sprintf("cap%05d-5555-4555-8555-%012d", index, seq)
				if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: node.id, EventID: eventID,
					NodeClass: node.class, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
					BodySHA256: "sha-cap", Payload: snapshotPayload(index, at)}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed snapshots for %s: %v", node.id, err)
		}
		snapshots += int(perNode * snapshotDay)
	}
	// Metrics history for 10 nodes.
	for index := 0; index < 10; index++ {
		node := nodes[index]
		eventID := eventIDs[index%events]
		if err := st.WithTx(ctx, func(tx *Tx) error {
			for seq := 0; seq < metricsPer; seq++ {
				at := start + int64(seq*900)
				reportID := fmt.Sprintf("cap%05d-6666-4666-8666-%012d", index, seq)
				payload, _ := json.Marshal(map[string]any{
					"v": 1, "type": "metrics", "report_id": reportID, "collected_at": at,
					"availability": map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "unavailable", "clients": "unavailable"},
					"samples": []map[string]any{{"at": at, "cpu_pct": 20.0, "load1": 0.5,
						"mem_used_bytes": int64(1600000000), "disk_used_bytes": int64(9000000000),
						"net_rx_bytes_total": int64(1000000 + seq*6000), "net_tx_bytes_total": int64(2000000 + seq*6000),
						"active_connections": 3}},
				})
				if _, err := tx.StoreMetricsTx(ctx, ReportRecord{NodeID: node.id, EventID: eventID,
					ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
					BodySHA256: "sha-cap-metrics", Payload: payload}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed metrics: %v", err)
		}
	}

	sizes, err := st.TableSizes(ctx)
	if err != nil {
		t.Fatalf("table sizes: %v", err)
	}
	var total int64
	keys := make([]string, 0, len(sizes))
	for name := range sizes {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	t.Logf("PostgreSQL physical size per table (heap + indexes + TOAST):")
	for _, name := range keys {
		t.Logf("  %-32s %12d bytes (%6.2f MiB)", name, sizes[name], float64(sizes[name])/(1<<20))
		total += sizes[name]
	}
	if total <= 0 {
		t.Fatal("measured total size is zero; the measurement did not run")
	}
	var dbSize int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT pg_database_size(current_database())`).Scan(&dbSize); err != nil {
		t.Fatalf("database size: %v", err)
	}
	t.Logf("sum(table sizes) = %d bytes (%.2f MiB); pg_database_size = %d bytes (%.2f MiB)",
		total, float64(total)/(1<<20), dbSize, float64(dbSize)/(1<<20))

	// Per-row cost for the dominant class, so a full month can be projected
	// explicitly instead of guessed.
	if snapshots > 0 {
		snapshotBytes := sizes["snapshots"]
		perRow := float64(snapshotBytes) / float64(snapshots)
		monthRows := float64(len(nodes)) * float64(86400/cadenceS) * 30
		t.Logf("snapshots: rows=%d bytes=%d per_row=%.1f B; 30-day projection at %ds cadence for %d nodes = %.1f rows ≈ %.2f GiB",
			snapshots, snapshotBytes, perRow, cadenceS, len(nodes), monthRows,
			monthRows*perRow/(1<<30))
	}
	t.Logf("NOTE: this is a MEASURED SAMPLE with an explicit projection, not a full 30-day capacity PASS.")
}

var _ = strings.TrimSpace
