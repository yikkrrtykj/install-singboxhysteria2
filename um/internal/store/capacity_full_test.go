//go:build linux || windows || darwin

package store

// E1 — the FULL 30-day dataset, MEASURED end to end (no projection).
//
// Every capacity number so far was a 1-day sample with an explicit projection. A
// projection is honest, but it is not the same thing as storing the month. This test
// stores the WHOLE 30-day window at a chosen cadence and reads the resulting sizes
// directly, so the number is data, not arithmetic.
//
// Cost: it writes millions of rows, so it is opt-in and expects a database with room.
// At 120 s / 150 nodes that is 3.24 M snapshots (~3.7 GiB measured).
//
//	UM_E_CAPACITY_FULL=1
//	UM_E_CAPACITY_CADENCE=<seconds>       (default 120)
//	UM_E_CAPACITY_NODES=<n>               (default 150)
//	UM_E_CAPACITY_DAYS=<n>                (default 30)

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPostgresCapacityFullThirtyDays stores the complete planning window and measures
// the result, so the capacity figure is observed rather than extrapolated.
func TestPostgresCapacityFullThirtyDays(t *testing.T) {
	if os.Getenv("UM_E_CAPACITY_FULL") != "1" {
		t.Skip("UM_E_CAPACITY_FULL not set: full 30-day capacity measurement NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	cadence := envIntDefault("UM_E_CAPACITY_CADENCE", 120)
	nodeCount := envIntDefault("UM_E_CAPACITY_NODES", 150)
	days := envIntDefault("UM_E_CAPACITY_DAYS", 30)
	if cadence <= 0 || nodeCount <= 0 || days <= 0 {
		t.Fatal("invalid measurement parameters")
	}

	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	windowStart := now - int64(days)*86400
	eventID := "f0000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Full30", windowStart); err != nil {
		t.Fatalf("create event: %v", err)
	}

	rowsPerNode := int64(days) * int64(86400/cadence)
	t.Logf("storing %d nodes x %d days @ %ds = %d snapshots (%d per node)",
		nodeCount, days, cadence, int64(nodeCount)*rowsPerNode, rowsPerNode)

	const batch = 2000 // bounded transaction per node-chunk
	started := time.Now()
	for n := 0; n < nodeCount; n++ {
		nodeID := fmt.Sprintf("f0%06d-2222-4222-8222-%012d", n, n)
		if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: windowStart}); err != nil {
			t.Fatalf("create node: %v", err)
		}
		// Seed OLDEST FIRST: StoreSnapshotTx applies only newer-than-latest snapshots.
		var seq int64
		for seq < rowsPerNode {
			upto := seq + batch
			if upto > rowsPerNode {
				upto = rowsPerNode
			}
			if err := st.WithTx(ctx, func(tx *Tx) error {
				for ; seq < upto; seq++ {
					at := windowStart + seq*int64(cadence)
					reportID := fmt.Sprintf("f0%06d-3333-4333-8333-%012d", n, seq)
					body := fullThirtyDayPayload(n, at)
					if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{
						NodeID: nodeID, EventID: eventID, NodeClass: NodeClassLinuxVPS,
						ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
						BodySHA256: fmt.Sprintf("%064d", n*1_000_000+int(seq)),
						Payload:    body}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("seed node %d: %v", n, err)
			}
			if n%25 == 0 {
				t.Logf("  progress: %d/%d nodes, %d snapshots, elapsed %s",
					n+1, nodeCount, int64(n+1)*rowsPerNode, time.Since(started).Round(time.Second))
			}
		}
	}

	var stored int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM snapshots WHERE event_id = `+fullPlaceholder(1), eventID).Scan(&stored); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	expected := int64(nodeCount) * rowsPerNode
	if stored != expected {
		t.Fatalf("stored %d snapshots, expected %d", stored, expected)
	}

	size := func(relation string) int64 {
		t.Helper()
		var bytes int64
		if err := st.DBForTest().QueryRowContext(ctx, `
			SELECT pg_total_relation_size(c.oid)
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = $1 AND n.nspname = current_schema()`, relation).Scan(&bytes); err != nil {
			t.Fatalf("size %s: %v", relation, err)
		}
		return bytes
	}
	var dbSize int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT pg_database_size(current_database())`).Scan(&dbSize); err != nil {
		t.Fatalf("db size: %v", err)
	}
	snapshotsBytes := size("snapshots")
	perRow := float64(snapshotsBytes) / float64(stored)
	snapshotsGiB := float64(snapshotsBytes) / (1 << 30)

	t.Logf("")
	t.Logf("FULL 30-DAY RESULT (stored, not projected):")
	t.Logf("  nodes=%d days=%d cadence=%ds", nodeCount, days, cadence)
	t.Logf("  snapshots rows = %d (all present)", stored)
	t.Logf("  snapshots physical size = %.2f GiB", snapshotsGiB)
	t.Logf("  per row = %.1f B", perRow)
	t.Logf("  whole database (all Center tables) = %.2f GiB", float64(dbSize)/(1<<30))
	t.Logf("  ingest duration = %s", time.Since(started).Round(time.Second))

	// This is the number the Owner decision needs: the ACTUAL month, measured.
	//
	// It must be an ASSERTION, not a log line. The whole point of this test is the
	// question "does the frozen 5 GiB active basis hold at this cadence?"; a version
	// that only prints the verdict would stay green through a regression to >5 GiB.
	//
	// UM_E_CAPACITY_EXPECT lets the caller declare which answer is expected, so the
	// same harness can VERIFY a PASS cadence (120/300 s) or VERIFY a known FAIL cadence
	// (60 s) instead of degenerating into a print statement:
	//     UM_E_CAPACITY_EXPECT=pass  (default) -> must be <= 5 GiB
	//     UM_E_CAPACITY_EXPECT=fail           -> must be  > 5 GiB
	const activeBasisGiB = 5.0
	expect := "pass"
	if raw := strings.ToUpper(strings.TrimSpace(os.Getenv("UM_E_CAPACITY_EXPECT"))); raw != "" {
		expect = strings.ToLower(raw)
	}
	fits := snapshotsGiB <= activeBasisGiB
	switch expect {
	case "pass":
		if !fits {
			t.Fatalf("VERDICT: snapshots need %.2f GiB at %d s cadence, which EXCEEDS the "+
				"frozen %.0f GiB active basis; this cadence does not satisfy the basis",
				snapshotsGiB, cadence, activeBasisGiB)
		}
	case "fail":
		if fits {
			t.Fatalf("VERDICT: expected this cadence to EXCEED the %.0f GiB basis, but it "+
				"measured %.2f GiB; the recorded capacity FAIL no longer reproduces",
				activeBasisGiB, snapshotsGiB)
		}
	default:
		t.Fatalf("UM_E_CAPACITY_EXPECT must be 'pass' or 'fail', got %q", expect)
	}
	t.Logf("  VERDICT (%s, asserted): %.2f GiB vs the frozen %.0f GiB active basis",
		expect, snapshotsGiB, activeBasisGiB)
}

// fullThirtyDayPayload builds a realistic rev-5 snapshot body (the frozen shape).
func fullThirtyDayPayload(node int, at int64) []byte {
	return []byte(fmt.Sprintf(
		`{"v":1,"type":"snapshot","report_id":"f0%06d","collected_at":%d,`+
			`"agent":{"version":"1.1.0","uptime_s":86400},`+
			`"host":{"os":"linux","kernel":"6.8.0-45-generic","arch":"amd64"},`+
			`"availability":{"system":"ok","services":"ok","protocols":"ok","traffic":"partial","clients":"unavailable"},`+
			`"counter_epoch":"5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",`+
			`"system":{"cpu_pct":12.5,"load1":0.42,"mem_total_bytes":4294967296,`+
			`"mem_used_bytes":1610612736,"disk_total_bytes":42949672960,`+
			`"disk_used_bytes":10737418240,"net_rx_bytes":%d,"net_tx_bytes":987654321},`+
			`"protocols":[{"kind":"reality","inbound_tag":"vless-in","state":"up","reason":"ok","observed_at":%d}]}`,
		node, at, 123456789+at, at))
}

func fullPlaceholder(index int) string {
	if TestEngineFromEnv() == TestEnginePostgres {
		return "$" + strconv.Itoa(index)
	}
	return "?"
}

func envIntDefault(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
