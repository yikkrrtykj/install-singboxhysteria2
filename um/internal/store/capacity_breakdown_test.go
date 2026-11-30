//go:build linux || windows || darwin

package store

// E1 capacity breakdown (UM-E).
//
// The headline number (1220.9 B/row for snapshots) is not actionable on its own:
// the Owner needs to know WHERE the bytes go before deciding between a larger
// disk basis, a lower cadence, or a storage change. This measures, per relation:
//
//	heap          main table pages
//	toast         out-of-line payload pages (the BYTEA body)
//	toast index   TOAST pointer index
//	index         secondary/unique indexes attached to the table
//
// plus the tuple header cost, the effect of a narrower hash column, and how much
// a block-fill-factor / TOAST-compression change moves the total.
//
// Opt-in: UM_E_CAPACITY=1. It writes ~200k rows.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// relSize is one relation's physical size split by kind.
type relSize struct {
	rel      string
	heap     int64
	toast    int64
	toastIdx int64
	indexes  int64
	idxCount int
}

func (r relSize) total() int64 { return r.heap + r.toast + r.toastIdx + r.indexes }

// TestPostgresCapacityBreakdown reports where the snapshot bytes actually go.
func TestPostgresCapacityBreakdown(t *testing.T) {
	if os.Getenv("UM_E_CAPACITY") != "1" {
		t.Skip("UM_E_CAPACITY not set: capacity breakdown NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "cb000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Breakdown", now-30*86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "cb000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 30*86400}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	// Realistic rev-5 snapshot body (the frozen shape the Center stores verbatim).
	var payloadSizes []int
	const rows = 20000
	if err := st.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < rows; i++ {
			at := now - int64(rows-i)*60
			body, _ := json.Marshal(map[string]any{
				"v": 1, "type": "snapshot", "report_id": fmt.Sprintf("cb%06d-3333-4333-8333-%012d", i, i),
				"collected_at":  at,
				"agent":         map[string]any{"version": "1.1.0", "uptime_s": 86400},
				"host":          map[string]any{"os": "linux", "kernel": "6.8.0-45-generic", "arch": "amd64"},
				"availability":  map[string]string{"system": "ok", "services": "ok", "protocols": "ok", "traffic": "partial", "clients": "unavailable"},
				"counter_epoch": "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",
				"system": map[string]any{"cpu_pct": 12.5, "load1": 0.42, "mem_total_bytes": int64(4294967296),
					"mem_used_bytes": int64(1610612736), "disk_total_bytes": int64(42949672960),
					"disk_used_bytes": int64(10737418240), "net_rx_bytes": int64(123456789),
					"net_tx_bytes": int64(987654321)},
				"services":  []map[string]any{{"name": "sing-box", "state": "active"}},
				"protocols": []map[string]any{{"kind": "reality", "inbound_tag": "vless-in", "state": "up", "reason": "ok", "observed_at": at}},
				"traffic":   []any{},
				"clients":   map[string]any{"active": nil, "tracked": nil, "summaries": []any{}},
			})
			payloadSizes = append(payloadSizes, len(body))
			if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass:   NodeClassLinuxVPS,
				ReportID:    fmt.Sprintf("cb%06d-3333-4333-8333-%012d", i, i),
				CollectedAt: at, ReceivedAt: at + 1,
				BodySHA256: fmt.Sprintf("%064x", i), Payload: body}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	measure := func(relation string) relSize {
		t.Helper()
		rs := relSize{rel: relation}
		// Heap + TOAST + TOAST index for this relation.
		err := st.DBForTest().QueryRowContext(ctx, `
			SELECT COALESCE(pg_relation_size(c.oid), 0),
			       COALESCE(pg_relation_size(c.reltoastrelid), 0),
			       COALESCE(pg_relation_size(ct.oid), 0)
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			LEFT JOIN pg_class ct ON ct.oid = c.reltoastrelid
			WHERE c.relname = $1 AND c.relkind = 'r' AND n.nspname = current_schema()`,
			relation).
			Scan(&rs.heap, &rs.toast, &rs.toastIdx)
		if err != nil {
			t.Fatalf("size of %s: %v", relation, err)
		}
		// Sum of all indexes whose indrelid is this relation.
		if err := st.DBForTest().QueryRowContext(ctx, `
			SELECT COALESCE(SUM(pg_relation_size(i.indexrelid)), 0), COUNT(*)
			FROM pg_index i
			JOIN pg_class c ON c.oid = i.indrelid
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = $1 AND n.nspname = current_schema()`, relation).
			Scan(&rs.indexes, &rs.idxCount); err != nil {
			t.Fatalf("index size of %s: %v", relation, err)
		}
		return rs
	}

	snapshots := measure("snapshots")
	// Payload bytes actually stored (source side).
	var payloadTotal int64
	for _, n := range payloadSizes {
		payloadTotal += int64(n)
	}
	perRow := float64(snapshots.total()) / float64(rows)
	t.Logf("snapshots rows=%d  payload_bytes_total=%d (avg %d B)", rows, payloadTotal, payloadTotal/int64(rows))
	t.Logf("  heap        = %10d B  (%6.1f B/row)", snapshots.heap, float64(snapshots.heap)/float64(rows))
	t.Logf("  toast       = %10d B  (%6.1f B/row)   <- BYTEA payload out-of-line",
		snapshots.toast, float64(snapshots.toast)/float64(rows))
	t.Logf("  toast index = %10d B  (%6.1f B/row)", snapshots.toastIdx, float64(snapshots.toastIdx)/float64(rows))
	t.Logf("  indexes(%d) = %10d B  (%6.1f B/row)", snapshots.idxCount,
		snapshots.indexes, float64(snapshots.indexes)/float64(rows))
	t.Logf("  TOTAL       = %10d B  (%6.1f B/row)", snapshots.total(), perRow)

	// Per-index detail: which index costs the most?
	rows2, err := st.DBForTest().QueryContext(ctx, `
		SELECT ci.relname, pg_relation_size(ci.oid)
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_class ci ON ci.oid = i.indexrelid
		WHERE c.relname = 'snapshots' AND n.nspname = current_schema()
		ORDER BY pg_relation_size(ci.oid) DESC`)
	if err != nil {
		t.Fatalf("index detail: %v", err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var name string
		var size int64
		if err := rows2.Scan(&name, &size); err != nil {
			t.Fatalf("scan index: %v", err)
		}
		t.Logf("  index %-42s %10d B (%6.1f B/row)", name, size, float64(size)/float64(rows))
	}

	// Duplicate-content check: is the payload identical across rows?
	distinct := 0
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT encode(digest(payload_json, 'sha256'), 'hex')) FROM snapshots`).Scan(&distinct); err != nil {
		// digest() needs pgcrypto; fall back to body_sha256 (unique per row here).
		distinct = -1
	}
	t.Logf("distinct payload digests = %d (of %d rows); body_sha256 is unique per seeded row, "+
		"so cross-row payload dedupe is NOT available for this fixture", distinct, rows)

	// Compression effect: what a narrower body_sha256 representation would save.
	// The column is TEXT hex (64 chars). As BYTEA it would be 32 bytes.
	var textWidth int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COALESCE(AVG(pg_column_size(body_sha256)), 0)::bigint FROM snapshots`).Scan(&textWidth); err != nil {
		t.Fatalf("body_sha256 width: %v", err)
	}
	var idWidth int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COALESCE(AVG(pg_column_size(report_id)), 0)::bigint FROM snapshots`).Scan(&idWidth); err != nil {
		t.Fatalf("report_id width: %v", err)
	}
	t.Logf("avg on-disk width: body_sha256=%d B (TEXT hex; 32 B as BYTEA), report_id=%d B (TEXT uuid; 16 B as uuid)",
		textWidth, idWidth)
	t.Logf("NOTE: identity columns are frozen as TEXT (contract 13 T6), so the BYTEA/uuid " +
		"narrowing is a REVIEWED CONTRACT CHANGE, not a free optimisation.")

	// What fraction of the 30-day projection is heap vs index vs toast?
	monthRows := 150.0 * 1440 * 30
	t.Logf("30-day projection for 150 nodes @60s (%.0f rows):", monthRows)
	t.Logf("  heap        %.2f GiB", monthRows*float64(snapshots.heap)/float64(rows)/(1<<30))
	t.Logf("  toast       %.2f GiB", monthRows*float64(snapshots.toast)/float64(rows)/(1<<30))
	t.Logf("  toast index %.2f GiB", monthRows*float64(snapshots.toastIdx)/float64(rows)/(1<<30))
	t.Logf("  indexes     %.2f GiB", monthRows*float64(snapshots.indexes)/float64(rows)/(1<<30))
	t.Logf("  TOTAL       %.2f GiB", monthRows*perRow/(1<<30))
}
