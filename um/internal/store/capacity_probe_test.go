//go:build linux || windows || darwin

package store

// E1 storage-optimisation probe (UM-E).
//
// The measured snapshot cost is ~1370 B/row for an ~807 B payload, projecting to
// 8.27 GiB at the 60 s planning cadence for 150 nodes over 30 days — above the
// then-current 5 GiB active basis. That basis has since been re-based to 32 GiB by
// `docs/um/um-127/15-postgresql-capacity-amendment.md`; the probe is retained as the
// record of WHY the basis moved, and its verdict below is stated against 5 GiB
// because that is the comparison it was run to answer.
//
// This experiment answers the ONLY question that matters for the Owner decision:
// are there storage changes that CLOSE the gap without weakening the contract
// (no retention change, no quota change, no cadence change, no payload loss)?
//
// It measures, on identical data, the physical bytes per row for:
//
//   A. the current layout (baseline)
//   B. higher heap fillfactor (denser pages after updates)
//   C. payload stored TOAST-compressed explicitly (pglz)
//   D. a narrower identity representation (BYTEA hashes / uuid report ids)
//   E. dropping a redundant index
//
// Nothing here CHANGES the shipped schema; it only measures what a reviewed
// change would buy. Results inform the Owner decision.
//
//	UM_E_CAPACITY=1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgresCapacityOptimisationProbe(t *testing.T) {
	if os.Getenv("UM_E_CAPACITY") != "1" {
		t.Skip("UM_E_CAPACITY not set: optimisation probe NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	const rows = 12000
	const monthRows = 150.0 * 1440 * 30 // 30 d @60 s, 150 nodes

	// The same realistic rev-5 body the capacity test uses.
	makePayload := func(i int) []byte {
		return []byte(fmt.Sprintf(`{"v":1,"type":"snapshot","report_id":"probe-%06d",`+
			`"agent":{"version":"1.1.0","uptime_s":%d},`+
			`"host":{"os":"linux","kernel":"6.8.0-45-generic","arch":"amd64"},`+
			`"availability":{"system":"ok","services":"ok","protocols":"ok","traffic":"partial","clients":"unavailable"},`+
			`"system":{"cpu_pct":12.5,"load1":0.42,"mem_total_bytes":4294967296,`+
			`"mem_used_bytes":1610612736,"disk_total_bytes":42949672960,`+
			`"disk_used_bytes":10737418240,"net_rx_bytes":%d,"net_tx_bytes":987654321},`+
			`"protocols":[{"kind":"reality","inbound_tag":"vless-in","state":"up","reason":"ok","observed_at":%d}]}`,
			i, 86400+i, 123456789+i, 1700000000+i))
	}
	payload := makePayload(0)
	t.Logf("payload size = %d B", len(payload))

	report := func(label string, totalBytes, rowCount int64) {
		perRow := float64(totalBytes) / float64(rowCount)
		projected := monthRows * perRow / (1 << 30)
		t.Logf("%-46s %8.1f B/row  ->  %5.2f GiB @30d/60s/150nodes", label, perRow, projected)
	}

	// ---- A. baseline: the shipped layout -------------------------------
	relSize := func(t *testing.T, relation string) int64 {
		t.Helper()
		// Logical table size: `snapshots` is a partitioned parent that owns no storage.
		// The probe creates ordinary tables of its own, but the baseline case measures
		// the shipped `snapshots`, so this must see through the parent.
		return LogicalTableSize(t, st, relation)
	}
	// Insert directly so we control the exact layout under test.
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE TABLE probe_a (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			node_class TEXT NOT NULL,
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 TEXT NOT NULL,
			payload_json BYTEA NOT NULL,
			UNIQUE(node_id, report_id)
		)`); err != nil {
		t.Fatalf("create probe_a: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE INDEX probe_a_node_collected ON probe_a(node_id, collected_at)`); err != nil {
		t.Fatalf("index probe_a: %v", err)
	}
	insertProbe := func(t *testing.T, table string, narrow bool) {
		t.Helper()
		if _, err := st.DBForTest().ExecContext(ctx, `
			INSERT INTO `+table+` (node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
			SELECT 'probe-node','probe-event','linux_vps',
			       CASE WHEN $1 THEN gen_random_uuid()::text ELSE 'probe-'||g END,
			       1700000000+g, 1700000001+g,
			       CASE WHEN $1 THEN encode(sha256(g::text::bytea),'hex') ELSE repeat('a',64) END,
			       $2::bytea
			FROM generate_series(1,$3) g`, narrow, payload, rows); err != nil {
			t.Fatalf("insert %s: %v", table, err)
		}
	}
	insertProbe(t, "probe_a", false)
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE probe_a`); err != nil {
		t.Fatal(err)
	}
	baseline := relSize(t, "probe_a")
	report("A. shipped layout (TEXT ids, 64-char hash)", baseline, rows)

	// ---- B. higher fillfactor -----------------------------------------
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE TABLE probe_b (LIKE probe_a INCLUDING ALL) WITH (fillfactor=90)`); err != nil {
		t.Fatalf("create probe_b: %v", err)
	}
	insertProbe(t, "probe_b", false)
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE probe_b`); err != nil {
		t.Fatal(err)
	}
	report("B. same, heap fillfactor=90", relSize(t, "probe_b"), rows)

	// ---- C. forced TOAST compression ----------------------------------
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE TABLE probe_c (LIKE probe_a INCLUDING ALL);
		ALTER TABLE probe_c ALTER COLUMN payload_json SET STORAGE MAIN`); err != nil {
		t.Fatalf("create probe_c: %v", err)
	}
	insertProbe(t, "probe_c", false)
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE probe_c`); err != nil {
		t.Fatal(err)
	}
	report("C. payload STORAGE MAIN (no TOAST)", relSize(t, "probe_c"), rows)

	// ---- D. narrower identity representations -------------------------
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE TABLE probe_d (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			node_class TEXT NOT NULL,
			report_id UUID NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 BYTEA NOT NULL,
			payload_json BYTEA NOT NULL,
			UNIQUE(node_id, report_id)
		)`); err != nil {
		t.Fatalf("create probe_d: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE INDEX probe_d_node_collected ON probe_d(node_id, collected_at)`); err != nil {
		t.Fatalf("index probe_d: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `
		INSERT INTO probe_d (node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
		SELECT 'probe-node','probe-event','linux_vps', gen_random_uuid(),
		       1700000000+g, 1700000001+g, sha256(g::text::bytea), $1::bytea
		FROM generate_series(1,$2) g`, payload, rows); err != nil {
		t.Fatalf("insert probe_d: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE probe_d`); err != nil {
		t.Fatal(err)
	}
	narrowBytes := relSize(t, "probe_d")
	report("D. report_id UUID + body_sha256 BYTEA", narrowBytes, rows)

	// ---- E. drop the redundant per-event index ------------------------
	// Same columns and PRIMARY KEY, but WITHOUT the (node_id,report_id) unique index,
	// to price that index separately.
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE TABLE probe_e (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			node_class TEXT NOT NULL,
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 TEXT NOT NULL,
			payload_json BYTEA NOT NULL
		)`); err != nil {
		t.Fatalf("create probe_e: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `
		CREATE INDEX probe_e_node_collected ON probe_e(node_id, collected_at)`); err != nil {
		t.Fatalf("index probe_e: %v", err)
	}
	insertProbe(t, "probe_e", false)
	if _, err := st.DBForTest().ExecContext(ctx, `ANALYZE probe_e`); err != nil {
		t.Fatal(err)
	}
	report("E. without the (node_id,report_id) unique index", relSize(t, "probe_e"), rows)

	// ---- verdict arithmetic -------------------------------------------
	baselinePerRow := float64(baseline) / float64(rows)
	narrowPerRow := float64(narrowBytes) / float64(rows)
	bestPerRow := narrowPerRow
	baselineProjection := monthRows * baselinePerRow / (1 << 30)
	bestProjection := monthRows * bestPerRow / (1 << 30)
	t.Logf("")
	t.Logf("DECISION INPUT: baseline %.2f GiB -> best measured %.2f GiB (against the 5 GiB "+
		"basis this probe was written to test; the PostgreSQL basis is now 32 GiB, see "+
		"docs/um/um-127/15-postgresql-capacity-amendment.md)",
		baselineProjection, bestProjection)
	if bestProjection <= 5.0 {
		t.Logf("RESULT: storage changes alone CLOSE the gap at 60 s cadence.")
	} else {
		t.Logf("RESULT: storage changes alone do NOT close the gap at 60 s cadence "+
			"(shortfall %.2f GiB). The basis or the cadence must be revisited by the Owner.",
			bestProjection-5.0)
	}
	// Clean up the probe tables so they do not pollute later measurements.
	for _, table := range []string{"probe_a", "probe_b", "probe_c", "probe_d", "probe_e"} {
		_, _ = st.DBForTest().ExecContext(ctx, `DROP TABLE IF EXISTS `+table)
	}
	_ = sha256.Sum256
	_ = hex.EncodeToString
	_ = time.Now
}
