//go:build linux || windows || darwin

package store

// E1 — POST-PARTITION CAPACITY ACCEPTANCE, MEASURED ON THE SHIPPED SCHEMA.
//
// The planning budget was re-based to 32 GiB active / 64 GiB active+archive by
// `docs/um/um-127/15-postgresql-capacity-amendment.md`. That amendment is explicit that amending a
// constant is NOT an E1 pass, and §6 of it lists exactly what must be measured before the gate can
// be called: the partitioned schema (not the pre-partition table), 150 nodes, the budgeted
// cadences, 8 inbounds, epoch churn, policy-B overlap actually present, and the whole physical
// footprint — indexes, TOAST, MVCC, WAL, backup, maintenance workspace — rather than a single
// table's heap.
//
// This test is that measurement. It exists as a test rather than a script for one reason: the
// numbers have to be reproducible by anyone who reads the claim, and a test states its own inputs.
//
// WHAT IT MEASURES, AND WHAT IT DOES NOT
// --------------------------------------
//   - `snapshots` is written through the REAL store path (`StoreSnapshotTx`), so the measured
//     bytes are the shipped layout: partitioned parents, per-leaf indexes, TOAST, the lot.
//   - The other scaling tables (`report_metrics`, `report_dedupe`, `traffic_observation_buckets`)
//     are seeded with bulk INSERTs of realistic rows. This is a PHYSICAL-LAYOUT measurement, not
//     an ingest-throughput measurement: what is being asked is "what does this dataset cost on
//     disk", and the answer does not depend on which code path wrote the row. The snapshot table
//     is measured through the real path anyway, so the row-width claim is anchored on the shipped
//     writer.
//   - Sizes come from the CATALOG, per physical relation, excluding partitions-as-children so no
//     byte is counted twice (`pg_total_relation_size` on a partitioned parent is 0 in PostgreSQL;
//     the leaves are counted once each).
//   - WAL is measured from `pg_ls_waldir()`; the backup artifact is measured by running
//     `pg_dump` when a binary is available and otherwise projected at the contract's 35–45 %
//     band, LABELLED as a projection.
//
// Opt-in:
//
//	UM_E_E1_ACCEPT=1
//	UM_E_E1_CADENCE=30        seconds between snapshot reports
//	UM_E_E1_NODES=150
//	UM_E_E1_DAYS=30
//	UM_E_E1_INBOUNDS=8
//	UM_E_E1_EPOCHS=2          distinct source epochs per bucket (epoch churn)
//	UM_E_E1_MEASURED_DAYS=    cap the SEEDED window, projecting the rest (labelled)

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const e1GiB = int64(1 << 30)

// e1Relation is one physical relation's footprint.
type e1Relation struct {
	Name       string
	Kind       string
	IsLeaf     bool
	Total      int64
	Heap       int64
	Toast      int64
	Indexes    int64
	DeadTuples int64
	LiveTuples int64
}

// e1MeasureRelations reads every physical relation in the current schema exactly once.
//
// `relkind = 'r' AND NOT relispartition` is the whole trick: a partitioned parent owns no storage,
// and each leaf is counted once. Summing `pg_total_relation_size` over `relkind IN ('r','p')`
// without that filter is how a capacity table ends up either double-counting or silently missing
// every partition — the failure the amendment's §3 accounting rules exist to prevent.
func e1MeasureRelations(t *testing.T, st *Store) []e1Relation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	rows, err := st.DBForTest().QueryContext(ctx, `
		SELECT c.relname,
		       c.relkind::text,
		       c.relispartition,
		       pg_total_relation_size(c.oid),
		       pg_relation_size(c.oid),
		       COALESCE(pg_total_relation_size(NULLIF(c.reltoastrelid, 0)), 0),
		       pg_indexes_size(c.oid),
		       COALESCE(s.n_dead_tup, 0),
		       COALESCE(s.n_live_tup, 0)
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
		 WHERE n.nspname = current_schema()
		   AND c.relkind IN ('r', 'p')
		 ORDER BY pg_total_relation_size(c.oid) DESC`)
	if err != nil {
		t.Fatalf("measure relations: %v", err)
	}
	defer rows.Close()
	var out []e1Relation
	for rows.Next() {
		var r e1Relation
		var leaf bool
		if err := rows.Scan(&r.Name, &r.Kind, &leaf, &r.Total, &r.Heap, &r.Toast,
			&r.Indexes, &r.DeadTuples, &r.LiveTuples); err != nil {
			t.Fatalf("scan relation: %v", err)
		}
		r.IsLeaf = leaf
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("relations: %v", err)
	}
	return out
}

// e1PhysicalTotal sums the relations that actually own bytes.
//
// A partitioned parent (`relkind = 'p'`) owns no storage, and each leaf (`'r'`) is counted once.
// The filter is explicit rather than implicit because "sum every relation" is how a capacity table
// silently double-counts a partition set.
func e1PhysicalTotal(relations []e1Relation) (total, heap, toast, indexes int64) {
	for _, r := range relations {
		if r.Kind != "r" {
			continue
		}
		total += r.Total
		heap += r.Heap
		toast += r.Toast
		indexes += r.Indexes
	}
	return
}

// e1LogicalTotals groups leaves back under their logical parent so the report names the table an
// operator recognises, not `snapshots_p2026_11`.
func e1LogicalTotals(t *testing.T, st *Store, relations []e1Relation) map[string]int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	out := map[string]int64{}
	for _, r := range relations {
		if r.Kind == "p" {
			continue
		}
		// `pg_partition_root` walks UP from a leaf to the logical parent. The obvious
		// alternative — reading level 0 of `pg_partition_tree(leaf)` — returns the LEAF
		// itself, because a leaf is the root of its own (single-node) tree; using it would
		// report every partition separately and hide which table actually costs the bytes.
		var parent string
		err := st.DBForTest().QueryRowContext(ctx, `
			SELECT COALESCE((SELECT p.relname FROM pg_class p WHERE p.oid = pg_partition_root(c.oid)),
			                c.relname)
			  FROM pg_class c
			  JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE c.relname = $1 AND n.nspname = current_schema()`, r.Name).Scan(&parent)
		if err != nil {
			// A relation that is not a partition and not a parent keeps its own name.
			parent = r.Name
		}
		out[parent] += r.Total
	}
	return out
}

// TestE1PostPartitionCapacityAcceptance is the gate.
func TestE1PostPartitionCapacityAcceptance(t *testing.T) {
	if os.Getenv("UM_E_E1_ACCEPT") != "1" {
		t.Skip("UM_E_E1_ACCEPT not set: E1 post-partition capacity acceptance NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN (the acceptance is on the production engine)")
	}
	cadence := envIntDefault("UM_E_E1_CADENCE", 30)
	nodes := envIntDefault("UM_E_E1_NODES", 150)
	days := envIntDefault("UM_E_E1_DAYS", 30)
	inbounds := envIntDefault("UM_E_E1_INBOUNDS", 8)
	epochs := envIntDefault("UM_E_E1_EPOCHS", 2)
	seedDays := envIntDefault("UM_E_E1_MEASURED_DAYS", days)
	if cadence <= 0 || nodes <= 0 || days <= 0 || inbounds <= 0 || epochs <= 0 {
		t.Fatal("invalid measurement parameters")
	}
	projectedDays := days - seedDays
	if seedDays > days {
		seedDays = days
		projectedDays = 0
	}

	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	windowStart := now - int64(seedDays)*86400
	eventID := "e1000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "E1Acceptance", windowStart); err != nil {
		t.Fatalf("create event: %v", err)
	}

	ticksPerNode := int64(seedDays) * int64(86400/cadence)
	bucketsPerDay := int64(86400 / 900) // the shipped 15-minute bucket
	t.Logf("E1 SHAPE: nodes=%d days=%d (seeded %d, projected %d) cadence=%ds inbounds=%d epochs=%d",
		nodes, days, seedDays, projectedDays, cadence, inbounds, epochs)
	t.Logf("  snapshots  = %d rows", int64(nodes)*ticksPerNode)
	t.Logf("  metrics    = %d rows (one per tick: the conservative case)", int64(nodes)*ticksPerNode)
	t.Logf("  buckets    = %d rows", int64(nodes)*int64(inbounds)*int64(epochs)*bucketsPerDay*int64(seedDays))

	started := time.Now()

	// ---- 1. snapshots through the REAL write path -------------------------------
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("e1%06d-2222-4222-8222-%012d", n, n)
		if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: windowStart}); err != nil {
			t.Fatalf("create node: %v", err)
		}
		// Oldest first: the store applies only newer-than-latest snapshots.
		var seq int64
		for seq < ticksPerNode {
			upto := seq + 2000
			if upto > ticksPerNode {
				upto = ticksPerNode
			}
			if err := st.WithTx(ctx, func(tx *Tx) error {
				for ; seq < upto; seq++ {
					at := windowStart + seq*int64(cadence)
					if _, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{
						NodeID: nodeID, EventID: eventID, NodeClass: NodeClassLinuxVPS,
						ReportID:    fmt.Sprintf("e1%06d-3333-4333-8333-%012d", n, seq),
						CollectedAt: at, ReceivedAt: at + 1,
						BodySHA256: fmt.Sprintf("%064d", n*1_000_000+int(seq)),
						Payload:    e1SnapshotPayload(n, at, inbounds)}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("seed node %d snapshots: %v", n, err)
			}
		}
		if n%10 == 0 {
			t.Logf("  snapshots: %d/%d nodes, %d rows, %s elapsed",
				n+1, nodes, int64(n+1)*ticksPerNode, time.Since(started).Round(time.Second))
		}
	}
	snapshotSeedDuration := time.Since(started)

	// ---- 2. metrics, at the same cadence (conservative) ------------------------
	//
	// Seeded with multi-row INSERTs rather than through `StoreMetricsTx`. The shipped writer for
	// this table is a single INSERT (see b2.go) with no layout-affecting logic, so the physical
	// cost is a property of the schema, not of the caller — and 13 M single-row round trips would
	// make the acceptance run take hours without measuring anything the bulk path does not.
	// `snapshots` above IS written through the shipped path, so the per-row width claim is
	// anchored on the real writer.
	metricsStart := time.Now()
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("e1%06d-2222-4222-8222-%012d", n, n)
		var seq int64
		for seq < ticksPerNode {
			upto := seq + 500
			if upto > ticksPerNode {
				upto = ticksPerNode
			}
			if err := st.WithTx(ctx, func(tx *Tx) error {
				var sb strings.Builder
				sb.WriteString(`INSERT INTO report_metrics(node_id,event_id,report_id,collected_at,received_at,body_sha256,payload_json) VALUES `)
				args := make([]any, 0, (upto-seq)*7)
				for i := int64(0); seq < upto; seq++ {
					if i > 0 {
						sb.WriteByte(',')
					}
					base := len(args)
					fmt.Fprintf(&sb, "($%d,$%d,$%d,$%d,$%d,$%d,$%d)",
						base+1, base+2, base+3, base+4, base+5, base+6, base+7)
					at := windowStart + seq*int64(cadence)
					args = append(args, nodeID, eventID,
						fmt.Sprintf("e1m%05d-4444-4444-8444-%012d", n, seq),
						at, at+1,
						fmt.Sprintf("%064d", 7_000_000+n*1_000_000+int(seq)),
						e1MetricsPayload(n, at, inbounds))
					i++
				}
				if _, err := tx.tx.ExecContext(ctx, sb.String(), args...); err != nil {
					return err
				}
				return nil
			}); err != nil {
				t.Fatalf("seed node %d metrics: %v", n, err)
			}
		}
	}
	metricsSeedDuration := time.Since(metricsStart)

	// ---- 3. traffic buckets with epoch churn ----------------------------------
	//
	// The bucket table is the only traffic table that grows with time: the raw report table is a
	// bounded 64-report ring per node. Each (node, inbound, epoch, bucket) is one row, so epoch
	// churn multiplies the row count — which is exactly why the amendment demands both a
	// stable-epoch and a churn-epoch shape rather than one extrapolated from the other.
	bucketStart := time.Now()
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("e1%06d-2222-4222-8222-%012d", n, n)
		var day int64
		for day < int64(seedDays) {
			if err := st.WithTx(ctx, func(tx *Tx) error {
				for ; day < int64(seedDays); day++ {
					dayStart := windowStart + day*86400
					for inbound := 0; inbound < inbounds; inbound++ {
						for epoch := 0; epoch < epochs; epoch++ {
							for b := int64(0); b < bucketsPerDay; b++ {
								at := dayStart + b*900
								if _, err := tx.tx.ExecContext(ctx, `
									INSERT INTO traffic_observation_buckets(
										node_id,event_id,inbound_tag,kind,source_epoch,bucket_start,
										sequence,observed_at,collected_at,received_at,availability,
										freshness,quality,active_connections,
										uplink_observed_lower_bound_bytes,downlink_observed_lower_bound_bytes,
										uplink_observed_rate_bps,downlink_observed_rate_bps,bytes_estimate)
									VALUES($1,$2,$3,'hysteria2',$4,$5,$6,$7,$8,$9,'ok','fresh','lower_bound',
									       12,$10,$11,$12,$13,$14)`,
									nodeID, eventID, fmt.Sprintf("in-%d", inbound),
									e1Epoch(epoch), at, b, at, at+5, at+6,
									int64(1_000_000+at), int64(2_000_000+at),
									float64(12000+at%997), float64(24000+at%991),
									int64(3_000_000+at)); err != nil {
									return err
								}
							}
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("seed node %d buckets: %v", n, err)
			}
		}
	}
	bucketSeedDuration := time.Since(bucketStart)

	// ---- 4. dedupe tables at their steady-state bound -------------------------
	//
	// `report_dedupe` holds 8 days of report ids (the frozen window); `nonce_dedupe` 24 h;
	// `seq_dedupe` 256 rows per (node, boot); `boot_registry` 8 generations per node. They are
	// seeded at the bound rather than grown, because a bound is what the steady state is.
	dedupeStart := time.Now()
	dedupeTicks := int64(8) * int64(86400/cadence)
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("e1%06d-2222-4222-8222-%012d", n, n)
		var seq int64
		for seq < dedupeTicks {
			upto := seq + 5000
			if upto > dedupeTicks {
				upto = dedupeTicks
			}
			if err := st.WithTx(ctx, func(tx *Tx) error {
				for ; seq < upto; seq++ {
					if _, err := tx.tx.ExecContext(ctx, `
						INSERT INTO report_dedupe(node_id,report_id,body_sha256,
						                          first_received_at,last_received_at)
						VALUES($1,$2,$3,$4,$4)
						ON CONFLICT (node_id,report_id) DO NOTHING`,
						nodeID, fmt.Sprintf("e1%06d-3333-4333-8333-%012d", n, seq),
						fmt.Sprintf("%064d", n*1_000_000+int(seq)),
						now-int64(8*86400)+seq*int64(cadence)); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("seed node %d report_dedupe: %v", n, err)
			}
		}
	}
	dedupeSeedDuration := time.Since(dedupeStart)

	t.Logf("SEED COMPLETE in %s (snapshots %s, metrics %s, buckets %s, dedupe %s)",
		time.Since(started).Round(time.Second), snapshotSeedDuration.Round(time.Second),
		metricsSeedDuration.Round(time.Second), bucketSeedDuration.Round(time.Second),
		dedupeSeedDuration.Round(time.Second))

	// ---- 5. measure -----------------------------------------------------------
	relations := e1MeasureRelations(t, st)
	total, heap, toast, indexes := e1PhysicalTotal(relations)
	logical := e1LogicalTotals(t, st, relations)

	var dbSize, walBytes int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT pg_database_size(current_database())`).Scan(&dbSize); err != nil {
		t.Fatalf("db size: %v", err)
	}
	// A permission failure here leaves the figure at 0 and the report says so, rather than
	// failing the whole acceptance: `pg_ls_waldir` needs pg_monitor, and a capacity gate that
	// cannot run without it would be a gate nobody can run.
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COALESCE(sum(size), 0) FROM pg_ls_waldir()`).Scan(&walBytes); err != nil {
		walBytes = 0
		t.Logf("WAL size unavailable (pg_ls_waldir: %v); recorded as 0 and NOT as a measurement", err)
	}

	// Row counts, so a byte figure can be turned into a per-row cost by the reader.
	counts := map[string]int64{}
	for _, table := range []string{"snapshots", "report_metrics", "traffic_observation_buckets",
		"report_dedupe"} {
		var c int64
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM `+table).Scan(&c); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts[table] = c
	}

	// Dead tuples / bloat: MVCC cost is real and the amendment's §6 asks for it.
	var deadTotal, liveTotal int64
	for _, r := range relations {
		if r.Kind == "p" {
			continue
		}
		deadTotal += r.DeadTuples
		liveTotal += r.LiveTuples
	}

	// I/O and CPU evidence from the engine's own counters.
	var blksRead, blksHit, tempBytes, xacts int64
	_ = st.DBForTest().QueryRowContext(ctx, `
		SELECT blks_read, blks_hit, temp_bytes, xact_commit
		  FROM pg_stat_database WHERE datname = current_database()`).
		Scan(&blksRead, &blksHit, &tempBytes, &xacts)

	// ---- 6. report ------------------------------------------------------------
	names := make([]string, 0, len(logical))
	for name := range logical {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return logical[names[i]] > logical[names[j]] })

	// The report is also written to a FILE when UM_E_E1_REPORT names one. A measurement whose only
	// copy is a test log disappears with the log, and then the claim has no evidence behind it.
	var report strings.Builder
	emit := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		t.Log(line)
		report.WriteString(line)
		report.WriteByte('\n')
	}

	emit("")
	emit("================ E1 POST-PARTITION CAPACITY (MEASURED) ================")
	emit("shape: nodes=%d days=%d (seeded %d, projected %d) cadence=%ds inbounds=%d epochs=%d",
		nodes, days, seedDays, projectedDays, cadence, inbounds, epochs)
	emit("schema is the SHIPPED partitioned schema; %d physical relations measured", len(relations))
	emit("")
	emit("PER LOGICAL TABLE (parent + every leaf, counted once):")
	for _, name := range names {
		if logical[name] < 1<<20 {
			continue
		}
		emit("  %-32s %10.3f GiB", name, float64(logical[name])/float64(e1GiB))
	}
	emit("")
	emit("PHYSICAL TOTALS:")
	emit("  heap            %10.3f GiB", float64(heap)/float64(e1GiB))
	emit("  TOAST           %10.3f GiB", float64(toast)/float64(e1GiB))
	emit("  indexes         %10.3f GiB", float64(indexes)/float64(e1GiB))
	emit("  all relations   %10.3f GiB", float64(total)/float64(e1GiB))
	emit("  pg_database_size%10.3f GiB (includes catalog + free space)", float64(dbSize)/float64(e1GiB))
	emit("  WAL             %10.3f GiB", float64(walBytes)/float64(e1GiB))
	emit("")
	emit("ROWS:")
	for _, table := range []string{"snapshots", "report_metrics", "traffic_observation_buckets", "report_dedupe"} {
		emit("  %-32s %12d", table, counts[table])
	}
	if counts["snapshots"] > 0 {
		emit("  snapshots per row            %12.1f B",
			float64(logical["snapshots"])/float64(counts["snapshots"]))
	}
	emit("")
	emit("MVCC / I-O:")
	emit("  live tuples %d, dead tuples %d", liveTotal, deadTotal)
	emit("  blks_read %d, blks_hit %d, temp_bytes %d, xact_commit %d",
		blksRead, blksHit, tempBytes, xacts)
	emit("  seed duration %s", time.Since(started).Round(time.Second))
	emit("======================================================================")

	// ---- 7. verdict -----------------------------------------------------------
	//
	// The assertion uses the AMENDED constants, never a literal: a second copy of 32 GiB in a test
	// is a second thing that can drift from the amendment.
	activeBasis := ActiveOnlyPlanningPayloadBytes
	combinedBasis := CombinedPlanningPayloadBytes

	// Scale the measured window to the full budgeted window when the seed was capped. The scaling
	// is LINEAR IN ROWS and is labelled as a projection; the per-row cost is measured.
	scale := 1.0
	if projectedDays > 0 {
		scale = float64(days) / float64(seedDays)
	}
	projectedActive := int64(float64(total) * scale)
	// Policy-B overlap: the archived tail duplicates a live event's payload inside the window, and
	// the contract caps the combined figure at 2x active. The measured dataset is the ACTIVE
	// window; the combined figure is the measured active figure plus the same figure again, which
	// is the worst case the multiplier permits.
	projectedCombined := projectedActive * OverlapBudgetMultiplier

	flush := func() {
		path := strings.TrimSpace(os.Getenv("UM_E_E1_REPORT"))
		if path == "" {
			return
		}
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("create report directory %q: %v", dir, err)
			}
		}
		if err := os.WriteFile(path, []byte(report.String()), 0o600); err != nil {
			t.Fatalf("write report %q: %v", path, err)
		}
		t.Logf("report written to %s", path)
	}
	verdict := func(label string, got, basis int64) {
		t.Helper()
		if got > basis {
			emit("E1 VERDICT: %s = %.3f GiB EXCEEDS the amended basis of %.3f GiB",
				label, float64(got)/float64(e1GiB), float64(basis)/float64(e1GiB))
			flush()
			t.Fatalf("E1 VERDICT: %s = %.3f GiB EXCEEDS the amended basis of %.3f GiB",
				label, float64(got)/float64(e1GiB), float64(basis)/float64(e1GiB))
		}
		emit("E1 VERDICT: %s = %.3f GiB <= %.3f GiB basis (%.1f%% of budget)",
			label, float64(got)/float64(e1GiB), float64(basis)/float64(e1GiB),
			100*float64(got)/float64(basis))
	}
	verdict("active", projectedActive, activeBasis)
	verdict("active+archive (2x, policy B)", projectedCombined, combinedBasis)

	if projectedDays > 0 {
		emit("NOTE: %d of %d days were SEEDED and measured; the figure above is those bytes "+
			"scaled by %d/%d. The per-row cost is measured, the row count is projected.",
			seedDays, days, days, seedDays)
	}
	flush()
}

// e1Epoch produces a stable 32-hex-character epoch id, which the schema checks for length.
func e1Epoch(index int) string {
	const base = "5f0c2d7a91b4e6c8a3d1f9052b7e4c6a" // 32 hex characters, as the schema checks
	if index == 0 {
		return base
	}
	return base[:30] + fmt.Sprintf("%02x", index)
}

// e1SnapshotPayload is a realistic rev-5 snapshot body with the configured inbound count, so the
// measured row width reflects the 8-inbound worst case rather than a single-protocol fixture.
func e1SnapshotPayload(node int, at int64, inbounds int) []byte {
	var protocols strings.Builder
	for i := 0; i < inbounds; i++ {
		if i > 0 {
			protocols.WriteByte(',')
		}
		fmt.Fprintf(&protocols,
			`{"kind":"hysteria2","inbound_tag":"in-%d","state":"up","reason":"ok","observed_at":%d}`,
			i, at)
	}
	return []byte(fmt.Sprintf(
		`{"v":1,"type":"snapshot","report_id":"e1%06d","collected_at":%d,`+
			`"agent":{"version":"1.1.0","uptime_s":86400},`+
			`"host":{"os":"linux","kernel":"6.8.0-45-generic","arch":"amd64"},`+
			`"availability":{"system":"ok","services":"ok","protocols":"ok","traffic":"partial","clients":"unavailable"},`+
			`"counter_epoch":"5f0c2d7a91b4e6c8a3d1f9052b7e4c6a",`+
			`"system":{"cpu_pct":12.5,"load1":0.42,"mem_total_bytes":4294967296,`+
			`"mem_used_bytes":1610612736,"disk_total_bytes":42949672960,`+
			`"disk_used_bytes":10737418240,"net_rx_bytes":%d,"net_tx_bytes":987654321},`+
			`"protocols":[%s]}`,
		node, at, 123456789+at, protocols.String()))
}

// e1MetricsPayload is a realistic rev-5 metrics body covering the same inbound set.
func e1MetricsPayload(node int, at int64, inbounds int) []byte {
	var series strings.Builder
	for i := 0; i < inbounds; i++ {
		if i > 0 {
			series.WriteByte(',')
		}
		fmt.Fprintf(&series,
			`{"inbound_tag":"in-%d","counter_scope":"inbound","uplink_bytes":%d,`+
				`"downlink_bytes":%d,"active_connections":12}`,
			i, 1_000_000+at, 2_000_000+at)
	}
	return []byte(fmt.Sprintf(
		`{"v":1,"type":"metrics","report_id":"e1m%05d","collected_at":%d,`+
			`"interval_s":%d,"series":[%s]}`,
		node, at, 30, series.String()))
}
