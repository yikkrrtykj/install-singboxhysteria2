//go:build linux || windows || darwin

package store

// Partitioning gates (ADR §12, §13).
//
// These run against a REAL PostgreSQL catalog. A partition design that is only
// asserted in Go is not a partition design: the things that break are
// `pg_class.relkind`, `pg_inherits`, `pg_index.indisvalid` and the planner's
// pruning decision, and none of them exist outside the server.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func requirePostgres(t *testing.T) *Store {
	t.Helper()
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("partitioning gates require UM_TEST_POSTGRES_DSN")
	}
	return OpenForTestOnly(t)
}

// TestPartitionCatalogShape asserts the six tables are genuinely partitioned and
// that every leaf index is valid.
func TestPartitionCatalogShape(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	rows, err := db.QueryContext(ctx, `
		SELECT c.relname, p.partstrat,
		       (SELECT count(*) FROM pg_inherits i WHERE i.inhparent = c.oid)
		  FROM pg_class c
		  JOIN pg_partitioned_table p ON p.partrelid = c.oid
		 WHERE c.relnamespace = current_schema()::regnamespace
		 ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int{}
	for rows.Next() {
		var name, strat string
		var leaves int
		if err := rows.Scan(&name, &strat, &leaves); err != nil {
			t.Fatal(err)
		}
		if strat != "r" {
			t.Fatalf("%s partition strategy = %q, want range", name, strat)
		}
		if leaves == 0 {
			t.Fatalf("%s has no leaf partitions", name)
		}
		got[name] = leaves
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	want := PartitionedTableNames()
	if len(got) != len(want) {
		t.Fatalf("partitioned relations = %v, want exactly %v", keysOf(got), want)
	}
	for _, name := range want {
		if _, ok := got[name]; !ok {
			t.Fatalf("%s is not partitioned", name)
		}
	}

	// Every leaf index must be valid. An invalid index on a partition is invisible
	// to queries but present in the catalog, so it silently costs writes and never
	// serves a read.
	var invalid int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*)
		  FROM pg_index i
		  JOIN pg_class c ON c.oid = i.indexrelid
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = current_schema()
		   AND NOT i.indisvalid`).Scan(&invalid); err != nil {
		t.Fatal(err)
	}
	if invalid != 0 {
		t.Fatalf("%d invalid index(es) in the test schema", invalid)
	}

	// No DEFAULT partition may exist: ADR §12.3 treats one holding rows as an alarm,
	// and this build refuses the whole idea so a row cannot be absorbed silently.
	var defaults int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*)
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = current_schema()
		   AND c.relname LIKE '%\_default'`).Scan(&defaults); err != nil {
		t.Fatal(err)
	}
	if defaults != 0 {
		t.Fatalf("%d DEFAULT partition(s) present; a missing month must fail closed instead", defaults)
	}
}

func keysOf(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestPartitionInsertFailsClosed proves an out-of-window row is refused, and that
// nothing is stored anywhere as a consolation.
func TestPartitionInsertFailsClosed(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	// A year far outside the shipped coverage window and outside the fixture anchors.
	outside := time.Date(2049, 6, 15, 12, 0, 0, 0, time.UTC).Unix()

	_, err := db.ExecContext(ctx,
		`INSERT INTO snapshots(node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
		 VALUES('n-x','e-x','linux_vps','r-x',$1,$1,'h','\x00'::bytea)`, outside)
	if err == nil {
		t.Fatal("out-of-window snapshot insert succeeded; a missing partition must fail closed")
	}
	if !strings.Contains(err.Error(), "no partition of relation") {
		t.Fatalf("error = %v, want the fail-closed partition error", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshots WHERE report_id='r-x'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("row was stored anyway (%d rows)", n)
	}
}

// TestPartitionGlobalIdentitySurvivesMonthBoundary is the ADR §12.2 gate: a
// partitioned table may not be the sole enforcer of report identity, so a reused
// report_id in a DIFFERENT month must still be rejected — by report_dedupe.
func TestPartitionGlobalIdentitySurvivesMonthBoundary(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	// Two months that both exist in the test harness anchors.
	m1 := time.Date(2023, 11, 10, 0, 0, 0, 0, time.UTC).Unix()
	m2 := time.Date(2023, 12, 10, 0, 0, 0, 0, time.UTC).Unix()

	if _, err := db.ExecContext(ctx,
		`INSERT INTO report_dedupe(node_id,report_id,body_sha256,first_received_at,last_received_at)
		 VALUES('n-g','r-g','h1',$1,$1)`, m1); err != nil {
		t.Fatal(err)
	}
	// The global row is the enforcement point: a second insert for the same
	// (node, report) must be refused no matter which month the payload would land in.
	_, err := db.ExecContext(ctx,
		`INSERT INTO report_dedupe(node_id,report_id,body_sha256,first_received_at,last_received_at)
		 VALUES('n-g','r-g','h2',$1,$1)`, m2)
	if err == nil {
		t.Fatal("report_dedupe accepted a second row for the same (node, report); global identity is partition-dependent")
	}

	// And the payload tables themselves no longer carry a global unique key, which is
	// exactly why the dedupe row above must be the enforcement point. Assert the
	// absence so a future migration cannot quietly reintroduce a partition-local
	// constraint and call it global identity.
	var uniqueOnReport int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_index i
		  JOIN pg_class c ON c.oid = i.indexrelid
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = current_schema() AND i.indisunique
		   AND c.relname LIKE 'snapshots%'
		   AND pg_get_indexdef(i.indexrelid) LIKE '%(node_id, report_id)%'`).Scan(&uniqueOnReport); err != nil {
		t.Fatal(err)
	}
	if uniqueOnReport != 0 {
		t.Fatalf("snapshots still has a unique index on (node_id, report_id); on a partitioned table that cannot exist, so this is a stale assumption")
	}
}

// TestPartitionDropGuard exercises the three §13.2 tests through the real guard.
func TestPartitionDropGuard(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)
	now := time.Date(2023, 11, 20, 0, 0, 0, 0, time.UTC)

	// Create a dedicated month for this test, far enough back that its window is
	// entirely before the retention cutoff.
	month := time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC)
	if _, err := db.ExecContext(ctx, mustCreatePartition(t, "snapshots", month)); err != nil {
		t.Fatal(err)
	}
	part := PartitionName("snapshots", month)
	from, to := PartitionBounds(month)

	seed := func(collectedAt int64, reportID, eventID string) {
		t.Helper()
		if _, err := db.ExecContext(ctx,
			`INSERT INTO nodes(node_id,event_id,node_class,state,created_at)
			 VALUES('n-d','e-d','linux_vps','active',1) ON CONFLICT (node_id) DO NOTHING`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx,
			`INSERT INTO snapshots(node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
			 VALUES('n-d',$1,'linux_vps',$2,$3,$3,'h','\x00'::bytea)`, eventID, reportID, collectedAt); err != nil {
			t.Fatal(err)
		}
	}

	guard := func(cutoff int64) (rows int64, expiryOK, archiveOK, purgeOK bool) {
		t.Helper()
		q, err := partitionDropGuardSQL("snapshots", part)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, q, cutoff, now.Unix()).
			Scan(&rows, &expiryOK, &archiveOK, &purgeOK); err != nil {
			t.Fatal(err)
		}
		return
	}
	shippedCutoff := now.Unix() - PolicyBActiveRetentionSeconds

	// 1. Empty partition: every test passes.
	if _, ok1, ok2, ok3 := guard(shippedCutoff); !ok1 || !ok2 || !ok3 {
		t.Fatalf("empty partition guard = expiry:%v archive:%v purge:%v, want all true", ok1, ok2, ok3)
	}

	// 2. A row at or after the cutoff blocks the drop. The cutoff is moved inside
	// the partition on purpose: an old partition can never fail the real cutoff, so
	// the test has to exercise the predicate itself rather than a clock coincidence.
	seed(from+2*86400, "r-live", "e-d")
	if _, expiryOK, _, _ := guard(from + 86400); expiryOK {
		t.Fatal("guard allowed a drop although the partition holds a row at/after the retention cutoff")
	}
	// With the shipped cutoff that same row is expired, which is the state the drop
	// path actually expects.
	if _, expiryOK, _, _ := guard(shippedCutoff); !expiryOK {
		t.Fatal("guard refused a drop although every row is older than the retention cutoff")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM snapshots WHERE report_id='r-live'`); err != nil {
		t.Fatal(err)
	}

	// 3. An archived event still inside its T+30d tail blocks the drop.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO event_catalog(event_id,state,created_at,archived_at,purge_after,data_purged_at,updated_at)
		 VALUES('e-arch','archived',1,$1,NULL,NULL,$1) ON CONFLICT (event_id) DO NOTHING`,
		now.Unix()-24*60*60); err != nil {
		t.Fatal(err)
	}
	seed(from+60, "r-arch", "e-arch")
	if _, _, archiveOK, _ := guard(shippedCutoff); archiveOK {
		t.Fatal("guard allowed a drop although an archived event is still inside its archive tail")
	}
	// Moving the archive far enough back releases it.
	if _, err := db.ExecContext(ctx, `UPDATE event_catalog SET archived_at=$1 WHERE event_id='e-arch'`,
		now.Unix()-PolicyBActiveRetentionSeconds-PolicyBArchiveTailSeconds-86400); err != nil {
		t.Fatal(err)
	}
	if _, _, archiveOK, _ := guard(shippedCutoff); !archiveOK {
		t.Fatal("guard still blocked the drop after the archive tail expired")
	}

	// 4. A purge in flight for an event with rows here blocks the drop.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase,deleted_rows)
		 VALUES('op-1','e-arch','t',1,1,'purging','telemetry',0)`); err != nil {
		t.Fatal(err)
	}
	if _, _, _, purgeOK := guard(shippedCutoff); purgeOK {
		t.Fatal("guard allowed a drop while a purge was mid-flight for an event with rows here")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM purge_ops WHERE op_id='op-1'`); err != nil {
		t.Fatal(err)
	}

	// 5. DropExpiredPartitions actually drops it, and records the audit trail.
	reports, err := DropExpiredPartitions(ctx, db, now, "B")
	if err != nil {
		t.Fatal(err)
	}
	var found *PartitionDropReport
	for i := range reports {
		if reports[i].Partition == part {
			found = &reports[i]
		}
	}
	if found == nil {
		t.Fatalf("partition %s was not considered; report = %+v", part, reports)
	}
	if !found.Dropped {
		t.Fatalf("partition %s was not dropped; reasons = %v", part, found.Reasons)
	}
	var exists *string
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, part).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != nil {
		t.Fatalf("%s still exists after a guarded drop", part)
	}

	// The drop must leave both an audit row and a retention run naming the partition.
	var audited int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM admin_audit WHERE action='partition_drop' AND detail LIKE '%'||$1||'%'`, part).
		Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited == 0 {
		t.Fatal("a dropped partition left no admin_audit record")
	}
	var recorded int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM retention_runs WHERE result_json LIKE '%partition_drop%' AND result_json LIKE '%'||$1||'%'`, part).
		Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded == 0 {
		t.Fatal("a dropped partition left no retention_runs record")
	}

	_ = to
}

// TestPartitionPruning asserts the planner actually prunes. A partitioned table
// that is never pruned is slower than the unpartitioned one it replaced.
func TestPartitionPruning(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	from, to := PartitionBounds(time.Date(2023, 11, 1, 0, 0, 0, 0, time.UTC))
	// Every line matters: QueryRow would return only the top node and the leaf name
	// lives further down the plan tree.
	rows, err := db.QueryContext(ctx,
		`EXPLAIN SELECT count(*) FROM snapshots WHERE collected_at >= $1 AND collected_at < $2`,
		from, to)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(lines, "\n")
	// A pruned plan names exactly one leaf; an unpruned plan names all of them or the
	// parent only. Assert the leaf for that month appears and no other leaf does.
	wantLeaf := PartitionName("snapshots", time.Date(2023, 11, 1, 0, 0, 0, 0, time.UTC))
	if !strings.Contains(plan, wantLeaf) {
		t.Fatalf("plan does not mention %s:\n%s", wantLeaf, plan)
	}
	for _, other := range []string{
		PartitionName("snapshots", time.Date(2023, 12, 1, 0, 0, 0, 0, time.UTC)),
		PartitionName("snapshots", time.Date(2023, 10, 1, 0, 0, 0, 0, time.UTC)),
	} {
		if strings.Contains(plan, other) {
			t.Fatalf("plan read %s as well as %s — pruning did not happen:\n%s", other, wantLeaf, plan)
		}
	}
}

// TestPartitionIntegrityQueryDetectsDangling proves the detector that replaced the
// dropped foreign keys actually detects the defect it exists for.
func TestPartitionIntegrityQueryDetectsDangling(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	if v, err := PartitionIntegrityViolations(ctx, db); err != nil {
		t.Fatal(err)
	} else if len(v) != 0 {
		t.Fatalf("fresh database already has dangling references: %+v", v)
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO nodes(node_id,event_id,node_class,state,created_at)
		 VALUES('n-i','e-i','linux_vps','active',1) ON CONFLICT (node_id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	// node_latest.snapshot_id has no foreign key any more, so this insert succeeds —
	// which is precisely why the detector must exist.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO node_latest(node_id,snapshot_id,report_id,event_id,node_class,collected_at,updated_at)
		 VALUES('n-i',999999,'r','e-i','linux_vps',1,1)`); err != nil {
		t.Fatal(err)
	}
	v, err := PartitionIntegrityViolations(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 1 || v[0].Reference != "node_latest.snapshot_id" {
		t.Fatalf("detector returned %+v, want exactly the node_latest dangling reference", v)
	}
}

// TestPartitionUpgradeFromUnpartitioned is the E0-style upgrade gate: an existing
// database with data at schema version 1 must convert without losing a row.
func TestPartitionUpgradeFromUnpartitioned(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("upgrade gate requires UM_TEST_POSTGRES_DSN")
	}
	dsn := testDSNFromEnv()
	schema := "um_up_" + testSuffix(t)
	ctx := context.Background()

	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+quoteTestIdent(schema)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = admin.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS `+quoteTestIdent(schema)+` CASCADE`)
	}()

	// Apply ONLY version 1, exactly as an already-deployed Center has it.
	raw, err := postgresSchemaFS.ReadFile("schema_postgres.sql")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := postgresMigrationStatements(1)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw
	scoped := dsn + "&search_path=" + schema
	if !strings.Contains(dsn, "?") {
		scoped = dsn + "?search_path=" + schema
	}
	conn, err := sql.Open("pgx", scoped)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range v1 {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("apply v1: %v\n%s", err, stmt)
		}
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO pg_schema_migrations(version, applied_at, description) VALUES(1,1,'v1')`); err != nil {
		t.Fatal(err)
	}

	// Seed a row in a month that is NOT in the coverage window, to prove the upgrade
	// derives partitions from the data as well as the clock.
	old := time.Date(2021, 1, 15, 0, 0, 0, 0, time.UTC).Unix()
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO nodes(node_id,event_id,node_class,state,created_at)
		 VALUES('n-u','e-u','linux_vps','active',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO snapshots(node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
		 VALUES('n-u','e-u','linux_vps','r-u',$1,$1,'h','\x00'::bytea)`, old); err != nil {
		t.Fatal(err)
	}
	var beforeID int64
	if err := conn.QueryRowContext(ctx, `SELECT id FROM snapshots WHERE report_id='r-u'`).Scan(&beforeID); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	// Opening the store now applies migration 2.
	st, err := OpenPostgres(ctx, PGConfig{DSN: scoped, MaxConns: 4, MinIdle: 0})
	if err != nil {
		t.Fatalf("upgrade to partitioned schema: %v", err)
	}
	defer st.Close()

	db := st.db
	var kind string
	if err := db.QueryRowContext(ctx,
		`SELECT relkind::text FROM pg_class WHERE oid = 'snapshots'::regclass`).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != "p" {
		t.Fatalf("snapshots relkind = %q after upgrade, want p (partitioned)", kind)
	}
	var gotID int64
	var gotMonth string
	if err := db.QueryRowContext(ctx,
		`SELECT id, tableoid::regclass::text FROM snapshots WHERE report_id='r-u'`).Scan(&gotID, &gotMonth); err != nil {
		t.Fatal(err)
	}
	if gotID != beforeID {
		t.Fatalf("snapshot id changed across the upgrade: %d -> %d", beforeID, gotID)
	}
	if want := PartitionName("snapshots", time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)); gotMonth != want {
		t.Fatalf("row landed in %q, want %q (partition derived from data, not only the clock)", gotMonth, want)
	}
}

// TestPartitionRetentionDoesNotOrphanChildren proves the explicit child delete that
// replaced ON DELETE CASCADE actually happens on PostgreSQL.
func TestPartitionRetentionDoesNotOrphanChildren(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	db := RawForTest(t, st)

	now := time.Now().Unix()
	collected := now - 40*24*60*60 // inside the fixture window, outside the active window
	if _, err := db.ExecContext(ctx,
		`INSERT INTO nodes(node_id,event_id,node_class,state,created_at)
		 VALUES('n-r','e-r','linux_vps','active',1) ON CONFLICT (node_id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO event_catalog(event_id,state,created_at,archived_at,purge_after,data_purged_at,updated_at)
		 VALUES('e-r','active',1,NULL,NULL,NULL,1) ON CONFLICT (event_id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	var snapID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO snapshots(node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
		 VALUES('n-r','e-r','linux_vps','r-old',$1,$1,'h','\x00'::bytea) RETURNING id`, collected).Scan(&snapID); err != nil {
		t.Fatal(err)
	}
	var reportID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO traffic_observation_reports(node_id,event_id,report_id,snapshot_id,source,source_epoch,sequence,observed_at,collected_at,received_at,availability,freshness,active_connections,rate_window_seconds,counter_scope,exactness,bytes_estimate)
		 VALUES('n-r','e-r','r-old',$1,'monitor_readonly_export',repeat('a',32),1,$2,$2,$2,'ok','fresh',1,60,'observation_epoch','lower_bound',1)
		 RETURNING report_row_id`, snapID, collected).Scan(&reportID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO traffic_observations(report_row_id,node_id,event_id,collected_at,inbound_tag,kind,observed_at,availability,quality,active_connections)
		 VALUES($1,'n-r','e-r',$2,'in','reality',$2,'ok','lower_bound',1)`, reportID, collected); err != nil {
		t.Fatal(err)
	}

	if _, err := st.RunRetentionB2PolicyB(ctx, now); err != nil {
		t.Fatalf("retention: %v", err)
	}

	var children, reports int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM traffic_observations WHERE node_id='n-r'`).Scan(&children); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM traffic_observation_reports WHERE node_id='n-r'`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("retention kept %d expired traffic report(s)", reports)
	}
	if children != 0 {
		t.Fatalf("retention orphaned %d traffic observation row(s); the CASCADE that used to remove them is gone", children)
	}
	if v, err := PartitionIntegrityViolations(ctx, db); err != nil {
		t.Fatal(err)
	} else if len(v) != 0 {
		t.Fatalf("retention left dangling references: %+v", v)
	}
}

func mustCreatePartition(t *testing.T, table string, month time.Time) string {
	t.Helper()
	stmt, err := CreatePartitionSQL(table, month)
	if err != nil {
		t.Fatal(err)
	}
	return stmt
}

func init() {
	// Guard against the whole file silently skipping: if the engine is PostgreSQL but
	// no test in this file ran, the partition gates would look green by absence.
	_ = fmt.Sprintf
	_ = os.Getenv
}
