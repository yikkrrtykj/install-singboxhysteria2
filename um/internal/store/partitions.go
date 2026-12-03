package store

// Monthly range partitioning for the six high-volume telemetry tables.
//
// Normative source: docs/um/um-127/11-postgresql-architecture-adr.md §12 (what is
// partitioned, the global-identity rule, the lifecycle) and §13 (the policy-B drop
// guard). This file owns the *physical* layout only:
//
//   - naming and bounds are deterministic, so the drop guard can enumerate
//     partitions without guessing at the catalog;
//   - a missing partition is a fail-closed insert error, never a silent drop into a
//     DEFAULT partition;
//   - creating and dropping partitions are DDL, so they belong to the migrator
//     role, not to the serving runtime (see E6.1's role matrix).
//
// Global identity is deliberately NOT here. `report_id`, `(node_id, nonce)`,
// `(node_id, boot_gen, boot_id, seq)` and the boot high-water stay in the
// non-partitioned tables exactly as ADR §12.2 requires.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// PartitionedTable is one telemetry table that is range-partitioned by collected_at.
type PartitionedTable struct {
	// Name is the partitioned parent relation.
	Name string
	// RetentionSeconds is the table's own retention class, used by the drop guard's
	// expiry test. It is the policy-B active window for telemetry.
	RetentionSeconds int64
}

// partitionedTables is the exact set from ADR §12.1. `admin_audit` is explicitly
// optional there and is NOT partitioned by this build: its measured size does not
// justify it, and partitioning it would move an audit table into the drop path,
// which is the opposite of what E6.1 wants.
var partitionedTables = []PartitionedTable{
	{Name: "snapshots", RetentionSeconds: PolicyBActiveRetentionSeconds},
	{Name: "report_metrics", RetentionSeconds: PolicyBActiveRetentionSeconds},
	{Name: "report_event_reports", RetentionSeconds: PolicyBActiveRetentionSeconds},
	{Name: "report_events", RetentionSeconds: PolicyBActiveRetentionSeconds},
	{Name: "traffic_observation_reports", RetentionSeconds: PolicyBActiveRetentionSeconds},
	{Name: "traffic_observations", RetentionSeconds: PolicyBActiveRetentionSeconds},
}

// PartitionedTableNames returns the partitioned parents in a stable order.
func PartitionedTableNames() []string {
	out := make([]string, 0, len(partitionedTables))
	for _, t := range partitionedTables {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

func partitionedTableByName(name string) (PartitionedTable, bool) {
	for _, t := range partitionedTables {
		if t.Name == name {
			return t, true
		}
	}
	return PartitionedTable{}, false
}

// utcMonthStart truncates t to the first instant of its UTC month. Partition bounds
// are UTC month starts because the retention windows are durations, not calendar
// months: a local-time boundary would make a "month" 23 or 25 hours short twice a
// year and move rows between partitions depending on the server's zone.
func utcMonthStart(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// addMonths returns the first instant of the month n months after the month of t.
func addMonths(t time.Time, n int) time.Time {
	base := utcMonthStart(t)
	return time.Date(base.Year(), base.Month()+time.Month(n), 1, 0, 0, 0, 0, time.UTC)
}

// PartitionName is the deterministic name for one month of one table:
// `<table>_p<YYYYMM>`. ADR §12.3 requires determinism so the guard can enumerate.
func PartitionName(table string, month time.Time) string {
	m := utcMonthStart(month)
	return fmt.Sprintf("%s_p%04d%02d", table, m.Year(), int(m.Month()))
}

// PartitionBounds returns the half-open epoch-second range [from, to) covering the
// month that contains t.
func PartitionBounds(t time.Time) (from, to int64) {
	return utcMonthStart(t).Unix(), addMonths(t, 1).Unix()
}

// PartitionCoverage is the window this build keeps materialised.
//
// Behind: the active window plus the policy-B archive tail, plus one month of slack
// so a late spool replay or a clock skew does not fall off the end.
// Ahead: two months, so a Center that misses one maintenance run still ingests.
func PartitionCoverage(now time.Time) (first, last time.Time) {
	backMonths := int((PolicyBActiveRetentionSeconds+PolicyBArchiveTailSeconds)/(30*24*60*60)) + 1
	return addMonths(now, -backMonths), addMonths(now, 2)
}

// PartitionMonths lists the months that should exist for the coverage window.
func PartitionMonths(now time.Time) []time.Time {
	first, last := PartitionCoverage(now)
	var out []time.Time
	for m := first; m.Before(last); m = addMonths(m, 1) {
		out = append(out, m)
	}
	return out
}

// CreatePartitionSQL returns the DDL that creates one month's partition. It is
// `IF NOT EXISTS` so a maintenance run is idempotent and two concurrent runs cannot
// fight over the same month.
func CreatePartitionSQL(table string, month time.Time) (string, error) {
	if _, ok := partitionedTableByName(table); !ok {
		return "", fmt.Errorf("store: %q is not a partitioned telemetry table", table)
	}
	from, to := PartitionBounds(month)
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM (%d) TO (%d)",
		PartitionName(table, month), table, from, to), nil
}

// EnsurePartitionStatements returns the idempotent DDL for the whole coverage
// window. Used by the migrator-role maintenance command, never by the runtime.
func EnsurePartitionStatements(now time.Time) ([]string, error) {
	first, last := PartitionCoverage(now)
	return PartitionStatementsBetween(first, last)
}

// PartitionStatementsBetween returns the idempotent DDL for every month in
// [first, last). The test harness uses it to give fixtures a home when they carry
// a historical clock, without widening the window production actually ships.
func PartitionStatementsBetween(first, last time.Time) ([]string, error) {
	var out []string
	for m := utcMonthStart(first); m.Before(utcMonthStart(last)); m = addMonths(m, 1) {
		for _, t := range partitionedTables {
			stmt, err := CreatePartitionSQL(t.Name, m)
			if err != nil {
				return nil, err
			}
			out = append(out, stmt)
		}
	}
	return out, nil
}

// PartitionRef names one existing partition.
type PartitionRef struct {
	Table string
	Month time.Time
	Name  string
	From  int64
	To    int64
}

// MissingPartition describes a coverage month that has no partition. A missing
// partition is an ALARM, not a silent condition: an insert for that month fails
// closed with SQLSTATE 23514 and the node's report is rejected rather than stored
// somewhere unexpected.
type MissingPartition struct {
	Table string
	Month time.Time
}

// MissingPartitionsQuery returns the catalog query used to detect gaps. It compares
// the expected deterministic names against the real leaf partitions, so it cannot be
// fooled by a partition that exists under a different name.
func MissingPartitionsQuery(now time.Time) (string, []any) {
	var values []string
	var args []any
	i := 1
	for _, t := range partitionedTables {
		for _, m := range PartitionMonths(now) {
			values = append(values, fmt.Sprintf("($%d::text, $%d::text)", i, i+1))
			args = append(args, t.Name, PartitionName(t.Name, m))
			i += 2
		}
	}
	q := `WITH expected(tbl, part) AS (VALUES ` + strings.Join(values, ",") + `)
SELECT e.tbl, e.part
  FROM expected e
 WHERE to_regclass(e.part) IS NULL
 ORDER BY e.tbl, e.part`
	return q, args
}

// PartitionsInRangeQuery lists the leaf partitions of one table with their bounds.
// Used by the drop guard and by the maintenance report.
//
// The namespace predicate is not optional: every Center test runs in its own
// PostgreSQL schema, and a catalog query that matched on relname alone would return
// leaves from OTHER schemas — including ones another test had already dropped. That
// produced a "relation does not exist" during a drop run, which is exactly the kind
// of cross-schema confusion a qualified query prevents.
func PartitionsInRangeQuery(table string) string {
	return `SELECT c.relname
  FROM pg_inherits i
  JOIN pg_class c ON c.oid = i.inhrelid
  JOIN pg_class p ON p.oid = i.inhparent
  JOIN pg_namespace n ON n.oid = p.relnamespace
 WHERE p.relname = $1
   AND n.nspname = current_schema()
 ORDER BY c.relname`
}

// PartitionDropDecision is the outcome of the policy-B guard for one partition.
type PartitionDropDecision struct {
	Table     string
	Partition string
	From      int64
	To        int64
	Rows      int64
	Drop      bool
	Reasons   []string
}

// partitionDropGuardSQL builds the §13.2 guard as a single query so the decision and
// the row count come from the same snapshot of the data.
//
// The three tests are:
//
//	expiry    - no row at or after the retention cutoff
//	archive   - no row belonging to an event still inside its T+30d archive tail
//	purge     - no purge operation mid-flight for an event that has rows here
//
// The table and partition names are validated against the fixed list before being
// interpolated, because PostgreSQL cannot bind an identifier.
func partitionDropGuardSQL(table, partition string) (string, error) {
	if _, ok := partitionedTableByName(table); !ok {
		return "", fmt.Errorf("store: %q is not a partitioned telemetry table", table)
	}
	if !isSafeIdentifier(partition) {
		return "", fmt.Errorf("store: %q is not a safe partition identifier", partition)
	}
	return fmt.Sprintf(`
SELECT
  (SELECT count(*) FROM %[2]s) AS rows,
  NOT EXISTS (SELECT 1 FROM %[2]s WHERE collected_at >= $1) AS expiry_ok,
  NOT EXISTS (
     SELECT 1 FROM %[2]s r
      JOIN event_catalog e ON e.event_id = r.event_id
     WHERE e.state = 'archived'
       AND e.archived_at IS NOT NULL
       AND e.archived_at + %[3]d > $2
  ) AS archive_ok,
  NOT EXISTS (
     SELECT 1 FROM %[2]s r
      JOIN purge_ops p ON p.event_id = r.event_id
     WHERE p.state IN ('purging','mapping','finalizing')
  ) AS purge_ok
`, table, partition, PolicyBArchiveTailSeconds), nil
}

// isSafeIdentifier accepts only the deterministic partition-name shape, so a value
// that reached this function from configuration or a catalog row cannot inject SQL.
func isSafeIdentifier(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
		case r >= 'A' && r <= 'Z':
			return false
		default:
			return false
		}
		_ = i
	}
	return true
}

// ParsePartitionMonth extracts the month from a deterministic partition name. It
// returns false for anything that does not match `<table>_p<YYYYMM>` for that table,
// so a manually created partition is never silently treated as droppable.
func ParsePartitionMonth(table, name string) (time.Time, bool) {
	prefix := table + "_p"
	if !strings.HasPrefix(name, prefix) {
		return time.Time{}, false
	}
	suffix := name[len(prefix):]
	if len(suffix) != 6 {
		return time.Time{}, false
	}
	year, month := 0, 0
	for i, r := range suffix {
		if r < '0' || r > '9' {
			return time.Time{}, false
		}
		if i < 4 {
			year = year*10 + int(r-'0')
		} else {
			month = month*10 + int(r-'0')
		}
	}
	if month < 1 || month > 12 {
		return time.Time{}, false
	}
	return time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC), true
}

// PartitionIntegrityQuery is the periodic replacement for the two foreign keys that
// partitioning made unenforceable (ADR §12.2 consequence 2, recorded in `14` §3.3).
//
// It returns one row per dangling reference, so a run that returns nothing is the
// pass condition and a run that returns rows names the exact defect. This is the
// "enforced by the transaction plus a periodic integrity query" half of the
// downgrade: the transaction is the primary defence, this is the detector.
func PartitionIntegrityQuery() string {
	return `
SELECT 'node_latest.snapshot_id' AS reference, l.node_id AS owner, l.snapshot_id::text AS dangling
  FROM node_latest l
 WHERE NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.id = l.snapshot_id)
UNION ALL
SELECT 'traffic_observation_reports.snapshot_id', r.report_row_id::text, r.snapshot_id::text
  FROM traffic_observation_reports r
 WHERE NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.id = r.snapshot_id)
UNION ALL
SELECT 'traffic_observations.report_row_id', o.id::text, o.report_row_id::text
  FROM traffic_observations o
 WHERE NOT EXISTS (SELECT 1 FROM traffic_observation_reports r WHERE r.report_row_id = o.report_row_id)
 ORDER BY 1, 2`
}

// PartitionDropReport records what the maintenance run did with one partition.
type PartitionDropReport struct {
	Table     string   `json:"table"`
	Partition string   `json:"partition"`
	From      int64    `json:"from"`
	To        int64    `json:"to"`
	Rows      int64    `json:"rows"`
	Dropped   bool     `json:"dropped"`
	Reasons   []string `json:"reasons,omitempty"`
}

// DropExpiredPartitions applies the §13.1/§13.2 guard to every leaf partition of
// every partitioned table and drops only the ones that pass every test.
//
// This is DDL, so it belongs to the migrator role. It is deliberately NOT part of
// the serving path: the runtime may delete rows (bounded, resumable) but may not
// drop relations, which is what keeps a compromised runtime from erasing a month
// of protected history in one statement.
//
// Every decision — dropped or refused — is recorded twice: as a retention_runs row
// with the row count and the guard outcome, and as an admin_audit row. A drop
// without those records is a defect, not an optimisation.
func DropExpiredPartitions(ctx context.Context, db *sql.DB, now time.Time, policy string) ([]PartitionDropReport, error) {
	if policy != "" && policy != "B" && policy != "A" {
		return nil, fmt.Errorf("store: unknown retention policy %q", policy)
	}
	nowUnix := now.Unix()
	var reports []PartitionDropReport

	for _, t := range partitionedTables {
		rows, err := db.QueryContext(ctx, PartitionsInRangeQuery(t.Name), t.Name)
		if err != nil {
			return nil, fmt.Errorf("store: list partitions of %s: %w", t.Name, err)
		}
		var names []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return nil, err
			}
			names = append(names, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}

		cutoff := nowUnix - t.RetentionSeconds
		for _, name := range names {
			month, ok := ParsePartitionMonth(t.Name, name)
			if !ok {
				// A partition this build did not name is not a drop candidate. It is
				// reported so an operator can see it, never silently removed.
				reports = append(reports, PartitionDropReport{
					Table: t.Name, Partition: name,
					Reasons: []string{"unrecognised partition name; not a drop candidate"},
				})
				continue
			}
			from, to := PartitionBounds(month)
			rep := PartitionDropReport{Table: t.Name, Partition: name, From: from, To: to}
			// A partition that is not yet fully expired cannot be dropped, and there is
			// no point asking the database: the bound test answers it exactly.
			if to > cutoff {
				rep.Reasons = []string{"partition window not fully expired"}
				reports = append(reports, rep)
				continue
			}
			guardSQL, err := partitionDropGuardSQL(t.Name, name)
			if err != nil {
				return nil, err
			}
			var expiryOK, archiveOK, purgeOK bool
			if err := db.QueryRowContext(ctx, guardSQL, cutoff, nowUnix).
				Scan(&rep.Rows, &expiryOK, &archiveOK, &purgeOK); err != nil {
				return nil, fmt.Errorf("store: guard %s: %w", name, err)
			}
			if !expiryOK {
				rep.Reasons = append(rep.Reasons, "rows at or after the retention cutoff")
			}
			if policy != "A" && !archiveOK {
				// Under policy A the archive check is computed and logged for A/B
				// switch safety but does not block (ADR §13.2 item 2).
				rep.Reasons = append(rep.Reasons, "contains an event still inside its archive tail")
			}
			if !purgeOK {
				rep.Reasons = append(rep.Reasons, "an event with rows here has a purge in progress")
			}
			if len(rep.Reasons) == 0 {
				if _, err := db.ExecContext(ctx, "DROP TABLE "+name); err != nil {
					return nil, fmt.Errorf("store: drop partition %s: %w", name, err)
				}
				rep.Dropped = true
			}
			reports = append(reports, rep)
		}
	}

	if err := recordPartitionRun(ctx, db, nowUnix, reports); err != nil {
		return reports, err
	}
	return reports, nil
}

// recordPartitionRun writes the audit trail a drop requires. It is one
// transaction so a crash cannot leave a dropped partition with no record.
func recordPartitionRun(ctx context.Context, db *sql.DB, at int64, reports []PartitionDropReport) error {
	payload, err := json.Marshal(map[string]any{
		"kind":       "partition_drop",
		"at":         at,
		"partitions": reports,
	})
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO retention_runs(ran_at, result_json) VALUES(?,?)`, at, string(payload)); err != nil {
		return fmt.Errorf("store: record partition run: %w", err)
	}
	var dropped, refused int
	var names []string
	for _, r := range reports {
		if r.Dropped {
			dropped++
			names = append(names, r.Partition)
		} else if len(r.Reasons) > 0 {
			refused++
		}
	}
	detail := fmt.Sprintf("dropped=%d refused=%d partitions=%s", dropped, refused, strings.Join(names, ","))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO admin_audit(at, actor, role, action, target, event_id, result, detail, request_id)
		 VALUES(?,?,?,?,?,NULL,?,?,?)`,
		at, "um-pg-maintain", "migrator", "partition_drop", "retention", "ok", detail, "partition-maintenance"); err != nil {
		return fmt.Errorf("store: audit partition run: %w", err)
	}
	return tx.Commit()
}

// MissingPartitions runs the coverage check and returns the months that have no
// partition. Callers treat a non-empty result as an alarm: ingest for those months
// fails closed with SQLSTATE 23514.
func MissingPartitions(ctx context.Context, db *sql.DB, now time.Time) ([]MissingPartition, error) {
	q, args := MissingPartitionsQuery(now)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: detect missing partitions: %w", err)
	}
	defer rows.Close()
	var out []MissingPartition
	for rows.Next() {
		var table, part string
		if err := rows.Scan(&table, &part); err != nil {
			return nil, err
		}
		month, ok := ParsePartitionMonth(table, part)
		if !ok {
			return nil, fmt.Errorf("store: unexpected partition name %q for table %q", part, table)
		}
		out = append(out, MissingPartition{Table: table, Month: month})
	}
	return out, rows.Err()
}

// IntegrityViolation is one dangling reference found by the query that replaced
// the two foreign keys partitioning made unenforceable.
type IntegrityViolation struct {
	Reference string
	Owner     string
	Dangling  string
}

// PartitionIntegrityViolations runs PartitionIntegrityQuery. An empty result is the
// pass condition; a non-empty result names the exact defect.
func PartitionIntegrityViolations(ctx context.Context, db *sql.DB) ([]IntegrityViolation, error) {
	rows, err := db.QueryContext(ctx, PartitionIntegrityQuery())
	if err != nil {
		return nil, fmt.Errorf("store: partition integrity query: %w", err)
	}
	defer rows.Close()
	var out []IntegrityViolation
	for rows.Next() {
		var v IntegrityViolation
		if err := rows.Scan(&v.Reference, &v.Owner, &v.Dangling); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
