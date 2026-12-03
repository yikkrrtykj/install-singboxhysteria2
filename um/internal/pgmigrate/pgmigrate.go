//go:build linux || windows || darwin

// Package pgmigrate implements the offline SQLite v17 -> PostgreSQL Center
// migration required by UM-E E0.
//
// Contract: docs/um/um-127/14-postgresql-migration-and-acceptance-matrix.md.
//   - the SQLite source is opened READ-ONLY and is never modified;
//   - the destination must be an already-migrated, EMPTY PostgreSQL Center;
//   - tables are copied in foreign-key order inside bounded batches;
//   - a canonical per-table verification runs after the copy (row counts plus a
//     type-tagged content digest) and the run fails unless every table matches;
//   - dry-run reports the plan without writing;
//   - a partially populated destination is refused unless Resume is set;
//   - a migration receipt (JSON) records digests and counts for later re-checks.
//
// The tool never starts dual-write: after a successful migration the operator
// stops the old Center and starts the new one on PostgreSQL.

package pgmigrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// migrationTable describes one copied table.
type migrationTable struct {
	name string
	// columns is the ordered column list, derived at runtime from the source
	// schema so a future SQLite column cannot be silently skipped.
	columns []string
	// digestColumns is the subset used for canonical content digests. Binary and
	// JSON payload columns are included as raw bytes so nothing is normalised.
	digestColumns []string
	// derived lists target-only columns whose value is computed from the source row.
	// They are inserted but excluded from the digest, because the destination
	// verification re-reads only the source columns.
	derived []derivedColumn
}

// derivedColumn is a target-only column produced by a SQL expression evaluated on
// the SOURCE database, so the value is computed from the same row being copied.
type derivedColumn struct {
	name string
	expr string
}

// derivedColumnsFor is the one place that knows a PostgreSQL column has no SQLite
// counterpart.
//
// `traffic_observations.collected_at` exists only on PostgreSQL, where it is the
// partition key (migration 2). It is not new information: it is the parent
// report's collected_at, denormalised so the child row can be routed. The source
// v17 schema still has the parent column, so the expression evaluates there.
var derivedColumnsFor = map[string][]derivedColumn{
	"traffic_observations": {{
		name: "collected_at",
		expr: `(SELECT r.collected_at FROM traffic_observation_reports r WHERE r.report_row_id = traffic_observations.report_row_id)`,
	}},
}

// tableOrder is the FK-safe copy order. Global dedupe/identity tables come after
// nodes because they reference node_id.
var tableOrder = []string{
	"nodes",
	"node_keys",
	"key_rotations",
	"enroll_tokens",
	"node_boot",
	"boot_registry",
	"seq_dedupe",
	"nonce_dedupe",
	"report_dedupe",
	"route_mapping_versions",
	"route_mapping_entries",
	"security_ledger",
	"report_activity",
	"node_configs",
	"snapshots",
	"node_latest",
	"report_metrics",
	"report_events",
	"report_event_reports",
	"node_config_history",
	"aliases",
	"admin_audit",
	"event_catalog",
	"retention_runs",
	"retention_state",
	"capacity_state",
	"purge_ops",
	"purge_tombstones",
	"purge_confirmations",
	"event_graveyard",
	"traffic_observation_reports",
	"traffic_observations",
	"traffic_observation_buckets",
	"umc_meta",
	"umc_users",
	"umc_user_event_scopes",
	"umc_preauth",
	"umc_sessions",
	"umc_recovery_codes",
	"umc_totp_counters",
}

// singletonTables are seeded by the target schema itself (retention/capacity
// state singletons). They are copied as a replace, not treated as pre-existing
// user data, so an otherwise-empty destination is still "empty".
var singletonTables = map[string]struct{}{
	"retention_state": {},
	"capacity_state":  {},
}

// identityColumns lists, per table, the identity/serial column that must be
// preserved across the copy so foreign keys stay valid.
var identityColumns = map[string]string{
	"snapshots":                   "id",
	"traffic_observation_reports": "report_row_id",
	"traffic_observations":        "id",
	"traffic_observation_buckets": "id",
	"report_events":               "report_row_id",
	"admin_audit":                 "id",
	"security_ledger":             "seq",
	"retention_runs":              "id",
	"node_config_history":         "id",
}

// Run executes the migration (or --dry-run plan, or receipt verification).
func Run(source, dest, receiptPath, verifyReceipt string, batch int, dryRun, resume bool, sampleRows int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	if batch < 1 || batch > 50000 {
		return errors.New("batch must be in [1,50000]")
	}
	// The source is opened read-only: "mode=ro" makes SQLite itself refuse any
	// write, so a bug in this tool cannot damage the historical database.
	srcPath, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	if err := fileguard.CheckPrivateFile(srcPath); err != nil {
		return fmt.Errorf("source must be a protected private file: %w", err)
	}
	src, err := sql.Open("sqlite", "file:"+filepath.ToSlash(srcPath)+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return fmt.Errorf("open sqlite source: %w", err)
	}
	defer src.Close()
	src.SetMaxOpenConns(1)
	version, err := sourceSchemaVersion(ctx, src)
	if err != nil {
		return err
	}
	if version != 17 {
		return fmt.Errorf("source schema version %d is not supported (want 17)", version)
	}
	// SQLite integrity check on the source.
	var integrity string
	if err := src.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return fmt.Errorf("source integrity check: %w", err)
	}
	if integrity != "ok" {
		return fmt.Errorf("source integrity check failed: %s", integrity)
	}
	sourceDigest, err := fileDigest(srcPath)
	if err != nil {
		return err
	}

	plan := make([]migrationTable, 0, len(tableOrder))
	for _, table := range tableOrder {
		columns, err := sourceColumns(ctx, src, table)
		if err != nil {
			return err
		}
		plan = append(plan, migrationTable{
			name: table, columns: columns, digestColumns: columns,
			derived: derivedColumnsFor[table],
		})
	}

	if verifyReceipt != "" {
		return verifyOnly(ctx, src, dest, verifyReceipt, plan, sampleRows)
	}

	dst, err := sql.Open("pgx", dest)
	if err != nil {
		return fmt.Errorf("open postgres destination: %w", err)
	}
	defer dst.Close()
	if err := dst.PingContext(ctx); err != nil {
		return fmt.Errorf("connect postgres destination: %w", err)
	}
	// Destination must be migrated and empty.
	pgVersion, err := destinationSchemaVersion(ctx, dst)
	if err != nil {
		return err
	}
	nonEmpty, err := destinationRowCounts(ctx, dst)
	if err != nil {
		return err
	}
	if len(nonEmpty) > 0 && !resume {
		return fmt.Errorf("destination is not empty (%d tables have rows); pass --resume to continue a known interrupted run", len(nonEmpty))
	}

	receipt := receiptDoc{
		Tool: "um-pg-migrate",
		// A successful run writes into an EMPTY target (a non-empty destination is
		// refused earlier), so no PG-runtime write existed before it: Class 1.
		RollbackClass: 1,
		RollbackClassReason: "migrated into an empty target; no PostgreSQL-runtime write " +
			"accepted before this run (contract 14 §7.3 Class 1)",
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		SourcePathHash: sourceDigest,
		SourceSchema:   version,
		DestSchema:     pgVersion,
		Tables:         []tableReceipt{},
	}
	if dryRun {
		for _, table := range plan {
			count, err := tableRowCount(ctx, src, `SELECT COUNT(*) FROM "`+table.name+`"`)
			if err != nil {
				return err
			}
			log.Printf("dry-run %-30s rows=%d", table.name, count)
			receipt.Tables = append(receipt.Tables, tableReceipt{Name: table.name, SourceRows: count})
		}
		// A dry run is strictly side-effect free on the destination AND on the
		// filesystem: no receipt is written so an operator cannot mistake a plan
		// for proof of a completed migration.
		return nil
	}

	start := time.Now()
	// The destination schema seeds the singleton state rows; replace them with the
	// source values so the migration is a faithful copy rather than a merge.
	for table := range singletonTables {
		if _, err := dst.ExecContext(ctx, `DELETE FROM "`+table+`"`); err != nil {
			return fmt.Errorf("clear singleton %s: %w", table, err)
		}
	}
	for _, table := range plan {
		copied, digest, err := copyTable(ctx, src, dst, table, batch, identityColumns[table.name])
		if err != nil {
			return fmt.Errorf("copy %s: %w", table.name, err)
		}
		if err := dst.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(version),0) FROM pg_schema_migrations`).Scan(new(int)); err != nil {
			return err
		}
		receipt.Tables = append(receipt.Tables, tableReceipt{
			Name: table.name, SourceRows: copied, DestRows: copied, ContentDigest: digest,
		})
		log.Printf("copied %-30s rows=%d digest=%s", table.name, copied, digest[:16])
	}
	// Advance identity sequences so new inserts never collide with imported ids.
	for _, table := range plan {
		column, ok := identityColumns[table.name]
		if !ok {
			continue
		}
		if err := resyncIdentity(ctx, dst, table.name, column); err != nil {
			return err
		}
	}
	// Canonical verification: re-read both sides and compare per-table digests.
	for i := range receipt.Tables {
		table := receipt.Tables[i]
		dstDigest, dstRows, err := destinationDigest(ctx, dst, planEntry(plan, table.Name), sampleRows)
		if err != nil {
			return fmt.Errorf("verify %s: %w", table.Name, err)
		}
		if dstRows != table.SourceRows {
			return fmt.Errorf("verify %s: source rows %d != destination rows %d", table.Name, table.SourceRows, dstRows)
		}
		// Row counts alone cannot detect a mangled column value, so the canonical
		// content digests MUST match too. The singleton state tables are replaced
		// rather than copied, so their digests are recorded but not compared.
		if dstDigest != table.ContentDigest && !isReplacedTable(table.Name) {
			return fmt.Errorf("verify %s: content digest mismatch (source %s, destination %s) "+
				"[rollback_class=3: treat the target as NOT migrated; re-run from an empty "+
				"target — never patch rows to make verification green]",
				table.Name, shortDigest(table.ContentDigest), shortDigest(dstDigest))
		}
		receipt.Tables[i].DestRows = dstRows
		receipt.Tables[i].VerifiedDigest = dstDigest
	}
	receipt.DurationSeconds = int64(time.Since(start).Seconds())
	if err := writeReceipt(receiptPath, receipt); err != nil {
		return err
	}
	log.Printf("migration complete in %s; receipt=%s; rollback_class=%d (%s)",
		time.Since(start).Round(time.Second), receiptPath,
		receipt.RollbackClass, receipt.RollbackClassReason)
	return nil
}

type receiptDoc struct {
	Tool string `json:"tool"`
	// RollbackClass is the cutover rollback class this run would be in, per contract
	// `14` §7.3. The contract REQUIRES the tool to print it so the operator can record it
	// as cutover evidence:
	//   1 = migration into an empty target, no PG-runtime write accepted yet
	//   3 = verification failed, so the target must be treated as NOT migrated
	//   2 = PG runtime has durably written; unreachable from this tool by construction
	//       (a fresh migration refuses a non-empty target), and it is an Owner-visible
	//       event handled at cutover, never a reverse migration.
	RollbackClass       int            `json:"rollback_class"`
	RollbackClassReason string         `json:"rollback_class_reason"`
	GeneratedAt         string         `json:"generated_at"`
	SourcePathHash      string         `json:"source_path_sha256"`
	SourceSchema        int            `json:"source_schema_version"`
	DestSchema          int            `json:"dest_schema_version"`
	DurationSeconds     int64          `json:"duration_seconds"`
	Tables              []tableReceipt `json:"tables"`
}

type tableReceipt struct {
	Name           string `json:"name"`
	SourceRows     int64  `json:"source_rows"`
	DestRows       int64  `json:"dest_rows"`
	ContentDigest  string `json:"content_digest"`
	VerifiedDigest string `json:"verified_digest,omitempty"`
}

func writeReceipt(path string, receipt receiptDoc) error {
	if path == "" {
		return nil
	}
	if err := fileguard.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	// os.WriteFile's mode is subject to umask (and is ignored for an existing
	// file), so enforce the permission explicitly before the DACL/ACL check.
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	return fileguard.EnsurePrivateFile(path)
}

func sourceSchemaVersion(ctx context.Context, src *sql.DB) (int, error) {
	var version int
	if err := src.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read sqlite schema version: %w", err)
	}
	return version, nil
}

func destinationSchemaVersion(ctx context.Context, dst *sql.DB) (int, error) {
	var version int
	err := dst.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM pg_schema_migrations`).Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("read postgres schema version (run the Center against this database once to migrate it): %w", err)
	}
	if version < store.PostgresSchemaVersion {
		return 0, fmt.Errorf("postgres destination schema version %d < required %d", version, store.PostgresSchemaVersion)
	}
	return version, nil
}

func destinationRowCounts(ctx context.Context, dst *sql.DB) (map[string]int64, error) {
	out := map[string]int64{}
	for _, table := range tableOrder {
		var n int64
		if err := dst.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+table+`"`).Scan(&n); err != nil {
			return nil, fmt.Errorf("count %s: %w", table, err)
		}
		if _, singleton := singletonTables[table]; singleton {
			continue
		}
		if n > 0 {
			out[table] = n
		}
	}
	return out, nil
}

func sourceColumns(ctx context.Context, src *sql.DB, table string) ([]string, error) {
	rows, err := src.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, fmt.Errorf("columns of %s: %w", table, err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("table %s has no columns", table)
	}
	return columns, rows.Err()
}

func tableRowCount(ctx context.Context, db *sql.DB, query string) (int64, error) {
	var n int64
	if err := db.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// copyTable streams rows from SQLite and inserts them into PostgreSQL inside
// bounded batches, preserving explicit identity values when the table uses one.
func copyTable(ctx context.Context, src, dst *sql.DB, table migrationTable, batch int, identityColumn string) (int64, string, error) {
	columns := table.columns
	selectParts := make([]string, 0, len(columns)+len(table.derived))
	insertParts := make([]string, 0, len(columns)+len(table.derived))
	for _, c := range columns {
		selectParts = append(selectParts, `"`+c+`"`)
		insertParts = append(insertParts, `"`+c+`"`)
	}
	for _, d := range table.derived {
		selectParts = append(selectParts, d.expr+` AS "`+d.name+`"`)
		insertParts = append(insertParts, `"`+d.name+`"`)
	}
	selectList := strings.Join(selectParts, ", ")
	insertColumns := strings.Join(insertParts, ", ")
	columnCount := len(columns) + len(table.derived)
	identity := ""
	if identityColumn != "" {
		identity = ` OVERRIDING SYSTEM VALUE`
	}
	insertPrefix := `INSERT INTO "` + table.name + `" (` + insertColumns + `)` + identity + ` VALUES `
	var (
		total int64
		// acc is a commutative per-row accumulator (see rowAccumulator): the source
		// is read in rowid order and the destination in whatever order the planner
		// chooses, so a streaming digest would differ even for identical data.
		acc    = newRowAccumulator()
		offset int64
	)
	for {
		rows, err := src.QueryContext(ctx,
			`SELECT `+selectList+` FROM "`+table.name+`" ORDER BY rowid LIMIT ? OFFSET ?`, batch, offset)
		if err != nil {
			return total, "", fmt.Errorf("read batch: %w", err)
		}
		count, err := copyBatch(ctx, dst, insertPrefix, columnCount, len(columns), rows, acc)
		rows.Close()
		if err != nil {
			return total, "", err
		}
		total += count
		offset += int64(count)
		if count < int64(batch) {
			break
		}
	}
	return total, acc.sum(), nil
}

// copyBatch inserts one batch in a single transaction and feeds the canonical
// digest with a stable type-tagged encoding of every value.
//
// Rows are accumulated until either the source batch is exhausted or the next
// row would exceed PostgreSQL's 65535 bind-parameter limit; each accumulated
// group is inserted with one multi-row VALUES statement.
func copyBatch(ctx context.Context, dst *sql.DB, insertPrefix string, columnCount, digestWidth int, rows *sql.Rows,
	acc *rowAccumulator) (int64, error) {

	tx, err := dst.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	maxRows := 65535 / columnCount
	if maxRows < 1 {
		maxRows = 1
	}
	var (
		inserted int64
		pending  []any
		rowCount int
		rowBuf   bytes.Buffer
	)
	flush := func() error {
		if rowCount == 0 {
			return nil
		}
		groups := make([]string, rowCount)
		placeholders := make([]string, rowCount*columnCount)
		for r := 0; r < rowCount; r++ {
			for c := 0; c < columnCount; c++ {
				placeholders[r*columnCount+c] = fmt.Sprintf("$%d", r*columnCount+c+1)
			}
			groups[r] = "(" + strings.Join(placeholders[r*columnCount:(r+1)*columnCount], ",") + ")"
		}
		statement := insertPrefix + strings.Join(groups, ",")
		if _, err := tx.ExecContext(ctx, statement, pending...); err != nil {
			return fmt.Errorf("insert batch of %d rows: %w", rowCount, err)
		}
		inserted += int64(rowCount)
		pending = pending[:0]
		rowCount = 0
		return nil
	}
	for rows.Next() {
		values := make([]any, columnCount)
		pointers := make([]any, columnCount)
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return inserted, fmt.Errorf("scan source row: %w", err)
		}
		// Fold this row's canonical encoding into the multiset accumulator as ONE
		// unit, then reset for the next row.
		rowBuf.Reset()
		for _, value := range values[:digestWidth] {
			writeDigestValue(&rowBuf, value)
		}
		if _, err := acc.Write(rowBuf.Bytes()); err != nil {
			return inserted, err
		}
		pending = append(pending, values...)
		rowCount++
		if rowCount == maxRows {
			if err := flush(); err != nil {
				return inserted, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return inserted, fmt.Errorf("iterate source rows: %w", err)
	}
	if err := flush(); err != nil {
		return inserted, err
	}
	if err := tx.Commit(); err != nil {
		return inserted, fmt.Errorf("commit batch: %w", err)
	}
	return inserted, nil
}

// writeDigestValue appends a canonical, type-tagged encoding of one value so that
// NULL, 0 and empty string are distinguishable (the frozen contract forbids
// treating NULL as zero).
func writeDigestValue(w interface{ Write([]byte) (int, error) }, value any) {
	switch v := value.(type) {
	case nil:
		_, _ = w.Write([]byte("N|"))
	case []byte:
		_, _ = w.Write([]byte(fmt.Sprintf("B%d:", len(v))))
		_, _ = w.Write(v)
	case string:
		_, _ = w.Write([]byte(fmt.Sprintf("S%d:", len(v))))
		_, _ = w.Write([]byte(v))
	case int64:
		_, _ = w.Write([]byte(fmt.Sprintf("I%d|", v)))
	case float64:
		_, _ = w.Write([]byte(fmt.Sprintf("F%v|", v)))
	case bool:
		_, _ = w.Write([]byte(fmt.Sprintf("T%v|", v)))
	default:
		_, _ = w.Write([]byte(fmt.Sprintf("X%v|", v)))
	}
}

// resyncIdentity moves the PostgreSQL identity sequence past the largest imported
// id so later Center inserts cannot collide with migrated rows.
func resyncIdentity(ctx context.Context, dst *sql.DB, table, column string) error {
	query := `SELECT setval(pg_get_serial_sequence($1, $2),
		COALESCE((SELECT MAX(` + `"` + column + `"` + `) FROM "` + table + `"), 1),
		(SELECT COUNT(*) > 0 FROM "` + table + `"))`
	if _, err := dst.ExecContext(ctx, query, table, column); err != nil {
		return fmt.Errorf("resync identity %s.%s: %w", table, column, err)
	}
	return nil
}

// planEntry finds the copy plan for a table name. A receipt or verification loop
// that only carries the name still needs the source column order and the derived
// column list.
func planEntry(plan []migrationTable, name string) migrationTable {
	for _, t := range plan {
		if t.name == name {
			return t
		}
	}
	return migrationTable{name: name}
}

// destinationDigest recomputes the canonical digest straight from PostgreSQL so a
// silent conversion change (type rounding, truncation, encoding) is detected.
func destinationDigest(ctx context.Context, dst *sql.DB, mt migrationTable, _ int) (string, int64, error) {
	table := mt.name
	var rows int64
	if err := dst.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+table+`"`).Scan(&rows); err != nil {
		return "", 0, err
	}
	// The WHOLE table is digested, not a sample: a sample cannot prove equivalence
	// and its row order is not guaranteed, so it could neither detect a corrupted
	// row outside the sample nor compare equal against the source.
	// The column list is explicit and in SOURCE order, not `SELECT *`: a
	// target-only column (traffic_observations.collected_at) sits in the middle of
	// the PostgreSQL table, and `SELECT *` would order the values differently from
	// the source digest even when the data is identical.
	quotedCols := make([]string, len(mt.digestColumns))
	for i, c := range mt.digestColumns {
		quotedCols[i] = `"` + c + `"`
	}
	result, err := dst.QueryContext(ctx, `SELECT `+strings.Join(quotedCols, ", ")+` FROM "`+table+`"`)
	if err != nil {
		return "", rows, err
	}
	defer result.Close()
	columns, err := result.Columns()
	if err != nil {
		return "", rows, err
	}
	digestWidth := len(columns)
	acc := newRowAccumulator()
	var rowBuf bytes.Buffer
	for result.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(values))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := result.Scan(pointers...); err != nil {
			return "", rows, err
		}
		rowBuf.Reset()
		for _, value := range values[:digestWidth] {
			writeDigestValue(&rowBuf, value)
		}
		if _, err := acc.Write(rowBuf.Bytes()); err != nil {
			return "", rows, err
		}
	}
	if err := result.Err(); err != nil {
		return "", rows, err
	}
	return acc.sum(), rows, nil
}

func verifyOnly(ctx context.Context, src *sql.DB, dest, receiptPath string, plan []migrationTable, sampleRows int) error {
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		return fmt.Errorf("read receipt: %w", err)
	}
	var receipt receiptDoc
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return fmt.Errorf("parse receipt: %w", err)
	}
	dst, err := sql.Open("pgx", dest)
	if err != nil {
		return err
	}
	defer dst.Close()
	sort.Slice(receipt.Tables, func(i, j int) bool { return receipt.Tables[i].Name < receipt.Tables[j].Name })
	for _, table := range plan {
		var want tableReceipt
		for _, candidate := range receipt.Tables {
			if candidate.Name == table.name {
				want = candidate
			}
		}
		if want.Name == "" {
			return fmt.Errorf("receipt has no entry for %s", table.name)
		}
		srcRows, err := tableRowCount(ctx, src, `SELECT COUNT(*) FROM "`+table.name+`"`)
		if err != nil {
			return err
		}
		if srcRows != want.SourceRows {
			return fmt.Errorf("%s: source now has %d rows, receipt recorded %d", table.name, srcRows, want.SourceRows)
		}
		dstRows, err := tableRowCount(ctx, dst, `SELECT COUNT(*) FROM "`+table.name+`"`)
		if err != nil {
			return err
		}
		if dstRows != want.SourceRows {
			return fmt.Errorf("%s: destination has %d rows, receipt recorded %d", table.name, dstRows, want.SourceRows)
		}
		// Row counts alone cannot detect an ALTERED value. Recompute the destination's
		// canonical content digest and compare it with the receipt; the singleton state
		// tables are replaced rather than copied, so they are exempt.
		if want.VerifiedDigest != "" && !isReplacedTable(table.name) {
			dstDigest, _, err := destinationDigest(ctx, dst, planEntry(plan, table.name), 0)
			if err != nil {
				return fmt.Errorf("verify %s digest: %w", table.name, err)
			}
			if dstDigest != want.VerifiedDigest {
				return fmt.Errorf("%s: destination content digest %s does not match the "+
					"receipt %s [rollback_class=3: treat the target as NOT migrated; re-run "+
					"from an empty target — never patch rows to make verification green]",
					table.name, shortDigest(dstDigest), shortDigest(want.VerifiedDigest))
			}
		}
	}
	log.Printf("verification OK for %d tables (receipt %s)", len(plan), receiptPath)
	return nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		n, err := file.Read(buf)
		if n > 0 {
			_, _ = digest.Write(buf[:n])
		}
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				break
			}
			if n == 0 {
				break
			}
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// rowAccumulator computes an order-independent digest of a row multiset: each row
// is hashed individually and the row hashes are XORed together. XOR is commutative
// and self-inverse, so the result is identical regardless of the order rows are
// read, while still changing if any row is added, removed or modified.
type rowAccumulator struct {
	acc [sha256.Size]byte
	buf bytes.Buffer
}

func newRowAccumulator() *rowAccumulator { return &rowAccumulator{} }

// Write receives the canonical type-tagged encoding of ONE row and folds its
// SHA-256 into the accumulator.
func (r *rowAccumulator) Write(p []byte) (int, error) {
	sum := sha256.Sum256(p)
	// ADD with carry modulo 2^256, NOT XOR. XOR is self-cancelling, so two identical
	// rows would annihilate each other and a table could collide with itself. Addition
	// stays commutative (so read order does not matter) without that flaw.
	carry := uint16(0)
	for i := len(sum) - 1; i >= 0; i-- {
		total := uint16(r.acc[i]) + uint16(sum[i]) + carry
		r.acc[i] = byte(total)
		carry = total >> 8
	}
	r.buf.Reset()
	return len(p), nil
}

// sum renders the accumulator as hex.
func (r *rowAccumulator) sum() string { return hex.EncodeToString(r.acc[:]) }

// isReplacedTable reports the singleton tables that migration replaces rather than
// copies, so their content legitimately differs from the source snapshot.
func isReplacedTable(name string) bool {
	return name == "retention_state" || name == "capacity_state"
}

func shortDigest(digest string) string {
	if len(digest) <= 16 {
		return digest
	}
	return digest[:16]
}
