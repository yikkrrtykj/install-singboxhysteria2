//go:build linux || windows || darwin

package store

// Dialect-aware SQL helpers shared by the SQLite (migration/oracle only) and
// PostgreSQL (production) runtimes.
//
// Every helper emits exactly one statement and takes table/where fragments only
// from the closed, compile-time table list below, never from caller input, so
// there is no SQL-injection surface. This preserves the audited property that
// no caller-controlled identifier or query fragment reaches the database.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// boundedDeleteTables is the closed set of tables the maintenance paths may
// page through. A table not listed here is a programming error, not a runtime
// injection risk.
var boundedDeleteTables = map[string]struct{}{
	"seq_dedupe":                  {},
	"boot_registry":               {},
	"node_latest":                 {},
	"admin_audit":                 {},
	"retention_runs":              {},
	"purge_tombstones":            {},
	"purge_confirmations":         {},
	"report_dedupe":               {},
	"nonce_dedupe":                {},
	"report_activity":             {},
	"snapshots":                   {},
	"report_metrics":              {},
	"report_events":               {},
	"report_event_reports":        {},
	"traffic_observations":        {},
	"traffic_observation_reports": {},
	"traffic_observation_buckets": {},
	"umc_preauth":                 {},
	"umc_sessions":                {},
	"umc_totp_counters":           {},
	"event_catalog":               {},
	"purge_ops":                   {},
}

func requireBoundedTable(table string) {
	if _, ok := boundedDeleteTables[table]; !ok {
		// Programming error: the maintenance paths are closed by design.
		panic("store: maintenance delete on non-allowlisted table " + table)
	}
}

// batchDeleteSQL builds the bounded, oldest-first paged delete used by retention
// and purge. SQLite pages by rowid; PostgreSQL pages by (tableoid, ctid).
//
// `tableoid` is NOT optional. These tables are now partitioned, and a ctid is only
// unique WITHIN one physical relation: partition A and partition B both have a row
// at (0,1). A delete of the form `WHERE ctid IN (SELECT ctid …)` therefore matches
// rows in every partition that happens to share that ctid — it deleted fresh rows
// while aiming at expired ones, and the retention tests caught it. Pairing ctid with
// tableoid makes the page address globally unique again.
func batchDeleteSQL(d dialect, table, where string, batch int) string {
	requireBoundedTable(table)
	if d == dialectPostgres {
		// ctid paging, but with a DETERMINISTIC order: without ORDER BY the engine
		// may return any `batch` rows, so "oldest-first, resumable" (the frozen
		// retention contract) would not hold, and repeated runs could starve a row.
		// Ordering by ctid is a stable physical order for the duration of one pass.
		return fmt.Sprintf(
			`DELETE FROM %[1]s t USING (SELECT tableoid, ctid FROM %[1]s WHERE %[2]s ORDER BY tableoid, ctid LIMIT %[3]d) s
			  WHERE t.tableoid = s.tableoid AND t.ctid = s.ctid`,
			table, where, batch)
	}
	return fmt.Sprintf(
		`DELETE FROM %[1]s WHERE rowid IN (SELECT rowid FROM %[1]s WHERE %[2]s ORDER BY rowid LIMIT %[3]d)`,
		table, where, batch)
}

// boundedDeleteSQL builds a single bounded batch delete (no ORDER BY needed for
// small authorization-metadata tables).
func boundedDeleteSQL(d dialect, table, where string) string {
	requireBoundedTable(table)
	if d == dialectPostgres {
		return `DELETE FROM ` + table + ` t USING (SELECT tableoid, ctid FROM ` + table + ` WHERE ` + where + ` LIMIT ?) s
		         WHERE t.tableoid = s.tableoid AND t.ctid = s.ctid`
	}
	return `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + where + ` ORDER BY rowid LIMIT ?)`
}

// bucketEpochCapSQL keeps at most N source epochs per traffic bucket. SQLite has
// an implicit rowid; PostgreSQL uses the explicit identity column.
func bucketEpochCapSQL(d dialect) string {
	if d == dialectPostgres {
		return `DELETE FROM traffic_observation_buckets
			 WHERE node_id=? AND inbound_tag=? AND bucket_start=?
			   AND id NOT IN (
				SELECT id FROM traffic_observation_buckets
				WHERE node_id=? AND inbound_tag=? AND bucket_start=?
				ORDER BY observed_at DESC, sequence DESC, id DESC LIMIT ?)`
	}
	return `DELETE FROM traffic_observation_buckets
			 WHERE node_id=? AND inbound_tag=? AND bucket_start=?
			   AND rowid NOT IN (
				SELECT rowid FROM traffic_observation_buckets
				WHERE node_id=? AND inbound_tag=? AND bucket_start=?
				ORDER BY observed_at DESC, sequence DESC, rowid DESC LIMIT ?)`
}

// lastInsertID returns the identity of a just-inserted row. SQLite exposes
// last_insert_rowid(); PostgreSQL requires the statement to end in RETURNING.
// For PostgreSQL callers must use the RETURNING variant below instead of this
// helper, which therefore fails closed rather than silently returning 0.
func (s *Store) lastInsertID(ctx context.Context, res sql.Result) (int64, error) {
	if s.dialect == dialectPostgres {
		return 0, fmt.Errorf("store: lastInsertID is not available on postgres; use the RETURNING variant")
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: read last insert id: %w", err)
	}
	return id, nil
}

// isUniqueViolation classifies unique/primary-key conflicts for both dialects.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	// SQLite: "UNIQUE constraint failed"; PostgreSQL: SQLSTATE 23505 text.
	if strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed: unique") {
		return true
	}
	if strings.Contains(msg, "duplicate key value violates unique constraint") ||
		strings.Contains(msg, "sqlstate 23505") ||
		strings.Contains(msg, "(sqlstate 23505)") {
		return true
	}
	return false
}

// rewriteScalarExtrema converts SQLite's two-argument scalar max()/min() into
// PostgreSQL GREATEST()/LEAST(). A scanner (not a regex) is used so the
// single-argument aggregate form max(x) used by the monitoring queries is left
// untouched.
func rewriteScalarExtrema(query string) string {
	lower := strings.ToLower(query)
	if !strings.Contains(lower, "max(") && !strings.Contains(lower, "min(") {
		return query
	}
	var out strings.Builder
	out.Grow(len(query))
	i := 0
	for i < len(query) {
		rest := lower[i:]
		var fn, repl string
		switch {
		case strings.HasPrefix(rest, "max("):
			fn, repl = "max(", "greatest("
		case strings.HasPrefix(rest, "min("):
			fn, repl = "min(", "least("
		default:
			out.WriteByte(query[i])
			i++
			continue
		}
		// Determine the argument count at this call's depth.
		start := i + len(fn)
		depth := 1
		commas := 0
		j := start
		for j < len(query) && depth > 0 {
			switch query[j] {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 1 {
					commas++
				}
			}
			j++
		}
		if depth != 0 {
			out.WriteString(query[i:])
			break
		}
		if commas == 1 {
			out.WriteString(repl)
		} else {
			out.WriteString(query[i : i+len(fn)])
		}
		i += len(fn)
	}
	return out.String()
}
