// Package history owns the monitor's bounded SQLite timeline.
//
// The schema is NOT hand-written here. It is extracted from the Python runtime
// by testdata/gen_schema.py, which runs the oracle's own schema builders against
// an in-memory database and dumps what SQLite recorded. The generated file is
// checked in and re-derived by a test, so a hand-edit cannot silently diverge
// from the runtime the database has to stay compatible with.
//
// That compatibility is bidirectional and is the whole point of this package:
//
//   - a database written by the Python monitor must be readable and migratable
//     by this runtime;
//   - a database written by this runtime must remain readable by the Python
//     monitor during a rollback.
//
// Both directions are exercised by the compatibility tests, and both depend on
// the created schema being IDENTICAL -- same tables, same indexes, same CHECK
// constraints, same sqlite_master text -- not merely "equivalent".
package history

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed testdata/schema.json
var schemaJSON []byte

// SchemaVersion is the version this build creates and accepts.
const SchemaVersion = 5

// DBName is the fixed database file name inside the diagnostics directory.
const DBName = "history.sqlite3"

// statement is one schema object as SQLite recorded it.
type statement struct {
	Name string `json:"name"`
	Type string `json:"type"`
	SQL  string `json:"sql"`
}

// group is the set of objects one builder creates, which is also the unit a
// migration applies.
type group struct {
	Name       string      `json:"name"`
	Statements []statement `json:"statements"`
}

type retentionConfig struct {
	Seconds                float64     `json:"seconds"`
	TargetBytes            int64       `json:"target_bytes"`
	CeilingBytes           int64       `json:"ceiling_bytes"`
	CleanupIntervalSeconds float64     `json:"cleanup_interval_seconds"`
	PruneBatchRows         int         `json:"prune_batch_rows"`
	PruneSources           [][2]string `json:"prune_sources"`
}

type queryConfig struct {
	LimitDefault int `json:"limit_default"`
	LimitMax     int `json:"limit_max"`
}

type schemaDoc struct {
	SchemaVersion int                 `json:"schema_version"`
	DBName        string              `json:"db_name"`
	Groups        []group             `json:"groups"`
	Shapes        map[string][]string `json:"shapes"`
	Retention     retentionConfig     `json:"retention"`
	Query         queryConfig         `json:"query"`
	BusyTimeoutMS int                 `json:"busy_timeout_ms"`
}

var schema = mustLoadSchema()

func mustLoadSchema() schemaDoc {
	var doc schemaDoc
	if err := json.Unmarshal(schemaJSON, &doc); err != nil {
		panic("history: embedded schema is not valid JSON: " + err.Error())
	}
	if doc.SchemaVersion != SchemaVersion {
		panic(fmt.Sprintf("history: embedded schema declares v%d but the build expects v%d",
			doc.SchemaVersion, SchemaVersion))
	}
	if doc.DBName != DBName {
		panic("history: embedded schema names a different database file")
	}
	if len(doc.Groups) == 0 {
		panic("history: embedded schema has no groups")
	}
	return doc
}

func groupByName(name string) group {
	for _, g := range schema.Groups {
		if g.Name == name {
			return g
		}
	}
	panic("history: schema group " + name + " is missing")
}

// shape returns the exact table set an accepted database must have at version v.
func shape(version int) map[string]struct{} {
	names, ok := schema.Shapes[fmt.Sprintf("%d", version)]
	if !ok {
		return nil
	}
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[name] = struct{}{}
	}
	return out
}

// shapeMatches is the schema gate: table-set EQUALITY, not a subset. An
// unrelated extra table is a shape this module never created, so a database that
// claims a version while carrying one is refused -- zero bytes mutated -- rather
// than "adopted apart from the stranger".
func shapeMatches(tables map[string]struct{}, version int) bool {
	want := shape(version)
	if want == nil || len(tables) != len(want) {
		return false
	}
	for name := range want {
		if _, ok := tables[name]; !ok {
			return false
		}
	}
	return true
}

func sortedNames(tables map[string]struct{}) []string {
	out := make([]string, 0, len(tables))
	for name := range tables {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var declaredVersionRe = regexp.MustCompile(`^-?\d{1,9}$`)

// createGroup executes one group's statements in recorded order.
//
// The order matters: an index statement follows its table, and
// incident_windows precedes its partial unique index. Every builder takes the
// transaction directly rather than an interface, because Go interfaces require
// an exact method signature and database/sql returns its own sql.Result type.
func createGroup(tx *sql.Tx, g group) error {
	for _, stmt := range g.Statements {
		if _, err := tx.Exec(stmt.SQL); err != nil {
			return fmt.Errorf("create %s: %w", stmt.Name, err)
		}
	}
	return nil
}

// createFresh builds the full current schema.
//
// It runs inside ONE explicit transaction: DDL auto-commits under SQLite's
// legacy mode, so an unbounded CREATE chain could otherwise strand a
// half-created file that no later gate would adopt.
func createFresh(tx *sql.Tx, nowISO, monitorVersion string) error {
	if err := createGroup(tx, groupByName("meta")); err != nil {
		return err
	}
	if _, err := tx.Exec(
		"INSERT INTO meta (key, value) VALUES (?, ?), (?, ?), (?, ?)",
		"schema_version", fmt.Sprintf("%d", SchemaVersion),
		"created_at", nowISO,
		"created_by_version", monitorVersion,
	); err != nil {
		return fmt.Errorf("seed meta: %w", err)
	}
	for _, name := range []string{"v1", "journal", "probe", "incident", "marker"} {
		if err := createGroup(tx, groupByName(name)); err != nil {
			return err
		}
		if name == "journal" {
			if err := seedJournalState(tx, nowISO); err != nil {
				return err
			}
		}
		if name == "incident" {
			if err := seedIncidentState(tx); err != nil {
				return err
			}
		}
	}
	return nil
}

// seedJournalState writes the single terminal-continuity row.
//
// It is continuity, not history: retention never prunes it, and a missing row
// under a complete v5 table set is an unknown shape, never something to repair.
func seedJournalState(tx *sql.Tx, nowISO string) error {
	_, err := tx.Exec(
		"INSERT INTO journal_ingest_state (id, terminal_seq, last_consumed_seq,"+
			" gaps_total, rejected_total, updated_epoch)"+
			" VALUES (1, 0, NULL, 0, 0, ?)", nowISO)
	if err != nil {
		return fmt.Errorf("seed journal state: %w", err)
	}
	return nil
}

// seedIncidentState writes the single runtime-state row, born INERT: no
// activation floor, nothing evaluated, no reader continuity, no open incident,
// no discovery floor and no rearm demand.
func seedIncidentState(tx *sql.Tx) error {
	_, err := tx.Exec(
		"INSERT INTO incident_runtime_state (id, runtime_version," +
			" activation_floor_epoch, last_evaluated_end_epoch," +
			" reader_fresh_since_epoch, open_incident_id," +
			" discovery_floor_epoch, rearm_required)" +
			" VALUES (1, 1, 0.0, 0.0, NULL, NULL, NULL, 0)")
	if err != nil {
		return fmt.Errorf("seed incident state: %w", err)
	}
	return nil
}

// migrate walks an exact historical shape FORWARD to the current version.
//
// Every path adds exactly the objects that version is missing plus any state row
// those objects require, then flips the version -- in ONE transaction, touching
// zero existing rows. A crash anywhere before the commit rolls back whole and
// the untouched file re-migrates on the next open.
func migrate(tx *sql.Tx, from int, nowISO string) error {
	steps := map[int][]string{
		1: {"journal", "probe", "incident", "marker"},
		2: {"probe", "incident", "marker"},
		3: {"incident", "marker"},
		4: {"marker"},
	}
	plan, ok := steps[from]
	if !ok {
		return fmt.Errorf("no forward migration from version %d", from)
	}
	for _, name := range plan {
		if err := createGroup(tx, groupByName(name)); err != nil {
			return err
		}
		if name == "journal" {
			if err := seedJournalState(tx, nowISO); err != nil {
				return err
			}
		}
		if name == "incident" {
			if err := seedIncidentState(tx); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(
		"UPDATE meta SET value = ? WHERE key = 'schema_version'",
		fmt.Sprintf("%d", SchemaVersion)); err != nil {
		return fmt.Errorf("flip schema version: %w", err)
	}
	return nil
}

// SchemaObjectNames returns the object names the current schema creates, in
// creation order. It exists so a test can assert the created schema against the
// extracted one without parsing DDL.
func SchemaObjectNames() []string {
	var out []string
	for _, g := range schema.Groups {
		for _, stmt := range g.Statements {
			out = append(out, stmt.Name)
		}
	}
	return out
}

// SchemaSQL returns the DDL of one object, for diagnostics.
func SchemaSQL(name string) (string, bool) {
	for _, g := range schema.Groups {
		for _, stmt := range g.Statements {
			if stmt.Name == name {
				return strings.TrimSpace(stmt.SQL), true
			}
		}
	}
	return "", false
}
