package history

// Compatibility is the whole reason this package exists, and it runs in BOTH
// directions:
//
//   Python -> Go : a database left behind by the production monitor must be
//                  readable and migratable by this runtime;
//   Go -> Python : a database written by this runtime must remain adoptable by
//                  the old monitor during a rollback.
//
// Both are tested against the REAL Python runtime, not against a copy of its
// schema. When python3 is unavailable the tests skip and say so; they never
// quietly pass on a weaker check.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type schemaObject struct {
	Name string `json:"name"`
	Type string `json:"type"`
	SQL  string `json:"sql"`
}

type schemaDump struct {
	SchemaVersion string         `json:"schema_version"`
	Objects       []schemaObject `json:"objects"`
}

func pythonPath(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"python3", "python"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skip("no python3 on PATH: the bidirectional compatibility check cannot run here")
	return ""
}

func runFixture(t *testing.T, python string, args ...string) []byte {
	t.Helper()
	script := filepath.Join("testdata", "make_db.py")
	cmd := exec.Command(python, append([]string{script}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("fixture %v failed: %v\n%s", args, err, stderr.String())
	}
	return stdout.Bytes()
}

func dumpWithPython(t *testing.T, python, dir string) schemaDump {
	t.Helper()
	raw := runFixture(t, python, "dump", dir)
	var dump schemaDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatalf("decode python dump: %v\n%s", err, raw)
	}
	return dump
}

// dumpWithGo reads the same information straight from the file, so the two dumps
// are comparable without either runtime's opinion in the middle.
func dumpWithGo(t *testing.T, dir string) schemaDump {
	t.Helper()
	store, err := Open(Options{Dir: dir, RunID: "go-dump", MonitorVersion: "go-dump"})
	if err != nil {
		t.Fatalf("go open: %v (%s)", err, store.Health().LastErrorCode)
	}
	defer store.Close()

	rows, err := store.db.Query(
		"SELECT name, type, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
	if err != nil {
		t.Fatalf("read sqlite_master: %v", err)
	}
	defer rows.Close()
	var objects []schemaObject
	for rows.Next() {
		var obj schemaObject
		if err := rows.Scan(&obj.Name, &obj.Type, &obj.SQL); err != nil {
			t.Fatalf("scan: %v", err)
		}
		objects = append(objects, obj)
	}
	var version string
	if err := store.db.QueryRow("SELECT value FROM meta WHERE key='schema_version'").Scan(&version); err != nil {
		t.Fatalf("read version: %v", err)
	}
	return schemaDump{SchemaVersion: version, Objects: objects}
}

func compareDumps(t *testing.T, label string, got, want schemaDump) {
	t.Helper()
	if got.SchemaVersion != want.SchemaVersion {
		t.Fatalf("%s: schema_version = %q, want %q", label, got.SchemaVersion, want.SchemaVersion)
	}
	if len(got.Objects) != len(want.Objects) {
		t.Fatalf("%s: %d schema objects, want %d\n  go:     %v\n  oracle: %v",
			label, len(got.Objects), len(want.Objects), names(got.Objects), names(want.Objects))
	}
	for i := range want.Objects {
		if got.Objects[i].Name != want.Objects[i].Name {
			t.Fatalf("%s: object %d is %q, want %q", label, i, got.Objects[i].Name, want.Objects[i].Name)
		}
		if got.Objects[i].Type != want.Objects[i].Type {
			t.Fatalf("%s: %q type is %q, want %q", label, got.Objects[i].Name, got.Objects[i].Type, want.Objects[i].Type)
		}
		if normalizeSQL(got.Objects[i].SQL) != normalizeSQL(want.Objects[i].SQL) {
			t.Fatalf("%s: %q DDL differs\n  go:     %s\n  oracle: %s",
				label, got.Objects[i].Name,
				normalizeSQL(got.Objects[i].SQL), normalizeSQL(want.Objects[i].SQL))
		}
	}
}

func names(objects []schemaObject) []string {
	out := make([]string, len(objects))
	for i, obj := range objects {
		out[i] = obj.Name
	}
	return out
}

// normalizeSQL collapses whitespace so a formatting difference is not reported
// as a schema difference. Constraint text, ordering and spelling still have to
// match exactly, which is what actually matters.
func normalizeSQL(sql string) string {
	return strings.Join(strings.Fields(sql), " ")
}

// TestFreshSchemaMatchesPython is the foundation: the schema this package creates
// must be the schema the Python monitor creates, object for object.
func TestFreshSchemaMatchesPython(t *testing.T) {
	python := pythonPath(t)

	pythonDir := t.TempDir()
	runFixture(t, python, "make", pythonDir, "5")
	want := dumpWithPython(t, python, pythonDir)

	goDir := t.TempDir()
	store, err := Open(Options{Dir: goDir, RunID: "go-fresh", MonitorVersion: "go-fresh"})
	if err != nil {
		t.Fatalf("go open: %v (%s)", err, store.Health().LastErrorCode)
	}
	store.Close()
	got := dumpWithGo(t, goDir)

	compareDumps(t, "fresh schema", got, want)
}

// TestGoMigratesEveryHistoricalShape walks the whole migration matrix. Each
// source database is built by the Python builders at the exact historical shape,
// so the Go migration is tested against the files a real deployment would have.
func TestGoMigratesEveryHistoricalShape(t *testing.T) {
	python := pythonPath(t)

	referenceDir := t.TempDir()
	runFixture(t, python, "make", referenceDir, "5")
	reference := dumpWithPython(t, python, referenceDir)

	for _, version := range []string{"1", "2", "3", "4"} {
		version := version
		t.Run("v"+version+"-to-v5", func(t *testing.T) {
			dir := t.TempDir()
			runFixture(t, python, "make", dir, version)

			// Prove the fixture really is the historical shape before trusting the
			// migration result.
			before := dumpWithPython(t, python, dir)
			if before.SchemaVersion != version {
				t.Fatalf("fixture declares v%s, want v%s", before.SchemaVersion, version)
			}
			beforeNames := map[string]struct{}{}
			for _, obj := range before.Objects {
				beforeNames[obj.Name] = struct{}{}
			}
			if _, ok := beforeNames["operator_markers"]; ok {
				t.Fatalf("the v%s fixture already has the v5 marker table", version)
			}

			store, err := Open(Options{Dir: dir, RunID: "go-migrate", MonitorVersion: "go-migrate"})
			if err != nil {
				t.Fatalf("go open of a v%s database: %v (%s)", version, err, store.Health().LastErrorCode)
			}
			store.Close()

			after := dumpWithGo(t, dir)
			compareDumps(t, "v"+version+" migrated", after, reference)

			// And the migrated file must still be adoptable by the OLD runtime.
			raw := runFixture(t, python, "inspect", dir)
			var inspection struct {
				Health struct {
					Degraded      bool   `json:"degraded"`
					LastErrorCode string `json:"last_error_code"`
				} `json:"health"`
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(raw, &inspection); err != nil {
				t.Fatalf("decode inspect: %v\n%s", err, raw)
			}
			if inspection.Health.Degraded {
				t.Fatalf("python refused the migrated database: %s", inspection.Health.LastErrorCode)
			}
			if inspection.SchemaVersion != "5" {
				t.Fatalf("python reports schema_version=%q after migration", inspection.SchemaVersion)
			}
		})
	}
}

// TestPythonAdoptsGoDatabase is the rollback direction on its own: a database
// created by this runtime, with rows in it, must be adoptable by the old monitor.
func TestPythonAdoptsGoDatabase(t *testing.T) {
	python := pythonPath(t)
	dir := t.TempDir()
	store, err := Open(Options{Dir: dir, RunID: "go-writer", MonitorVersion: "go-writer"})
	if err != nil {
		t.Fatalf("go open: %v (%s)", err, store.Health().LastErrorCode)
	}
	if _, err := store.db.Exec(
		"INSERT INTO timeline_samples (epoch, iso_utc, run_id,"+
			" collector_stale, total_active_connections,"+
			" reality_active_connections, hysteria2_active_connections,"+
			" other_active_connections, uplink_rate, downlink_rate,"+
			" skipped_events, duplicate_events, identity_conflicts,"+
			" abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		1757000000.5, "2025-09-04T15:33:20.500000+00:00", "go-writer",
		0, 3, 2, 1, 0, 12.5, 30.5, 0, 0, 0, 0); err != nil {
		t.Fatalf("insert sample: %v", err)
	}
	store.Close()

	raw := runFixture(t, python, "inspect", dir)
	var inspection struct {
		Health struct {
			Degraded      bool   `json:"degraded"`
			LastErrorCode string `json:"last_error_code"`
		} `json:"health"`
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &inspection); err != nil {
		t.Fatalf("decode inspect: %v\n%s", err, raw)
	}
	if inspection.Health.Degraded {
		t.Fatalf("python refused a database written by go: %s", inspection.Health.LastErrorCode)
	}
	if inspection.SchemaVersion != "5" {
		t.Fatalf("python reports schema_version=%q", inspection.SchemaVersion)
	}
}

// TestSchemaGateRefusesUnknownShapes is the fail-closed wall: a database this
// module did not create must be refused before a byte is mutated.
func TestSchemaGateRefusesUnknownShapes(t *testing.T) {
	python := pythonPath(t)

	cases := []struct {
		name   string
		mutate func(t *testing.T, dir string, python string)
	}{
		{"extra-table", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "CREATE TABLE stranger (id INTEGER)")
		}},
		{"missing-table", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "DROP TABLE operator_markers")
		}},
		{"newer-version", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "UPDATE meta SET value='6' WHERE key='schema_version'")
		}},
		{"zero-version", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "UPDATE meta SET value='0' WHERE key='schema_version'")
		}},
		{"malformed-version", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "UPDATE meta SET value='five' WHERE key='schema_version'")
		}},
		{"missing-meta", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "DELETE FROM meta WHERE key='schema_version'")
		}},
		{"missing-journal-state", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "DELETE FROM journal_ingest_state")
		}},
		{"missing-incident-state", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "5")
			execSQL(t, dir, "DELETE FROM incident_runtime_state")
		}},
		{"hybrid-v4-with-marker", func(t *testing.T, dir string, python string) {
			runFixture(t, python, "make", dir, "4")
			execSQL(t, dir, "CREATE TABLE operator_markers (marker_id INTEGER PRIMARY KEY)")
		}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.mutate(t, dir, python)

			before := fileFingerprint(t, filepath.Join(dir, DBName))
			store, err := Open(Options{Dir: dir, RunID: "gate", MonitorVersion: "gate"})
			if err == nil {
				store.Close()
				t.Fatal("the gate accepted a database it did not create")
			}
			if got := store.Health().LastErrorCode; got != CodeSchemaUnsupported {
				t.Fatalf("error code = %q, want %q", got, CodeSchemaUnsupported)
			}
			after := fileFingerprint(t, filepath.Join(dir, DBName))
			if before != after {
				t.Fatal("the refused database was mutated; the gate must be read-only")
			}
		})
	}
}

// openRawSQL opens the fixture file without the schema gate, so a test can
// corrupt it on purpose.
func openRawSQL(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func execSQL(t *testing.T, dir, statement string) {
	t.Helper()
	db, err := openRawSQL(filepath.Join(dir, DBName))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		t.Fatalf("exec %q: %v", statement, err)
	}
}

// fileFingerprint is a cheap content identity: size plus a hash of the bytes.
func fileFingerprint(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Join([]string{itoa(len(raw)), hashBytes(raw)}, ":")
}

func hashBytes(raw []byte) string {
	// FNV-1a is enough for an equality check in a test; this is not a security
	// boundary.
	var hash uint64 = 1469598103934665603
	for _, b := range raw {
		hash ^= uint64(b)
		hash *= 1099511628211
	}
	return itoa(int(hash & 0x7fffffff))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// TestRetentionPrunesOldRowsAndKeepsNew is the retention contract: a bounded
// timeline, newest rows never sacrificed for old.
func TestRetentionPrunesOldRowsAndKeepsNew(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(Options{Dir: dir, RunID: "retention", MonitorVersion: "retention",
		Clock: func() float64 { return 1757000000 }})
	if err != nil {
		t.Fatalf("open: %v (%s)", err, store.Health().LastErrorCode)
	}
	defer store.Close()

	insert := func(epoch float64) {
		if _, err := store.db.Exec(
			"INSERT INTO timeline_samples (epoch, iso_utc, run_id,"+
				" collector_stale, total_active_connections,"+
				" reality_active_connections, hysteria2_active_connections,"+
				" other_active_connections, uplink_rate, downlink_rate,"+
				" skipped_events, duplicate_events, identity_conflicts,"+
				" abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			epoch, isoSeconds(epoch), "retention", 0, 1, 1, 0, 0, 0.0, 0.0, 0, 0, 0, 0); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	old := 1757000000.0 - 8*86400 // beyond the 7-day retention
	fresh := 1757000000.0 - 60
	insert(old)
	insert(fresh)

	store.Cleanup()

	var count int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM timeline_samples WHERE epoch < ?", 1757000000-7*86400).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("%d rows survived retention", count)
	}
	if err := store.db.QueryRow("SELECT COUNT(*) FROM timeline_samples WHERE epoch = ?", fresh).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatal("retention removed a row inside the window")
	}
}

// TestReopenIsIdempotent: an accepted re-open must not mutate the file, or a
// rollback would see a database the old runtime no longer recognises.
func TestReopenIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(Options{Dir: dir, RunID: "idem", MonitorVersion: "idem",
		Clock: func() float64 { return 1757000000 }})
	if err != nil {
		t.Fatalf("open: %v (%s)", err, store.Health().LastErrorCode)
	}
	store.Close()

	before := fileFingerprint(t, filepath.Join(dir, DBName))
	store2, err := Open(Options{Dir: dir, RunID: "idem", MonitorVersion: "idem",
		Clock: func() float64 { return 1757000000 }})
	if err != nil {
		t.Fatalf("reopen: %v (%s)", err, store2.Health().LastErrorCode)
	}
	store2.Close()
	after := fileFingerprint(t, filepath.Join(dir, DBName))
	if before != after {
		t.Fatal("re-opening an accepted database mutated it")
	}
}

// TestQueryTimelineIsBounded proves the read surface caps at the documented
// maximum and returns chronological order.
func TestQueryTimelineIsBounded(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(Options{Dir: dir, RunID: "query", MonitorVersion: "query",
		Clock: func() float64 { return 1757000000 }})
	if err != nil {
		t.Fatalf("open: %v (%s)", err, store.Health().LastErrorCode)
	}
	defer store.Close()

	for i := 0; i < 12; i++ {
		epoch := 1757000000 - float64(i)
		if _, err := store.db.Exec(
			"INSERT INTO timeline_samples (epoch, iso_utc, run_id,"+
				" collector_stale, total_active_connections,"+
				" reality_active_connections, hysteria2_active_connections,"+
				" other_active_connections, uplink_rate, downlink_rate,"+
				" skipped_events, duplicate_events, identity_conflicts,"+
				" abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			epoch, isoSeconds(epoch), "query", 0, 1, 1, 0, 0, 0.0, 0.0, 0, 0, 0, 0); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	timeline := store.QueryTimeline(nil, 5)
	if timeline.Limit != 5 {
		t.Fatalf("limit = %d", timeline.Limit)
	}
	if len(timeline.Samples) != 5 {
		t.Fatalf("samples = %d, want 5", len(timeline.Samples))
	}
	if !timeline.Truncated {
		t.Fatal("a truncated read did not say so")
	}
	// Newest first in the query, chronological for the reader.
	if timeline.Samples[0]["epoch"].(float64) > timeline.Samples[1]["epoch"].(float64) {
		t.Fatal("timeline is not in chronological order")
	}

	// The limit is clamped, not trusted.
	clamped := store.QueryTimeline(nil, 99999)
	if clamped.Limit != schema.Query.LimitMax {
		t.Fatalf("limit = %d, want the documented maximum %d", clamped.Limit, schema.Query.LimitMax)
	}
}

// TestSchemaObjectListIsStable pins the created object set, so a change to the
// extracted schema is a visible edit rather than a silent one.
func TestSchemaObjectListIsStable(t *testing.T) {
	got := SchemaObjectNames()
	sort.Strings(got)
	want := []string{
		"device_protocol_states", "idx_journal_audit_epoch",
		"idx_journal_events_seq", "idx_probe_samples_cycle",
		"idx_probe_samples_egress", "idx_probe_samples_epoch",
		"idx_samples_epoch", "idx_states_device", "idx_states_epoch",
		"incident_runtime_state", "incident_windows", "ix_operator_markers_epoch",
		"journal_events", "journal_ingest_audit", "journal_ingest_state",
		"journal_runs", "meta", "network_probe_samples", "operator_markers",
		"timeline_samples", "ux_incident_windows_one_open",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("schema objects = %v\nwant %v", got, want)
	}
}

// TestQueryLimitConstantsMatchTheSchema pins the exported ceiling to the one embedded
// from the oracle. The HTTP layer validates against these constants, so a drift would
// let a response report a limit the store did not actually use.
func TestQueryLimitConstantsMatchTheSchema(t *testing.T) {
	if QueryLimitDefault != schema.Query.LimitDefault {
		t.Fatalf("QueryLimitDefault = %d, schema = %d", QueryLimitDefault,
			schema.Query.LimitDefault)
	}
	if QueryLimitMax != schema.Query.LimitMax {
		t.Fatalf("QueryLimitMax = %d, schema = %d", QueryLimitMax,
			schema.Query.LimitMax)
	}
}
