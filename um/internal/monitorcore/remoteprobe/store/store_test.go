package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	testNow    = 1700000000.0
	testRun    = "0123456789abcdef0123456789abcdef"
	testRunB   = "fedcba9876543210fedcba9876543210"
	testProbe  = "office-sg-isp-a"
	testProbeB = "office-hy2-isp-b"
)

// sampleJSON renders the canonical v1 body the Python oracle would encode.
func sampleJSON(probe, run string, seq int64, epoch float64) string {
	return fmt.Sprintf(`{"active":[{"delay_ms":82,"independent":true,"outcome":"ok","role":"reality","source":"active_delay","test_id":"p6-dedicated"}],"dns":{"error_code":"NONE","latency_ms":5,"status":"ok"},"egress":{"change":"unknown","error_code":"NONE","ip":"8.8.8.8","latency_ms":8,"status":"ok"},"flags":{"source_unavailable":[],"truncated":false},"https":{"error_code":"NONE","latency_ms":6,"status":"ok"},"mihomo_api":{"status":"ok"},"probe_id":%q,"run":%q,"sample_epoch":%s,"seq":%d,"v":1,"vps_tcp":{"error_code":"NONE","latency_ms":7,"status":"ok"}}`,
		probe, run, strconv.FormatFloat(epoch, 'f', 1, 64), seq)
}

func fixtureSample(probe, run string, seq int64, epoch float64) []byte {
	return []byte(sampleJSON(probe, run, seq, epoch))
}

func openStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	store, err := New(root, func() float64 { return testNow }).Open()
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(store.Close)
	return store, root
}

func acceptFixture(t *testing.T, store *Store, probe, run string, seq int64, epoch, now float64) (string, error) {
	t.Helper()
	body := fixtureSample(probe, run, seq, epoch)
	nowValue := now
	return store.Accept(probe, run, seq, epoch, body, &nowValue)
}

func TestOpenCreatesFrozenV1Schema(t *testing.T) {
	store, root := openStore(t)
	if store.Directory() != filepath.Join(root, DBDirName) {
		t.Fatalf("directory = %q", store.Directory())
	}
	if store.DBPath() != filepath.Join(root, DBDirName, DBName) {
		t.Fatalf("db path = %q", store.DBPath())
	}
	if info, err := os.Stat(store.DBPath()); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("db file missing: %v", err)
	}
	var version int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != SchemaUserVersion {
		t.Fatalf("user_version = %d (%v)", version, err)
	}
	rows, err := store.db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		t.Fatalf("tables: %v", err)
	}
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		names[name] = true
	}
	_ = rows.Close()
	if len(names) != 3 || !names[TableSamples] || !names[TableRuns] || !names[TableReceipts] {
		t.Fatalf("tables = %v", names)
	}
	var journal string
	if err := store.db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || !strings.EqualFold(journal, "delete") {
		t.Fatalf("journal_mode = %q (%v)", journal, err)
	}
	var synchronous int
	if err := store.db.QueryRow("PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 2 {
		t.Fatalf("synchronous = %d (%v)", synchronous, err)
	}
	var foreignKeys int
	if err := store.db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d (%v)", foreignKeys, err)
	}
	var busyTimeout int
	if err := store.db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout != BusyTimeoutMS {
		t.Fatalf("busy_timeout = %d (%v)", busyTimeout, err)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(store.Directory())
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode = %v (%v)", dirInfo.Mode(), err)
		}
		dbInfo, err := os.Stat(store.DBPath())
		if err != nil || dbInfo.Mode().Perm() != 0o600 {
			t.Fatalf("db mode = %v (%v)", dbInfo.Mode(), err)
		}
	}
}

func TestAcceptDuplicateEquivocationAndReceiptAuthority(t *testing.T) {
	store, _ := openStore(t)
	body := fixtureSample(testProbe, testRun, 1, testNow+1)
	now := testNow
	first, err := store.Accept(testProbe, testRun, 1, testNow+1, body, &now)
	if err != nil || first != VerdictAccepted {
		t.Fatalf("first accept = %q, %v", first, err)
	}
	duplicate, err := store.Accept(testProbe, testRun, 1, testNow+1, body, &now)
	if err != nil || duplicate != VerdictDuplicate {
		t.Fatalf("duplicate = %q, %v", duplicate, err)
	}
	changed := fixtureSample(testProbe, testRun, 1, testNow+1)
	changed = []byte(strings.Replace(string(changed), `"latency_ms":5`, `"latency_ms":9`, 1))
	equivocation, err := store.Accept(testProbe, testRun, 1, testNow+1, changed, &now)
	if err != nil || equivocation != VerdictEquivocation {
		t.Fatalf("equivocation = %q, %v", equivocation, err)
	}
	status, err := store.Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.SampleCount != 1 || status.ReceiptCount != 1 || status.RunCount != 1 {
		t.Fatalf("counts = %+v", status)
	}
	if status.SampleBytes != int64(len(body))+SampleRowCharge {
		t.Fatalf("sample_bytes = %d", status.SampleBytes)
	}
	if status.ReceiptBytes != ReceiptRowCharge || status.RunBytes != RunRowCharge {
		t.Fatalf("row charges = %d/%d", status.ReceiptBytes, status.RunBytes)
	}
	var storedHash []byte
	var acceptedEpoch float64
	if err := store.db.QueryRow("SELECT body_hash,accepted_epoch FROM "+TableReceipts).Scan(&storedHash, &acceptedEpoch); err != nil {
		t.Fatalf("receipt row: %v", err)
	}
	expectedHash := sha256Sum(body)
	if !bytesEqual(storedHash, expectedHash) || acceptedEpoch != testNow {
		t.Fatalf("receipt = %x/%v", storedHash, acceptedEpoch)
	}
	// Restart preserves receipt authority.
	store.Close()
	reopened, err := New(filepath.Dir(store.Directory()), func() float64 { return testNow }).Open()
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	again, err := reopened.Accept(testProbe, testRun, 1, testNow+1, body, &now)
	if err != nil || again != VerdictDuplicate {
		t.Fatalf("duplicate after restart = %q, %v", again, err)
	}
}

func TestAcceptProgressions(t *testing.T) {
	store, _ := openStore(t)
	if verdict, err := acceptFixture(t, store, testProbe, testRun, 3, testNow+3, testNow); err != nil || verdict != VerdictAccepted {
		t.Fatalf("seq 3 = %q, %v", verdict, err)
	}
	if verdict, err := acceptFixture(t, store, testProbe, testRun, 2, testNow+2, testNow); err != nil || verdict != VerdictSequenceNotIncreasing {
		t.Fatalf("seq 2 = %q, %v", verdict, err)
	}
	if verdict, err := acceptFixture(t, store, testProbe, testRun, 4, testNow, testNow); err != nil || verdict != VerdictSampleEpochNotIncreasing {
		t.Fatalf("epoch regression = %q, %v", verdict, err)
	}
	if verdict, err := acceptFixture(t, store, testProbe, testRun, 4, testNow+301, testNow); err != nil || verdict != VerdictSampleEpochOutOfRange {
		t.Fatalf("future epoch = %q, %v", verdict, err)
	}
	// Fresh runs exercise the range gates independently of progression.
	if verdict, err := acceptFixture(t, store, testProbe, testRunB, 1, testNow+301, testNow); err != nil || verdict != VerdictSampleEpochOutOfRange {
		t.Fatalf("future epoch (fresh run) = %q, %v", verdict, err)
	}
	if verdict, err := acceptFixture(t, store, testProbe, testRunB, 1, testNow-NewSampleMaxAge-1, testNow); err != nil || verdict != VerdictSampleEpochOutOfRange {
		t.Fatalf("aged epoch = %q, %v", verdict, err)
	}
	// A second run starts its own progression.
	otherRun := testRunB
	if verdict, err := acceptFixture(t, store, testProbe, otherRun, 1, testNow+1, testNow); err != nil || verdict != VerdictAccepted {
		t.Fatalf("second run = %q, %v", verdict, err)
	}
}

func TestMalformedSchemaFailsClosedWithoutMutation(t *testing.T) {
	cases := []string{"draft_two_tables", "empty_v1", "newer", "foreign",
		"missing_constraint", "orphan_receipt", "hash_mismatch",
		"missing_highwater_receipt"}
	for _, caseName := range cases {
		t.Run(caseName, func(t *testing.T) {
			root := t.TempDir()
			store, err := New(root, func() float64 { return testNow }).Open()
			if err != nil {
				t.Fatalf("open fixture: %v", err)
			}
			body := fixtureSample(testProbe, testRun, 1, testNow+1)
			now := testNow
			if _, err := store.Accept(testProbe, testRun, 1, testNow+1, body, &now); err != nil {
				t.Fatalf("seed: %v", err)
			}
			dbPath := store.DBPath()
			store.Close()
			raw, err := sql.Open("sqlite", "file:"+dbPath)
			if err != nil {
				t.Fatalf("raw open: %v", err)
			}
			var statements []string
			switch caseName {
			case "draft_two_tables":
				statements = []string{
					"DROP TABLE " + TableSamples,
					"DROP TABLE " + TableReceipts,
					"DROP TABLE " + TableRuns,
					`CREATE TABLE remote_probe_samples (probe_id TEXT NOT NULL,run TEXT NOT NULL,seq INTEGER NOT NULL,sample_epoch REAL NOT NULL,received_epoch REAL NOT NULL,body_hash TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(probe_id,run,seq))`,
					"CREATE INDEX remote_probe_samples_age ON remote_probe_samples(probe_id,sample_epoch)",
					`CREATE TABLE remote_probe_runs (probe_id TEXT NOT NULL,run TEXT NOT NULL,max_seq INTEGER NOT NULL,max_sample_epoch REAL NOT NULL,created_epoch REAL NOT NULL,last_activity_epoch REAL NOT NULL,PRIMARY KEY(probe_id,run))`,
				}
			case "empty_v1":
				statements = []string{"DROP TABLE " + TableSamples, "DROP TABLE " + TableReceipts, "DROP TABLE " + TableRuns}
			case "newer":
				statements = []string{"PRAGMA user_version=2"}
			case "foreign":
				statements = []string{"CREATE TABLE extra(x)"}
			case "missing_constraint":
				statements = []string{
					"ALTER TABLE " + TableReceipts + " RENAME TO old_receipts",
					"CREATE TABLE " + TableReceipts + " AS SELECT * FROM old_receipts",
					"DROP TABLE old_receipts",
				}
			case "orphan_receipt":
				statements = []string{"DELETE FROM " + TableRuns}
			case "hash_mismatch":
				statements = []string{fmt.Sprintf("UPDATE %s SET body_hash=?", TableReceipts)}
			case "missing_highwater_receipt":
				statements = []string{"UPDATE " + TableRuns + " SET max_seq=2"}
			}
			for index, statement := range statements {
				var err error
				if caseName == "hash_mismatch" && index == 0 {
					_, err = raw.Exec(statement, []byte(strings.Repeat("z", 32)))
				} else {
					_, err = raw.Exec(statement)
				}
				if err != nil {
					t.Fatalf("mutate %s: %v", statement, err)
				}
			}
			_ = raw.Close()
			before, err := os.ReadFile(dbPath)
			if err != nil {
				t.Fatalf("read before: %v", err)
			}
			if _, err := New(root, func() float64 { return testNow }).Open(); err == nil {
				t.Fatalf("%s: open adopted a malformed store", caseName)
			} else if code, _ := CodeOf(err); code != CodeUnavailable {
				t.Fatalf("%s: open code = %q", caseName, code)
			}
			after, err := os.ReadFile(dbPath)
			if err != nil {
				t.Fatalf("read after: %v", err)
			}
			if !bytesEqual(before, after) {
				t.Fatalf("%s: refused open mutated the file", caseName)
			}
		})
	}
}

func TestReadSamplesBoundsAndStatus(t *testing.T) {
	store, _ := openStore(t)
	for seq := int64(1); seq <= 3; seq++ {
		if _, err := acceptFixture(t, store, testProbe, testRun, seq, testNow+float64(seq), testNow); err != nil {
			t.Fatalf("accept %d: %v", seq, err)
		}
	}
	if _, err := acceptFixture(t, store, testProbeB, testRun, 1, testNow+2, testNow); err != nil {
		t.Fatalf("accept second probe: %v", err)
	}
	samples, err := store.ReadSamples(testNow, testNow+10, nil, 256)
	if err != nil || len(samples) != 4 {
		t.Fatalf("read = %d, %v", len(samples), err)
	}
	if samples[0]["probe_id"] != testProbe || samples[0]["seq"] != json.Number("1") {
		t.Fatalf("ordering/decoding wrong: %+v", samples[0])
	}
	probeID := testProbeB
	filtered, err := store.ReadSamples(testNow, testNow+10, &probeID, 1)
	if err != nil || len(filtered) != 1 || filtered[0]["probe_id"] != testProbeB {
		t.Fatalf("filtered read = %+v, %v", filtered, err)
	}
	if _, err := store.ReadSamples(testNow-8*86400, testNow, nil, 256); err != ErrInvalidReadBounds {
		t.Fatalf("over-wide window error = %v", err)
	}
	if _, err := store.ReadSamples(testNow, testNow+1, nil, 257); err != ErrInvalidReadBounds {
		t.Fatalf("over-wide limit error = %v", err)
	}
	if _, err := store.ReadSamples(testNow, testNow+1, nil, 0); err != ErrInvalidReadBounds {
		t.Fatalf("zero limit error = %v", err)
	}
	times, err := store.ProbeSampleTimes()
	if err != nil || times[testProbe] != testNow+3 || times[testProbeB] != testNow+2 {
		t.Fatalf("probe times = %+v, %v", times, err)
	}
	status, err := store.Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.RetainedSinceEpoch == nil || *status.RetainedSinceEpoch != testNow+1 {
		t.Fatalf("retained_since = %v", status.RetainedSinceEpoch)
	}
	if status.SampleCount != 4 || status.ReceiptCount != 4 || status.RunCount != 2 {
		t.Fatalf("status = %+v", status)
	}
	if status.CapacityCode != nil || status.BudgetPruned {
		t.Fatalf("capacity/budget = %+v", status)
	}
	if _, present, err := store.ReceiptHash(testProbe, testRun, 2); err != nil || !present {
		t.Fatalf("receipt hash: %v", err)
	}
	hash, ok, err := store.ReceiptHash(testProbe, testRun, 9)
	if err != nil || ok || hash != nil {
		t.Fatalf("missing receipt = %x/%v/%v", hash, ok, err)
	}
	state, err := store.RunState(testProbe, testRun)
	if err != nil || state == nil || state.MaxSeq != 3 || state.MaxSampleEpoch != testNow+3 {
		t.Fatalf("run state = %+v, %v", state, err)
	}
}

func TestReadPrunesAgedEvidence(t *testing.T) {
	clock := testNow
	root := t.TempDir()
	store, err := New(root, func() float64 { return clock }).Open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer store.Close()
	if _, err := acceptFixture(t, store, testProbe, testRun, 1, testNow+1, testNow); err != nil {
		t.Fatalf("accept: %v", err)
	}
	clock = testNow + 8*86400
	samples, err := store.ReadSamples(clock-7*86400, clock, nil, 256)
	if err != nil || len(samples) != 0 {
		t.Fatalf("read after aging = %d, %v", len(samples), err)
	}
	status, err := store.Status()
	if err != nil || status.SampleCount != 0 || status.ReceiptCount != 1 || status.RunCount != 1 {
		t.Fatalf("status after aging = %+v, %v", status, err)
	}
}

func TestCapacityBoundRefusalsWithoutPartialAdmission(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*Store)
		code  string
	}{
		{"per_probe_runs", func(s *Store) { s.MaxRunsPerProbe = 1 }, CodeRunCapacity},
		{"global_runs", func(s *Store) { s.MaxRunsGlobal = 1 }, CodeRunCapacity},
		{"run_bytes", func(s *Store) { s.RunBudget = RunRowCharge }, CodeRunCapacity},
		{"per_probe_receipts", func(s *Store) { s.MaxReceiptsPerProbe = 1 }, CodeReceiptCapacity},
		{"global_receipts", func(s *Store) { s.MaxReceiptsGlobal = 1 }, CodeReceiptCapacity},
		{"receipt_bytes", func(s *Store) { s.ReceiptBudget = ReceiptRowCharge }, CodeReceiptCapacity},
		{"db_bytes", func(s *Store) { s.DBBudget = 1 }, CodeStorageCapacity},
		{"working_bytes", func(s *Store) { s.WorkingBudget = 1 }, CodeStorageCapacity},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			store, _ := openStore(t)
			if _, err := acceptFixture(t, store, testProbe, testRun, 1, testNow+1, testNow); err != nil {
				t.Fatalf("seed: %v", err)
			}
			testCase.apply(store)
			newRun := testRunB
			if testCase.code != CodeRunCapacity {
				newRun = testRun
			}
			body := fixtureSample(testProbe, newRun, 2, testNow+2)
			now := testNow
			_, err := store.Accept(testProbe, newRun, 2, testNow+2, body, &now)
			code, ok := CodeOf(err)
			if !ok || code != testCase.code {
				t.Fatalf("capacity error = %v, want %s", err, testCase.code)
			}
			status, statusErr := store.Status()
			if statusErr != nil {
				t.Fatalf("status: %v", statusErr)
			}
			if status.SampleCount != 1 || status.ReceiptCount != 1 {
				t.Fatalf("partial admission: %+v", status)
			}
			// Receipt verdicts survive capacity pressure.
			duplicate, err := store.Accept(testProbe, testRun, 1, testNow+1, fixtureSample(testProbe, testRun, 1, testNow+1), &now)
			if err != nil || duplicate != VerdictDuplicate {
				t.Fatalf("duplicate under capacity = %q, %v", duplicate, err)
			}
			altered := []byte(strings.Replace(string(fixtureSample(testProbe, testRun, 1, testNow+1)), `"latency_ms":5`, `"latency_ms":15`, 1))
			verdict, err := store.Accept(testProbe, testRun, 1, testNow+1, altered, &now)
			if err != nil || verdict != VerdictEquivocation {
				t.Fatalf("equivocation under capacity = %q, %v", verdict, err)
			}
			if testCase.code == CodeStorageCapacity {
				return
			}
			if strings.HasPrefix(testCase.name, "per_probe_") {
				probe := testProbe
				capacityCode, err := store.CapacityCode(&probe)
				if err != nil || capacityCode != testCase.code {
					t.Fatalf("per-probe capacity code = %q, %v", capacityCode, err)
				}
				return
			}
			capacityCode, err := store.CapacityCode(nil)
			if err != nil || capacityCode != testCase.code {
				t.Fatalf("global capacity code = %q, %v", capacityCode, err)
			}
		})
	}
}

func TestCapacityFailureRefreshesExistingRunActivity(t *testing.T) {
	store, _ := openStore(t)
	now := testNow
	if _, err := store.Accept(testProbe, testRun, 1, testNow+1, fixtureSample(testProbe, testRun, 1, testNow+1), &now); err != nil {
		t.Fatalf("seed: %v", err)
	}
	store.MaxReceiptsPerProbe = 1
	later := testNow + 15
	_, err := store.Accept(testProbe, testRun, 2, later+1, fixtureSample(testProbe, testRun, 2, later+1), &later)
	if code, _ := CodeOf(err); code != CodeReceiptCapacity {
		t.Fatalf("capacity retry = %v", err)
	}
	state, err := store.RunState(testProbe, testRun)
	if err != nil || state == nil || state.LastActivityEpoch != later {
		t.Fatalf("activity not refreshed: %+v, %v", state, err)
	}
	// Invalid progression never refreshes activity.
	store.MaxReceiptsPerProbe = MaxReceiptsPerProbe
	invalid := testNow + 20
	verdict, err := store.Accept(testProbe, testRun, 2, testNow, fixtureSample(testProbe, testRun, 2, testNow), &invalid)
	if err != nil || verdict != VerdictSampleEpochNotIncreasing {
		t.Fatalf("invalid progression = %q, %v", verdict, err)
	}
	state, err = store.RunState(testProbe, testRun)
	if err != nil || state == nil || state.LastActivityEpoch != later {
		t.Fatalf("invalid progression refreshed activity: %+v, %v", state, err)
	}
}

func TestFrozenConstants(t *testing.T) {
	if SoftBudgetBytes != 16*1024*1024 || HardBudgetBytes != 24*1024*1024 ||
		ReceiptBudgetBytes != 256*1024*1024 || RunBudgetBytes != 4*1024*1024 ||
		DBBudgetBytes != 320*1024*1024 || WorkingBudgetBytes != 1024*1024*1024 {
		t.Fatal("budget constants drifted")
	}
	if MaxRunsPerProbe != 64 || MaxRunsGlobal != 4096 ||
		MaxReceiptsPerProbe != 131072 || MaxReceiptsGlobal != 1048576 {
		t.Fatal("count constants drifted")
	}
	expectedStatusKeys := strings.Join(StatusKeys, ",")
	if expectedStatusKeys != "budget_pruned,budget_pruned_total,retained_since_epoch,sample_count,sample_bytes,receipt_count,receipt_bytes,run_count,run_bytes,db_live_bytes,db_allocated_bytes,capacity_code" {
		t.Fatalf("status keys = %s", expectedStatusKeys)
	}
}

func TestRealRunCapacityGates(t *testing.T) {
	root := t.TempDir()
	full, err := New(root, func() float64 { return testNow }).Open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer full.Close()
	err = full.transactionLocked(func() error {
		for i := 0; i < int(MaxRunsGlobal); i++ {
			probe := testProbe
			if i >= 64 {
				probe = fmt.Sprintf("probe-%02d", i/64)
			}
			run := fmt.Sprintf("%032x", i)
			body := fixtureSample(probe, run, 1, testNow+1)
			if _, err := full.db.Exec("INSERT INTO "+TableRuns+" VALUES(?,?,?,?,?,?)",
				probe, run, 1, testNow+1, testNow, testNow); err != nil {
				return err
			}
			if _, err := full.db.Exec("INSERT INTO "+TableReceipts+" VALUES(?,?,?,?,?)",
				probe, run, 1, sha256Sum(body), testNow); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("fixture fill: %v", err)
	}
	now := testNow
	_, err = full.Accept(testProbe, testRunB, 1, testNow+1, fixtureSample(testProbe, testRunB, 1, testNow+1), &now)
	if code, _ := CodeOf(err); code != CodeRunCapacity {
		t.Fatalf("per-probe 64-run gate = %v", err)
	}
	_, err = full.Accept(testProbeB, testRunB, 1, testNow+1, fixtureSample(testProbeB, testRunB, 1, testNow+1), &now)
	if code, _ := CodeOf(err); code != CodeRunCapacity {
		t.Fatalf("global 4096-run gate = %v", err)
	}
	duplicate, err := full.Accept(testProbe, "00000000000000000000000000000000", 1, testNow+1,
		fixtureSample(testProbe, "00000000000000000000000000000000", 1, testNow+1), &now)
	if err != nil || duplicate != VerdictDuplicate {
		t.Fatalf("receipt verdict at run capacity = %q, %v", duplicate, err)
	}
}

func TestConcurrentAcceptVerdicts(t *testing.T) {
	store, _ := openStore(t)
	original := fixtureSample(testProbe, testRun, 1, testNow+1)
	altered := []byte(strings.Replace(string(original), `"latency_ms":5`, `"latency_ms":99`, 1))
	bodies := make([][]byte, 8)
	for index := range bodies {
		if index < 4 {
			bodies[index] = original
		} else {
			bodies[index] = altered
		}
	}
	now := testNow
	verdicts := make([]string, 8)
	var waitGroup sync.WaitGroup
	for index := range bodies {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			verdict, err := store.Accept(testProbe, testRun, 1, testNow+1, bodies[index], &now)
			if err == nil {
				verdicts[index] = verdict
			}
		}(index)
	}
	waitGroup.Wait()
	acceptedBody := ""
	accepted := 0
	duplicates := 0
	equivocations := 0
	for index, verdict := range verdicts {
		switch verdict {
		case VerdictAccepted:
			accepted++
			acceptedBody = string(bodies[index])
		case VerdictDuplicate:
			duplicates++
		case VerdictEquivocation:
			equivocations++
		}
	}
	if accepted != 1 || duplicates+equivocations != 7 {
		t.Fatalf("verdicts = %v", verdicts)
	}
	if acceptedBody == string(original) {
		if duplicates != 3 || equivocations != 4 {
			t.Fatalf("original-first classification = %v", verdicts)
		}
	} else if duplicates != 3 || equivocations != 4 {
		// Accepted body is one of the altered bodies: 3 altered duplicates
		// remain, 4 originals are equivocations.
		t.Fatalf("altered-first classification = %v", verdicts)
	}
	status, err := store.Status()
	if err != nil || status.SampleCount != 1 || status.ReceiptCount != 1 {
		t.Fatalf("concurrent counts = %+v, %v", status, err)
	}
}

func TestMapDriverErrorTreatsFullAsStorageCapacity(t *testing.T) {
	err := mapDriverError(fmt.Errorf("database or disk is full"))
	if code, _ := CodeOf(err); code != CodeStorageCapacity {
		t.Fatalf("full error code = %v", err)
	}
	if code, _ := CodeOf(mapDriverError(fmt.Errorf("disk I/O error"))); code != CodeUnavailable {
		t.Fatalf("foreign driver error code = %q", code)
	}
}

func TestReadOnlyDatabaseOpensAndRefusesWithoutMutation(t *testing.T) {
	store, root := openStore(t)
	dbPath := store.DBPath()
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	store.Close()
	if runtime.GOOS == "windows" {
		// Windows has no POSIX mode bits to strip; the identity/authority gate is
		// exercised by the POSIX-only cases.
		reopened, err := New(root, func() float64 { return testNow }).Open()
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		reopened.Close()
		return
	}
	// POSIX authority requires exactly 0600. A 0400 database is REFUSED by the
	// store's own gate (the oracle's unsafe-DB rule), and the refusal must not
	// touch the file: this is the read-only reopen path's real contract.
	if err := os.Chmod(dbPath, 0o400); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(dbPath, 0o600)
	if _, err := New(root, func() float64 { return testNow }).Open(); err == nil {
		t.Fatal("a 0400 database must be refused as unsafe DB")
	}
	after, err := os.Stat(dbPath)
	if err != nil || after.Size() != info.Size() {
		t.Fatalf("refused open changed size: %v", err)
	}
}
