package resource

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The store's contract is not "it works". It is that a database this build did not
// write is REFUSED, unchanged, and that retention is exact at both edges. Those are
// the properties a test can actually break, so they are the ones tested here.

const (
	storeEpoch = 1757000000.0
	storeRun   = "0123456789abcdef0123456789abcdef"
)

func storeBoot(digest byte) *string {
	text := strings.Repeat(string("0123456789abcdef"[digest%16]), 64)
	return &text
}

func storeRow(epoch float64) Row {
	state := "active"
	pid, restarts, startUS := int64(1234), int64(0), int64(1000)
	cpu, memory := 25.0, 40.5
	return Row{
		Epoch:        epoch,
		Run:          storeRun,
		Boot:         storeBoot(0xa),
		ServiceState: &state,
		PID:          &pid,
		Restarts:     &restarts,
		StartUS:      &startUS,
		CPUPercent:   &cpu,
		MemoryPct:    &memory,
	}
}

func fixedClock() float64 { return storeEpoch }

// secureTempRoot returns a fresh data directory that already satisfies the store's
// own admission rule: mode exactly 0700 and owned by this process.
//
// t.TempDir() cannot be used directly as the data directory. Go creates each
// per-call directory with 0777&^umask, so on a Linux runner it is 0755 and the
// store refuses it -- correctly, since "a world-readable evidence directory is a
// privacy defect". On Windows the POSIX check does not run, which is why the suite
// passed there and failed on every Ubuntu baseline. The fixture is therefore built
// to the same standard the product demands, instead of relaxing the product.
func secureTempRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	// Mkdir's mode is masked by the umask; the store compares the mode exactly, so
	// set it rather than assume it.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod data dir: %v", err)
	}
	return root
}

// openTempStore opens a store under a fresh temp dir and fails the test if it will
// not open. The caller closes it.
func openTempStore(t *testing.T, clock func() float64) *Store {
	t.Helper()
	store := NewStore(secureTempRoot(t), clock)
	if err := store.Open(); err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// queryValue reads one scalar out of the store's own connection, so the assertions
// below describe the file on disk rather than what the Go code believes it wrote.
func queryValue(t *testing.T, store *Store, statement string, args ...any) string {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	var value string
	if err := store.conn.QueryRow(statement, args...).Scan(&value); err != nil {
		t.Fatalf("query %q: %v", statement, err)
	}
	return value
}

func countRows(t *testing.T, store *Store) int {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	var count int
	if err := store.conn.QueryRow("SELECT COUNT(*) FROM samples").Scan(&count); err != nil {
		t.Fatalf("count samples: %v", err)
	}
	return count
}

// TestStoreFreshSchemaMatchesOracle compares the created schema against the ORACLE's
// DDL string, not against this package's own constant, so a typo cannot agree with
// itself.
func TestStoreFreshSchemaMatchesOracle(t *testing.T) {
	c := loadResourceCorpus(t)
	store := openTempStore(t, fixedClock)

	if want := filepath.Join(store.root, "host.sqlite3"); store.Path() != want {
		t.Errorf("path = %q, want %q", store.Path(), want)
	}
	if filepath.Base(store.root) != "host-evidence" {
		t.Errorf("root = %q, want a host-evidence directory", store.root)
	}

	if got := queryValue(t, store, "PRAGMA user_version"); got != "1" {
		t.Errorf("user_version = %s, want 1", got)
	}
	if got := queryValue(t, store, "PRAGMA page_size"); got != "4096" {
		t.Errorf("page_size = %s, want 4096", got)
	}
	if got := queryValue(t, store, "PRAGMA journal_mode"); !strings.EqualFold(got, "delete") {
		t.Errorf("journal_mode = %s, want delete", got)
	}
	if got := queryValue(t, store,
		"SELECT sql FROM sqlite_master WHERE type='table' AND name='samples'"); got != c.Constants.DDL {
		t.Errorf("table DDL differs from the oracle:\n got %s\nwant %s", got, c.Constants.DDL)
	}
	if got := queryValue(t, store,
		"SELECT sql FROM sqlite_master WHERE type='index' AND name='sample_time'"); got != IndexDDL {
		t.Errorf("index DDL = %q, want %q", got, IndexDDL)
	}
	if got := queryValue(t, store, "SELECT group_concat(type||':'||name, ',') "+
		"FROM (SELECT type,name FROM sqlite_master ORDER BY type,name)"); got != "index:sample_time,table:samples" {
		t.Errorf("object set = %q", got)
	}

	// The declared column order is the order the reader scans, so a reordering would
	// silently swap two measurements.
	store.mu.Lock()
	rows, err := store.conn.Query("SELECT * FROM samples LIMIT 0")
	if err != nil {
		store.mu.Unlock()
		t.Fatalf("describe: %v", err)
	}
	columns, err := rows.Columns()
	rows.Close()
	store.mu.Unlock()
	if err != nil {
		t.Fatalf("columns: %v", err)
	}
	if want := append([]string{"id"}, Fields...); !reflect.DeepEqual(columns, want) {
		t.Errorf("columns = %v, want %v", columns, want)
	}
}

// TestStoreReopenAdoptsExistingDatabase is the continuity case: the second process
// must read what the first one wrote.
func TestStoreReopenAdoptsExistingDatabase(t *testing.T) {
	dir := secureTempRoot(t)
	first := NewStore(dir, fixedClock)
	if err := first.Open(); err != nil {
		t.Fatalf("first open: %v", err)
	}
	for index := 0; index < 3; index++ {
		if err := first.Append(storeRow(storeEpoch + float64(index)*10)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	second := NewStore(dir, fixedClock)
	if err := second.Open(); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	summary, err := second.Window(storeEpoch, storeEpoch+20)
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	if summary.SampleCount != 3 || summary.Availability != "available" {
		t.Errorf("reopened window = %d samples, %q", summary.SampleCount, summary.Availability)
	}
	if summary.FirstSample == nil || *summary.FirstSample != storeEpoch {
		t.Errorf("first sample = %v", summary.FirstSample)
	}
}

// TestStoreRefusesForeignSchema is the fail-closed wall. Every case also asserts the
// file is UNCHANGED afterwards: a refusal that repaired, recovered or migrated the
// database on its way out would be a refusal in name only.
func TestStoreRefusesForeignSchema(t *testing.T) {
	cases := []struct {
		name  string
		build []string
	}{
		{"extra-column", []string{
			"CREATE TABLE samples (id INTEGER PRIMARY KEY, epoch REAL NOT NULL, " +
				"run TEXT NOT NULL, boot TEXT, service_state TEXT, pid INTEGER, " +
				"restarts INTEGER, start_us INTEGER, cpu_percent REAL, " +
				"memory_percent REAL, load_1m REAL, disk_percent REAL, " +
				"fd_percent REAL, conntrack_percent REAL, extra TEXT)",
			IndexDDL, "PRAGMA user_version=1",
		}},
		// Semantically identical, textually different: the CHECK gains spaces. The
		// wall is an exact-text match, so this must be refused even though SQLite
		// would treat both tables as the same schema.
		{"reworded-ddl", []string{
			strings.Replace(DDL, "CHECK(epoch>=0)", "CHECK (epoch >= 0)", 1),
			IndexDDL, "PRAGMA user_version=1",
		}},
		{"future-version", []string{DDL, IndexDDL, "PRAGMA user_version=2"}},
		{"no-version", []string{DDL, IndexDDL}},
		{"extra-index", []string{DDL, IndexDDL, "PRAGMA user_version=1",
			"CREATE INDEX sample_run ON samples(run)"}},
		{"missing-index", []string{DDL, "PRAGMA user_version=1"}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			dir := secureTempRoot(t)
			path := filepath.Join(dir, "host-evidence", "host.sqlite3")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			conn, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
			if err != nil {
				t.Fatalf("create foreign db: %v", err)
			}
			for _, statement := range item.build {
				if _, err := conn.Exec(statement); err != nil {
					conn.Close()
					t.Fatalf("build foreign db (%s): %v", statement, err)
				}
			}
			conn.Close()
			// The driver creates the file 0666&^umask. Without this the POSIX mode
			// check would refuse the fixture before the schema check ran, and the
			// test would pass while proving nothing about the schema wall.
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatalf("chmod foreign db: %v", err)
			}
			before := fileDigest(t, path)

			store := NewStore(dir, fixedClock)
			if err := store.Open(); err == nil {
				store.Close()
				t.Fatal("foreign schema was adopted")
			}
			if after := fileDigest(t, path); after != before {
				t.Fatalf("refusal mutated the database (%s -> %s)", before, after)
			}
		})
	}
}

// TestStoreRefusesNonDatabase covers the case where the file is not SQLite at all:
// the schema check must not be reached by trusting the extension.
func TestStoreRefusesNonDatabase(t *testing.T) {
	dir := secureTempRoot(t)
	path := filepath.Join(dir, "host-evidence", "host.sqlite3")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte("not a database, just bytes\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	before := fileDigest(t, path)
	store := NewStore(dir, fixedClock)
	if err := store.Open(); err == nil {
		store.Close()
		t.Fatal("a non-database was adopted")
	}
	if after := fileDigest(t, path); after != before {
		t.Fatalf("refusal mutated the file (%s -> %s)", before, after)
	}
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestStoreRetentionPrunesByAge: the age cut is `epoch < clock-retention`, strictly.
// A row exactly ON the cutoff survives, which is what `<?` means and what the oracle
// means.
func TestStoreRetentionPrunesByAge(t *testing.T) {
	store := openTempStore(t, fixedClock)
	cutoff := storeEpoch - RetentionSeconds
	for _, epoch := range []float64{cutoff - 10, cutoff, cutoff + 10} {
		if err := store.Append(storeRow(epoch)); err != nil {
			t.Fatalf("append %v: %v", epoch, err)
		}
	}
	// Each append prunes, so the two oldest writes are already gone by the last one.
	if got := countRows(t, store); got != 2 {
		t.Fatalf("retained %d rows, want 2 (the row exactly on the cutoff survives)", got)
	}
	store.mu.Lock()
	var oldest float64
	err := store.conn.QueryRow("SELECT MIN(epoch) FROM samples").Scan(&oldest)
	store.mu.Unlock()
	if err != nil {
		t.Fatalf("min epoch: %v", err)
	}
	if oldest != cutoff {
		t.Errorf("oldest retained = %v, want the cutoff %v", oldest, cutoff)
	}
}

// TestStoreRetentionLeavesRoomForTheNewRow pins the off-by-one that matters: the cap
// keeps `cap-1` rows BEFORE the insert so that the insert itself fits. Getting this
// wrong stores one row fewer than the schema promises, forever.
func TestStoreRetentionLeavesRoomForTheNewRow(t *testing.T) {
	store := openTempStore(t, fixedClock)
	store.rowCap = 5
	for index := 0; index < 8; index++ {
		if err := store.Append(storeRow(storeEpoch + float64(index)*10)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if got := countRows(t, store); got != 5 {
		t.Fatalf("retained %d rows, want the cap 5", got)
	}
	store.mu.Lock()
	rows, err := store.conn.Query("SELECT epoch FROM samples ORDER BY id")
	if err != nil {
		store.mu.Unlock()
		t.Fatalf("select: %v", err)
	}
	var kept []float64
	for rows.Next() {
		var epoch float64
		if err := rows.Scan(&epoch); err != nil {
			rows.Close()
			store.mu.Unlock()
			t.Fatalf("scan: %v", err)
		}
		kept = append(kept, epoch)
	}
	rows.Close()
	store.mu.Unlock()
	// The NEWEST five survive; the oldest three are the ones the cap evicts.
	want := []float64{storeEpoch + 30, storeEpoch + 40, storeEpoch + 50,
		storeEpoch + 60, storeEpoch + 70}
	if !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %v, want %v", kept, want)
	}
}

// TestStoreWindowTruncatesAtTheReadLimit: the extra row read exists only to prove the
// window was cut, and it must not be returned as a sample.
func TestStoreWindowTruncatesAtTheReadLimit(t *testing.T) {
	store := openTempStore(t, fixedClock)
	store.readLimit = 5
	for index := 0; index < 8; index++ {
		if err := store.Append(storeRow(storeEpoch + float64(index)*10)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	summary, err := store.Window(storeEpoch, storeEpoch+1000)
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	if summary.SampleCount != 5 || !summary.Truncated {
		t.Fatalf("window = %d samples, truncated %v; want 5 and true",
			summary.SampleCount, summary.Truncated)
	}
	if summary.LastSample == nil || *summary.LastSample != storeEpoch+40 {
		t.Errorf("last returned = %v, want the fifth sample", summary.LastSample)
	}
	// Exactly at the limit is NOT truncated: a full window is not a cut window.
	exact, err := store.Window(storeEpoch, storeEpoch+40)
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	if exact.Truncated || exact.SampleCount != 5 {
		t.Errorf("full window reported truncated=%v count=%d", exact.Truncated, exact.SampleCount)
	}
}

// TestStoreWindowClampsToRetention: asking for a window that starts before the
// retention horizon returns the retained part and reports partial availability, so an
// empty early stretch is never presented as "nothing happened".
//
// The rows have to be written while they are still INSIDE retention and then read
// after the horizon has moved past them. That is the only way the clamp is reachable:
// Append prunes by age, so a store that is only ever written and read at one instant
// can never hold a row the clamp would exclude -- which is exactly why the first
// version of this test proved nothing.
func TestStoreWindowClampsToRetention(t *testing.T) {
	now := storeEpoch
	store := openTempStore(t, func() float64 { return now })
	horizon := storeEpoch - RetentionSeconds
	for _, epoch := range []float64{horizon + 100, horizon + 110,
		storeEpoch - 20, storeEpoch - 10} {
		if err := store.Append(storeRow(epoch)); err != nil {
			t.Fatalf("append %v: %v", epoch, err)
		}
	}
	if got := countRows(t, store); got != 4 {
		t.Fatalf("stored %d rows, want all 4 while they are still retained", got)
	}

	// The clock advances, so the horizon overtakes the two oldest rows without
	// anything having been deleted.
	now = storeEpoch + 200
	summary, err := store.Window(0, storeEpoch)
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	if summary.SampleCount != 2 {
		t.Fatalf("window returned %d samples, want the 2 still inside retention",
			summary.SampleCount)
	}
	if summary.Availability != "partial" {
		t.Errorf("availability = %q, want partial", summary.Availability)
	}
	if want := now - RetentionSeconds; summary.Cutoff != want {
		t.Errorf("cutoff = %v, want %v", summary.Cutoff, want)
	}
	if summary.FirstSample == nil || *summary.FirstSample != storeEpoch-20 {
		t.Errorf("first sample = %v, want the first retained row", summary.FirstSample)
	}
}

// TestStoreWindowRejectsBadBounds: an inverted or non-numeric window is a programming
// error, not an empty answer.
func TestStoreWindowRejectsBadBounds(t *testing.T) {
	store := openTempStore(t, fixedClock)
	for _, bounds := range [][2]float64{{storeEpoch, storeEpoch - 1}} {
		if _, err := store.Window(bounds[0], bounds[1]); err == nil {
			t.Errorf("window %v was accepted", bounds)
		}
	}
	if _, err := store.Window(storeEpoch, nan()); err == nil {
		t.Error("window with a NaN end was accepted")
	}
}

func nan() float64 {
	var zero float64
	return zero / zero
}

// TestStoreRefusesInvalidRow: admission is a precondition of storage, so an invalid
// row must not reach the file even as a partial insert.
func TestStoreRefusesInvalidRow(t *testing.T) {
	store := openTempStore(t, fixedClock)
	bad := storeRow(storeEpoch)
	bad.Run = "short"
	if err := store.Append(bad); err == nil {
		t.Fatal("invalid row was stored")
	}
	if got := countRows(t, store); got != 0 {
		t.Errorf("store holds %d rows after a refused append", got)
	}
}

// TestStoreUnavailableAfterClose: the two entry points report the closed store rather
// than panicking or reopening behind the caller's back.
func TestStoreUnavailableAfterClose(t *testing.T) {
	store := NewStore(secureTempRoot(t), fixedClock)
	if err := store.Open(); err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := store.Append(storeRow(storeEpoch)); err != ErrStoreUnavailable {
		t.Errorf("append after close = %v, want ErrStoreUnavailable", err)
	}
	if _, err := store.Window(storeEpoch, storeEpoch+10); err != ErrStoreUnavailable {
		t.Errorf("window after close = %v, want ErrStoreUnavailable", err)
	}
	if err := store.Close(); err != nil {
		t.Errorf("second close = %v, want nil", err)
	}
}

// TestStoreRefusesPublicDataDir pins the POSIX half of checkPath: a data directory
// another user can read is refused BEFORE anything is created. Without this the mode
// branch only ever executes on CI, where a regression looks like a fixture problem.
func TestStoreRefusesPublicDataDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode and owner checks are POSIX-only")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store := NewStore(dir, fixedClock)
	if err := store.Open(); err == nil {
		store.Close()
		t.Fatal("a world-readable data directory was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "host-evidence")); !os.IsNotExist(err) {
		t.Error("the store created its directory before refusing the mode")
	}
}

// TestStoreRefusesSymlinkedRoot is POSIX-only by necessity: creating a symlink on
// Windows needs a privilege the test runner does not have, and the check it exercises
// only exists on POSIX.
func TestStoreRefusesSymlinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege the Windows runner lacks")
	}
	dir := secureTempRoot(t)
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	link := filepath.Join(dir, "host-evidence")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("no symlink support: %v", err)
	}
	store := NewStore(dir, fixedClock)
	if err := store.Open(); err == nil {
		store.Close()
		t.Fatal("a symlinked host-evidence directory was adopted")
	}
	if _, err := os.Stat(filepath.Join(real, "host.sqlite3")); !os.IsNotExist(err) {
		t.Error("the store wrote through the symlink before refusing it")
	}
}

// pythonStoreScript drives the ORACLE's own HostStore in a subprocess. It is the only
// honest way to answer "can the two runtimes read each other's files": a Go-side
// reimplementation of the check would only prove Go agrees with itself.
const pythonStoreScript = `
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], 'monitor-v2', 'web'))
import host_evidence

mode, data_dir = sys.argv[2], sys.argv[3]
clock = lambda: %CLOCK%
store = host_evidence.HostStore(data_dir, clock)
try:
    store.open()
    if mode == 'write':
        for row in json.loads(sys.argv[4]):
            store.append(row)
        print(json.dumps({'ok': True}))
    else:
        print(json.dumps(store.window(float(sys.argv[4]), float(sys.argv[5]))))
finally:
    store.close()
`

func pythonStore(t *testing.T, mode, dataDir string, extra ...string) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python interpreter on PATH")
	}
	repo, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	script := strings.Replace(pythonStoreScript, "%CLOCK%", "1757000000.0", 1)
	path := filepath.Join(secureTempRoot(t), "drive_oracle_store.py")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	args := append([]string{path, repo, mode, dataDir}, extra...)
	cmd := exec.Command(python, args...)
	cmd.Env = append(os.Environ(), "TMPDIR=/tmp", "PYTHONHASHSEED=0")
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if exit, ok := err.(*exec.ExitError); ok {
			stderr = string(exit.Stderr)
		}
		t.Fatalf("oracle store %s: %v\n%s", mode, err, stderr)
	}
	return string(out)
}

// TestStoreReadsPythonDatabase is §8's "Go must read a legal Python database".
func TestStoreReadsPythonDatabase(t *testing.T) {
	dir := secureTempRoot(t)
	rows := []map[string]any{
		storeRowDocument(storeRow(storeEpoch)),
		storeRowDocument(storeRow(storeEpoch + 10)),
		storeRowDocument(storeRow(storeEpoch + 20)),
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatalf("marshal rows: %v", err)
	}
	pythonStore(t, "write", dir, string(encoded))

	store := NewStore(dir, fixedClock)
	if err := store.Open(); err != nil {
		t.Fatalf("Go refused a database the oracle wrote: %v", err)
	}
	defer store.Close()
	summary, err := store.Window(storeEpoch, storeEpoch+20)
	if err != nil {
		t.Fatalf("window: %v", err)
	}
	if summary.SampleCount != 3 || summary.Availability != "available" {
		t.Fatalf("read back %d samples, %q", summary.SampleCount, summary.Availability)
	}
	if summary.Resources["cpu_percent"].Peak == nil ||
		*summary.Resources["cpu_percent"].Peak != 25.0 {
		t.Errorf("cpu peak = %v", summary.Resources["cpu_percent"].Peak)
	}
}

// TestStoreWritesPythonReadableDatabase is the other direction: the oracle's own
// valid()/window() must accept what Go stored, which is what makes the two
// interchangeable during a cutover.
func TestStoreWritesPythonReadableDatabase(t *testing.T) {
	dir := secureTempRoot(t)
	store := NewStore(dir, fixedClock)
	if err := store.Open(); err != nil {
		t.Fatalf("open: %v", err)
	}
	for index := 0; index < 3; index++ {
		if err := store.Append(storeRow(storeEpoch + float64(index)*10)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	output := pythonStore(t, "read", dir, "1757000000.0", "1757000020.0")
	var summary map[string]any
	if err := json.Unmarshal([]byte(output), &summary); err != nil {
		t.Fatalf("decode oracle window: %v\n%s", err, output)
	}
	if summary["sample_count"] != float64(3) {
		t.Errorf("oracle read %v samples, want 3", summary["sample_count"])
	}
	if summary["availability"] != "available" {
		t.Errorf("oracle availability = %v", summary["availability"])
	}
	if summary["cadence_seconds"] != float64(CadenceSeconds) {
		t.Errorf("oracle cadence = %v", summary["cadence_seconds"])
	}
}

// storeRowDocument renders a Row as the oracle's row dict, with integers as JSON
// numbers: the oracle type-checks `type(x) is int`, and json.loads gives it an int for
// a literal without a decimal point.
func storeRowDocument(row Row) map[string]any {
	out := map[string]any{
		"epoch":             row.Epoch,
		"run":               row.Run,
		"boot":              nil,
		"service_state":     nil,
		"pid":               nil,
		"restarts":          nil,
		"start_us":          nil,
		"cpu_percent":       nil,
		"memory_percent":    nil,
		"load_1m":           nil,
		"disk_percent":      nil,
		"fd_percent":        nil,
		"conntrack_percent": nil,
	}
	if row.Boot != nil {
		out["boot"] = *row.Boot
	}
	if row.ServiceState != nil {
		out["service_state"] = *row.ServiceState
	}
	for key, value := range map[string]*int64{"pid": row.PID,
		"restarts": row.Restarts, "start_us": row.StartUS} {
		if value != nil {
			out[key] = *value
		}
	}
	for key, value := range map[string]*float64{"cpu_percent": row.CPUPercent,
		"memory_percent": row.MemoryPct, "load_1m": row.Load1m,
		"disk_percent": row.DiskPct, "fd_percent": row.FDPct,
		"conntrack_percent": row.ConntrackPct} {
		if value != nil {
			out[key] = *value
		}
	}
	return out
}
