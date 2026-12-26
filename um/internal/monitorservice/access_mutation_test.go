package monitorservice

// Mutation and cross-runtime tests for the whitelist.
//
// The read path has its own file; this one is about the other half -- the document the
// Python deployment already owns. Two properties are pinned here and nowhere else:
//
//   - the file the oracle writes loads here, and the file written here loads there;
//   - a mutation is storage-first, so a failed write cannot leave a 200 that claims a
//     whitelist the disk does not have.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAddPersistsTheOracleShape pins the stored document. `whitelist` is the key
// web/access.py reads; any other key would load as zero entries on a real deployment.
func TestAddPersistsTheOracleShape(t *testing.T) {
	dir := t.TempDir()
	policy := LoadAccessPolicy(dir)
	stored, err := policy.Add("10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if stored != "10.0.0.5/32" {
		t.Fatalf("canonical entry = %q, want the /32 host form", stored)
	}
	raw, err := os.ReadFile(AccessPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("document: %v", err)
	}
	if document["version"] != float64(1) {
		t.Fatalf("version = %v", document["version"])
	}
	entries, ok := document["whitelist"].([]any)
	if !ok || len(entries) != 1 || entries[0] != "10.0.0.5/32" {
		t.Fatalf("whitelist = %v", document["whitelist"])
	}
	if stamp, _ := document["updated_at"].(string); stamp == "" {
		t.Fatal("updated_at is empty")
	}
	// A reload must see the same decision: the file, not the struct, is authority.
	reloaded := LoadAccessPolicy(dir)
	if !reloaded.Allowed("10.0.0.5") || reloaded.Allowed("10.0.0.6") {
		t.Fatal("the reloaded policy does not match the stored entry")
	}
}

// TestAddIsIdempotentAndCanonical pins that two spellings of one network cannot become
// two entries, and that re-adding is a success rather than a failure.
func TestAddIsIdempotentAndCanonical(t *testing.T) {
	policy := LoadAccessPolicy(t.TempDir())
	if _, err := policy.Add("10.0.0.5/8"); err != nil {
		t.Fatal(err)
	}
	again, err := policy.Add("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if again != "10.0.0.0/8" {
		t.Fatalf("canonical = %q", again)
	}
	if entries := policy.Entries(); len(entries) != 1 || entries[0] != "10.0.0.0/8" {
		t.Fatalf("entries = %v", entries)
	}
}

// TestAddSortsEntries pins the oracle's sorted storage. The order is visible in the
// file, so an unsorted list would make two deployments with the same policy disagree
// byte-for-byte.
func TestAddSortsEntries(t *testing.T) {
	policy := LoadAccessPolicy(t.TempDir())
	for _, entry := range []string{"203.0.113.0/24", "10.0.0.0/8", "192.168.0.0/16"} {
		if _, err := policy.Add(entry); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"10.0.0.0/8", "192.168.0.0/16", "203.0.113.0/24"}
	got := policy.Entries()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("entries = %v, want %v", got, want)
	}
}

// TestRemoveIsStorageFirst pins both halves: removing persists, and a remove of
// something absent answers false without rewriting the file.
func TestRemoveIsStorageFirst(t *testing.T) {
	dir := t.TempDir()
	policy := LoadAccessPolicy(dir)
	if _, err := policy.Add("10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	removed, err := policy.Remove("10.0.0.5/8")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("a canonical-spelling remove reported nothing removed")
	}
	if policy.Allowed("10.1.2.3") {
		t.Fatal("the entry still admits after removal")
	}
	absent, err := policy.Remove("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if absent {
		t.Fatal("removing an absent entry reported a change")
	}
	if reloaded := LoadAccessPolicy(dir); len(reloaded.Entries()) != 0 {
		t.Fatalf("the file still has entries: %v", reloaded.Entries())
	}
}

// TestMalformedAddIsRefusedWithoutWriting pins that an invalid entry costs nothing.
func TestMalformedAddIsRefusedWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	policy := LoadAccessPolicy(dir)
	for _, entry := range []string{"", " ", "not-an-ip", "10.0.0.0/99", "10.0.0.5:80"} {
		if _, err := policy.Add(entry); err == nil {
			t.Fatalf("%q was accepted", entry)
		}
	}
	if _, err := os.Stat(AccessPath(dir)); !os.IsNotExist(err) {
		t.Fatal("a refused entry created the document")
	}
}

// TestFailedWriteLeavesThePolicyUnchanged pins the atomicity contract.
func TestFailedWriteLeavesThePolicyUnchanged(t *testing.T) {
	dir := t.TempDir()
	policy := LoadAccessPolicy(dir)
	if _, err := policy.Add("10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	// Replace the data directory with a file: every later write must fail.
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy.dir = blocked
	if _, err := policy.Add("192.168.0.0/16"); err == nil {
		t.Fatal("a write into a non-directory succeeded")
	}
	if policy.Allowed("192.168.1.1") {
		t.Fatal("an entry the disk never received was published in memory")
	}
	if !policy.Allowed("10.1.2.3") {
		t.Fatal("a failed write dropped the existing entry")
	}
}

// -- the Python oracle ---------------------------------------------------------

const pythonAccessScript = `import sys
mode, dir, entry = sys.argv[1:4]
sys.path.insert(0, sys.argv[4])
from web.access import AccessPolicy
policy = AccessPolicy(dir)
if mode == "write":
    policy.add(entry)
    print("OK")
else:
    print("OK" if policy.is_allowed(entry) else "REJECTED")
`

func pythonForAccess(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"python3", "python"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skip("no python interpreter on PATH: the access.json compatibility pair cannot run here")
	return ""
}

func runPythonAccess(t *testing.T, python, mode, dir, entry string) string {
	t.Helper()
	monitorDir, err := filepath.Abs(filepath.Join("..", "..", "..", "monitor-v2"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, "-c", pythonAccessScript, mode, dir, entry, monitorDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python access %s: %v\n%s", mode, err, output)
	}
	return strings.TrimSpace(string(output))
}

// TestPythonAccessDocumentLoads pins the upgrade direction against the REAL oracle.
func TestPythonAccessDocumentLoads(t *testing.T) {
	python := pythonForAccess(t)
	dir := t.TempDir()
	if verdict := runPythonAccess(t, python, "write", dir, "10.10.10.0/24"); verdict != "OK" {
		t.Fatalf("python write = %q", verdict)
	}
	policy := LoadAccessPolicy(dir)
	if !policy.Status().Loaded {
		t.Fatal("the oracle's document was reported as absent")
	}
	if entries := policy.Entries(); len(entries) != 1 || entries[0] != "10.10.10.0/24" {
		t.Fatalf("entries = %v", entries)
	}
	if !policy.Allowed("10.10.10.7") {
		t.Fatal("the oracle's entry does not admit its own network")
	}
	if policy.Allowed("10.10.11.7") {
		t.Fatal("the oracle's entry admitted an outside address")
	}
}

// TestGoAccessDocumentLoadsInPython pins the rollback direction.
func TestGoAccessDocumentLoadsInPython(t *testing.T) {
	python := pythonForAccess(t)
	dir := t.TempDir()
	policy := LoadAccessPolicy(dir)
	if _, err := policy.Add("203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if verdict := runPythonAccess(t, python, "read", dir, "203.0.113.9"); verdict != "OK" {
		t.Fatalf("python verdict = %q", verdict)
	}
	if verdict := runPythonAccess(t, python, "read", dir, "203.0.113.10"); verdict != "REJECTED" {
		t.Fatalf("python admitted an outside address: %q", verdict)
	}
}
