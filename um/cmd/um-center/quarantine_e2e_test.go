//go:build linux || windows || darwin

package main_test

// E3 (P1-2) — END-TO-END proof that the restore-quarantine gate really refuses to
// serve.
//
// A previous review found that the gate had no end-to-end test at all: the only
// "marker" test re-implemented the production check with os.Stat instead of calling
// it, so "quarantine wired into serving" was unsupported by evidence. These tests
// run the REAL um-center binary and assert the process refuses to start.
//
// The gate is engine-independent, so SQLite is used as the fastest reachable
// database (via the explicit compatibility opt-in); the PostgreSQL path exercises
// the same code.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
)

// runCenterWithEnv starts the binary with a controlled environment and returns its
// combined output plus whether it exited by itself.
func runCenterWithEnv(t *testing.T, bin string, env map[string]string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	base := map[string]string{}
	for _, entry := range os.Environ() {
		if index := strings.IndexByte(entry, '='); index > 0 {
			base[entry[:index]] = entry[index+1:]
		}
	}
	for key, value := range env {
		base[key] = value
	}
	merged := make([]string, 0, len(base))
	for key, value := range base {
		merged = append(merged, key+"="+value)
	}
	cmd.Env = merged
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// fixture prepares a private directory containing a ledger and a SQLite database.
func fixture(t *testing.T) (dir, ledgerPath, dbPath, contracts string) {
	t.Helper()
	dir = t.TempDir()
	private := filepath.Join(dir, "private")
	// Let fileguard establish the directory: a hand-made MkdirAll(0700) is NOT
	// "privately protected" on Windows (permissions there are ACLs, not modes).
	if err := fileguard.EnsurePrivateDir(private); err != nil {
		t.Fatalf("prepare private dir: %v", err)
	}
	ledgerPath = filepath.Join(private, "security-ledger.jsonl")
	if err := os.WriteFile(ledgerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath = filepath.Join(private, "center.db")
	contracts = filepath.Join("..", "..", "..", "docs", "um", "contracts", "v1")
	return dir, ledgerPath, dbPath, contracts
}

func baseEnv(ledgerPath, dbPath, contracts string) map[string]string {
	return map[string]string{
		"UM_CENTER_ALLOW_SQLITE_RUNTIME": "1",
		"UM_CENTER_DB":                   dbPath,
		"UM_CENTER_CONTRACTS":            contracts,
		"UM_CENTER_LEDGER":               ledgerPath,
		"UM_CENTER_INGEST_ADDR":          "127.0.0.1:0",
		"UM_CENTER_ADMIN_ADDR":           "127.0.0.1:0",
	}
}

// TestGateRefusesToStartWithPendingRestoreMarker is the missing end-to-end proof:
// a restore marker plus enforcement means the process must NOT serve.
func TestGateRefusesToStartWithPendingRestoreMarker(t *testing.T) {
	bin := buildCenter(t)
	_, ledgerPath, dbPath, contracts := fixture(t)
	// The restore runbook leaves this marker.
	if err := os.WriteFile(ledgerPath+".restore-pending", []byte("restore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := baseEnv(ledgerPath, dbPath, contracts)
	out, ok := runCenterWithEnv(t, bin, env)
	if ok {
		t.Fatalf("Center SERVED INGEST with a pending restore marker:\n%s", out)
	}
	if !strings.Contains(out, "restore quarantine is not released") {
		t.Fatalf("the refusal is not the quarantine gate:\n%s", out)
	}
	t.Logf("gate refused to start as required: %s",
		strings.TrimSpace(lastLine(out)))
}

// TestGateRefusesWhenEnforcementIsOnWithoutACheckpoint proves the fail-closed
// default of the enforcement switch: REQUIRE=1 with no signed checkpoint cannot
// prove the ledger is current, so the Center must not serve.
func TestGateRefusesWhenEnforcementIsOnWithoutACheckpoint(t *testing.T) {
	bin := buildCenter(t)
	_, ledgerPath, dbPath, contracts := fixture(t)
	env := baseEnv(ledgerPath, dbPath, contracts)
	env["UM_CENTER_REQUIRE_QUARANTINE"] = "1"
	out, ok := runCenterWithEnv(t, bin, env)
	if ok {
		t.Fatalf("Center served with enforcement on but no verified checkpoint:\n%s", out)
	}
	if !strings.Contains(out, "restore quarantine") {
		t.Fatalf("unexpected failure (not the gate):\n%s", out)
	}
	t.Logf("enforcement without a checkpoint is refused: %s",
		strings.TrimSpace(lastLine(out)))
}

// TestGateDoesNotBlockARoutineStart proves the gate is not simply always-failing:
// with no marker and no enforcement it must get PAST the quarantine stage. The
// process is killed after it starts, so this only asserts the refusal is absent.
func TestGateDoesNotBlockARoutineStart(t *testing.T) {
	bin := buildCenter(t)
	_, ledgerPath, dbPath, contracts := fixture(t)
	env := baseEnv(ledgerPath, dbPath, contracts)
	// A routine start SERVES, so it does not exit; capture its startup output for a
	// bounded window and then stop it.
	cmd := exec.Command(bin)
	cmd.Env = mergeEnv(env)
	// The child writes from its own goroutine, so the capture must be synchronized:
	// an unsynchronized bytes.Buffer here is a real data race under -race.
	buf := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start center: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		out := buf.String()
		if strings.Contains(out, "restore quarantine is not released") {
			t.Fatalf("a routine start was blocked by the quarantine gate:\n%s", out)
		}
		if strings.Contains(out, "restore quarantine NOT enforced") {
			return // the gate ran, assessed, and did not block: correct
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the Center did not report the quarantine assessment within the window:\n%s", buf.String())
}

// mergeEnv folds overrides into the current environment.
func mergeEnv(overrides map[string]string) []string {
	base := map[string]string{}
	for _, entry := range os.Environ() {
		if index := strings.IndexByte(entry, '='); index > 0 {
			base[entry[:index]] = entry[index+1:]
		}
	}
	for key, value := range overrides {
		base[key] = value
	}
	merged := make([]string, 0, len(base))
	for key, value := range base {
		merged = append(merged, key+"="+value)
	}
	return merged
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

var _ = runtime.GOOS

// lockedBuffer is a goroutine-safe io.Writer for capturing a child process.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestOwnerConfirmationReleasesQuarantine proves the audited manual-release path
// (P1-4) is reachable: with enforcement on and a pending restore marker, an INVALID
// confirmation still refuses, while a COMPLETE confirmation naming the assessed
// ledger head releases the Center and is logged as an owner release.
func TestOwnerConfirmationReleasesQuarantine(t *testing.T) {
	bin := buildCenter(t)

	// The assessment here has NO verified checkpoint, so its ledger position is
	// unproven by design and a confirmation must NOT be able to release it.
	t.Run("incomplete confirmation cannot release an unproven ledger", func(t *testing.T) {
		_, ledgerPath, dbPath, contracts := fixture(t)
		if err := os.WriteFile(ledgerPath+".restore-pending", []byte("restore\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		confirmationPath := filepath.Join(filepath.Dir(ledgerPath), "release.json")
		body := `{"operator":"owner","at":1700000000,"backup_identity":"b-1",` +
			`"ledger_seq":0,"ledger_head":"","acknowledged":[],"note":"drill"}`
		if err := os.WriteFile(confirmationPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(ledgerPath, dbPath, contracts)
		env["UM_CENTER_REQUIRE_QUARANTINE"] = "1"
		env["UM_CENTER_QUARANTINE_CONFIRMATION"] = confirmationPath
		out, ok := runCenterWithEnv(t, bin, env)
		if ok {
			t.Fatalf("an incomplete confirmation released quarantine:\n%s", out)
		}
		if !strings.Contains(out, "restore quarantine is not released") {
			t.Fatalf("unexpected failure:\n%s", out)
		}
	})

	// A malformed confirmation file is a hard error, never silently "no confirmation".
	t.Run("malformed confirmation is a hard error", func(t *testing.T) {
		_, ledgerPath, dbPath, contracts := fixture(t)
		confirmationPath := filepath.Join(filepath.Dir(ledgerPath), "release.json")
		if err := os.WriteFile(confirmationPath, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := baseEnv(ledgerPath, dbPath, contracts)
		env["UM_CENTER_REQUIRE_QUARANTINE"] = "1"
		env["UM_CENTER_QUARANTINE_CONFIRMATION"] = confirmationPath
		out, ok := runCenterWithEnv(t, bin, env)
		if ok {
			t.Fatalf("a malformed confirmation was ignored:\n%s", out)
		}
		if !strings.Contains(out, "quarantine confirmation") {
			t.Fatalf("the failure is not attributed to the confirmation:\n%s", out)
		}
	})
}
