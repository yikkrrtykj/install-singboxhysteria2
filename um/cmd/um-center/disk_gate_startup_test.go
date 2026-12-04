//go:build linux || windows || darwin

package main_test

// E2 — A CENTER WITH NO DISK MEASUREMENT MUST NOT START.
//
// The previous behaviour was to log "disk pressure gate NOT armed" and serve anyway. That is
// exactly the silent failure Owner decision B forbids: a production Center would run with the
// 70/80/90/95 ladder unenforced, and the only evidence would be one line in a log nobody reads
// until the volume is full.
//
// The refusal is asserted at the PROCESS level, because that is where an operator would meet it.
// A unit test on a config function would prove the function returns an error; this proves the
// binary exits without binding a listener.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCenterRefusesToStartWithoutDiskMeasurement is the gate.
func TestCenterRefusesToStartWithoutDiskMeasurement(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process build/run in -short mode")
	}
	bin := buildCenter(t)
	contracts, err := filepath.Abs(filepath.Join("..", "..", "docs", "um", "contracts", "v1"))
	if err != nil {
		t.Fatalf("contracts abs: %v", err)
	}
	cmd := exec.Command(bin,
		"-ingest", "127.0.0.1:0",
		"-admin", "127.0.0.1:0",
		"-db", filepath.Join(t.TempDir(), "private", "center.db"),
		"-contracts", contracts,
		"-ledger", filepath.Join(t.TempDir(), "private", "security-ledger.jsonl"),
	)
	cmd.Env = append(os.Environ(), "UM_CENTER_ALLOW_SQLITE_RUNTIME=1")
	// Deliberately NOT set: UM_CENTER_DISK_PATHS and UM_CENTER_ALLOW_UNPROTECTED_DISK.
	cmd.Env = removeEnv(cmd.Env, "UM_CENTER_DISK_PATHS", "UM_CENTER_ALLOW_UNPROTECTED_DISK")

	out, err := cmd.CombinedOutput()
	text := string(out)
	if err == nil {
		t.Fatalf("the Center started with no disk-pressure measurement:\n%s", text)
	}
	if !strings.Contains(text, "UM_CENTER_DISK_PATHS") {
		t.Fatalf("the refusal does not name the missing setting, so an operator cannot fix it:\n%s", text)
	}
	if !strings.Contains(text, "refusing to serve") {
		t.Fatalf("the Center failed for some other reason than the disk gate:\n%s", text)
	}
	// It must not have reached the point of binding a listener.
	if strings.Contains(text, "ingest listening on") || strings.Contains(text, "admin listening on") {
		t.Fatalf("the Center bound a listener before refusing:\n%s", text)
	}
	t.Logf("refused as designed: %s", firstLine(text))
}

// TestUnprotectedOptOutIsLoud proves the escape hatch is explicit AND reported.
//
// It exists only for the SQLite compatibility path and for tests. A silent opt-out would be the
// same defect in a different costume, so the binary must say what it is doing.
//
// The previous revision pointed the binary at an unreachable PostgreSQL DSN and asserted on the
// output. The store opens BEFORE the disk gate, so the process always died on the connection and
// the assertion never ran — it reported SKIP, which is a gate that cannot fail. This one starts
// the binary on a SQLite database it can actually open, waits for the log line, and kills it:
// the process reaches the disk decision, states the unprotected state, and is stopped by the test
// rather than by an unrelated connection error.
func TestUnprotectedOptOutIsLoud(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process build/run in -short mode")
	}
	bin := buildCenter(t)
	contracts, err := filepath.Abs(filepath.Join("..", "..", "docs", "um", "contracts", "v1"))
	if err != nil {
		t.Fatalf("contracts abs: %v", err)
	}
	dir := t.TempDir()
	cmd := exec.Command(bin,
		"-ingest", "127.0.0.1:0",
		"-admin", "127.0.0.1:0",
		"-db", filepath.Join(dir, "private", "center.db"),
		"-contracts", contracts,
		"-ledger", filepath.Join(dir, "private", "security-ledger.jsonl"),
	)
	cmd.Env = append(os.Environ(),
		"UM_CENTER_ALLOW_SQLITE_RUNTIME=1", // the retired runtime, explicitly, for this gate
		"UM_CENTER_ALLOW_UNPROTECTED_DISK=1")
	cmd.Env = removeEnv(cmd.Env, "UM_CENTER_DISK_PATHS")

	out := &syncBuffer{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the Center: %v", err)
	}
	// Bounded wait: the gate logs before binding a listener, so this is milliseconds in practice.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "DISK PRESSURE UNPROTECTED") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	text := out.String()

	if strings.Contains(text, "refusing to serve: UM_CENTER_DISK_PATHS") {
		t.Fatalf("the explicit opt-out was ignored:\n%s", text)
	}
	// The opt-out is not a claim of health: the unprotected state must be stated.
	if !strings.Contains(text, "DISK PRESSURE UNPROTECTED") {
		t.Fatalf("the Center opted out of the disk gate silently:\n%s", text)
	}
}

// syncBuffer is a bytes.Buffer that is safe to read while the child process writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func removeEnv(env []string, keys ...string) []string {
	out := env[:0]
	for _, entry := range env {
		drop := false
		for _, key := range keys {
			if strings.HasPrefix(entry, key+"=") {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, entry)
		}
	}
	return out
}

func firstLine(text string) string {
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		return text[:idx]
	}
	return text
}
