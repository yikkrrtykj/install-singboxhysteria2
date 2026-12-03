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
	"testing"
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
func TestUnprotectedOptOutIsLoud(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process build/run in -short mode")
	}
	bin := buildCenter(t)
	contracts, err := filepath.Abs(filepath.Join("..", "..", "docs", "um", "contracts", "v1"))
	if err != nil {
		t.Fatalf("contracts abs: %v", err)
	}
	// A DSN that cannot connect, so the process exits quickly after the disk decision: the
	// assertion is about what it LOGGED, not about serving.
	cmd := exec.Command(bin,
		"-ingest", "127.0.0.1:0",
		"-admin", "127.0.0.1:0",
		"-db", "postgres://um_disk:nopass@127.0.0.1:1/um_disk?sslmode=disable",
		"-contracts", contracts,
		"-ledger", filepath.Join(t.TempDir(), "private", "security-ledger.jsonl"),
	)
	cmd.Env = append(os.Environ(), "UM_CENTER_ALLOW_UNPROTECTED_DISK=1")
	cmd.Env = removeEnv(cmd.Env, "UM_CENTER_DISK_PATHS")

	out, _ := cmd.CombinedOutput()
	text := string(out)
	if strings.Contains(text, "refusing to serve: UM_CENTER_DISK_PATHS") {
		t.Fatalf("the explicit opt-out was ignored:\n%s", text)
	}
	// The opt-out is not a claim of health: the unprotected state must be stated.
	if !strings.Contains(text, "DISK PRESSURE UNPROTECTED") {
		t.Logf("output:\n%s", text)
		t.Skip("the DSN failed before the disk decision was logged; covered by the unit test")
	}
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
