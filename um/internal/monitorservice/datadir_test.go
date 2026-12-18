package monitorservice

// Regression: the Go runtime must keep the Python deployment's data-directory
// admission rule.
//
// monitor-v2's ensure_data_dir() does os.makedirs(data_dir) + os.chmod(data_dir,
// 0o700) before serving. When the Go history store moved to <data-dir>/diagnostics
// the incidental chmod of the data root disappeared: a data dir created 0755 (the
// default of t.TempDir on Linux, and of an operator's plain mkdir) left the
// host-evidence store refusing its root, so /incidents/{id}/host-evidence answered
// availability=unavailable instead of no_records/partial/available.

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/resource"
)

// TestStartNarrowsANewDataDirectoryToTheOwner is the end-to-end form: a data dir
// that exists with a permissive mode is narrowed by Start, and the host-evidence
// plane -- the store that enforces the rule -- reports itself recording instead of
// silently degraded.
func TestStartNarrowsANewDataDirectoryToTheOwner(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// Mkdir is umask-filtered; set the permissive mode explicitly so the test
		// reproduces the Linux-runner condition on every host.
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testConfig(t)
	cfg.DataDir = dir

	components, report, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatalf("start with a 0755 data dir failed: %v", err)
	}
	defer components.Stop()

	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("data directory mode = %o, want 0700 (monitor-v2's "+
				"ensure_data_dir sets 0700 before serving)", info.Mode().Perm())
		}
	}
	if !report.HistoryEnabled {
		t.Fatalf("history not enabled under the narrowed data dir: %s",
			report.HistoryCode)
	}
	if got := components.Host.Status(); got != resource.StatusRecording {
		t.Fatalf("host evidence status = %q, want %q: the store refused the data "+
			"root even though the Python baseline makes it owner-only",
			got, resource.StatusRecording)
	}
}

// TestEnsureDataDirCreatesAndNarrows pins the helper directly: a missing dir is
// created owner-only, and an existing permissive dir is narrowed. On Windows the
// POSIX mode check does not exist and the helper must be a harmless no-op beyond
// creating the directory.
func TestEnsureDataDirCreatesAndNarrows(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "created")
	ensureDataDir(missing)
	info, err := os.Stat(missing)
	if err != nil {
		t.Fatalf("ensureDataDir did not create the directory: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("ensureDataDir created %v, not a directory", info.Mode())
	}

	loose := filepath.Join(root, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(loose, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ensureDataDir(loose)
	if runtime.GOOS == "windows" {
		return
	}
	for _, dir := range []string{missing, loose} {
		if info, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		} else if info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %o, want 0700", dir, info.Mode().Perm())
		}
	}
}

// TestEnsureDataDirLeavesUncreatablePathsToThePlanes pins the degraded contract:
// a data path that cannot be a directory (a regular file) must not turn Start into
// a fatal error -- history simply refuses it and the rest of the runtime serves.
func TestEnsureDataDirLeavesUncreatablePathsToThePlanes(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ensureDataDir(blocked) // must not panic and must not change the file
	info, err := os.Stat(blocked)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("ensureDataDir changed a blocked path: mode=%v", info.Mode())
	}
}
