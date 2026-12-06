package remoteprobe

// Test-side discovery of a working CPython 3 interpreter and repository root.
// The interop test skips ONLY when no runnable python3 exists (the unit suites
// still cover the whole Go contract); a python3 that exists but cannot run
// (e.g. a Windows Store execution-alias stub earlier on PATH) is skipped over in
// favour of the next candidate.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// findPython3 returns a runnable python3 path plus its major.minor version.
func findPython3(t *testing.T) (string, string) {
	t.Helper()
	candidates := make([]string, 0, 8)
	add := func(path string) {
		if path == "" {
			return
		}
		for _, existing := range candidates {
			if existing == path {
				return
			}
		}
		candidates = append(candidates, path)
	}
	add(os.Getenv("UM_PYTHON3"))
	if path, err := exec.LookPath("python3"); err == nil {
		add(path)
	}
	for _, directory := range filepath.SplitList(os.Getenv("PATH")) {
		if directory == "" {
			continue
		}
		add(filepath.Join(directory, "python3"))
		add(filepath.Join(directory, "python3.exe"))
	}
	for _, candidate := range candidates {
		contextDeadline, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		command := exec.CommandContext(contextDeadline, candidate, "-c",
			"import sys; print(sys.version.split()[0])")
		command.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1", "PYTHONUTF8=1")
		output, err := command.Output()
		cancel()
		if err != nil {
			continue
		}
		version := strings.TrimSpace(string(output))
		if version == "" {
			continue
		}
		return candidate, version
	}
	t.Skip("no runnable python3 found; Python interop test skipped " +
		"(the Go unit suites still cover the ported contract)")
	return "", ""
}

// repositoryRoot walks up from this test file until the monitor-v2 oracle is
// found.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test source path")
	}
	directory := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(directory, "monitor-v2", "web", "remote_store.py")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("repository root with monitor-v2 not found")
		}
		directory = parent
	}
}

// testdataPath resolves a fixture path next to this package.
func testdataPath(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test source path")
	}
	return filepath.Join(filepath.Dir(file), "testdata", name)
}

// runPythonJSON runs one fixture script and decodes its JSON stdout.
func runPythonJSON(t *testing.T, python, script string, workingDirectory string, args ...string) map[string]any {
	t.Helper()
	command := exec.Command(python, append([]string{script}, args...)...)
	command.Dir = workingDirectory
	command.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1", "PYTHONUTF8=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("python %s failed: %v\n%s", filepath.Base(script), err, output)
	}
	var document map[string]any
	if err := json.Unmarshal(output, &document); err != nil {
		t.Fatalf("python %s produced non-JSON output: %v\n%s", filepath.Base(script), err, output)
	}
	return document
}

// decodeJSONFile reads one JSON document from disk.
func decodeJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return document
}

// writeJSONFile writes one JSON document atomically enough for a fixture.
func writeJSONFile(t *testing.T, path string, document any) {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode %s: %v", path, err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
