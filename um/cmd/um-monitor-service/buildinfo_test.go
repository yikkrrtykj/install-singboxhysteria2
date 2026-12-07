package main

// The build-identity contract, tested as the installer will rely on it.
//
// What these tests exist to prevent, concretely:
//
//   - a `--version` that needs a configured deployment (the installer asks it on a host
//     with no data dir, no secret and no free port, and must not be forced to configure
//     the service in order to learn which binary it is holding);
//   - a release-class binary that cannot name its own commit and tree, which would make
//     artifact.json a claim the artifact does not support;
//   - `--monitor-version` being mistaken for build identity, which is the specific
//     substitution this component was asked not to make: `--monitor-version` is an
//     operator-settable string about history-DB compatibility, not about these bytes.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withStamps sets the link-time stamps for one test and restores them afterwards, so a
// test cannot leak a release identity into another.
func withStamps(t *testing.T, version, commit, tree, class string) {
	t.Helper()
	oldVersion, oldCommit, oldTree, oldClass := buildVersion, buildCommit, buildTree, buildClass
	buildVersion, buildCommit, buildTree, buildClass = version, commit, tree, class
	t.Cleanup(func() {
		buildVersion, buildCommit, buildTree, buildClass = oldVersion, oldCommit, oldTree, oldClass
	})
}

// captureRun runs the entry point with argv and returns stdout, stderr and the exit code.
func captureRun(t *testing.T, argv ...string) (string, string, int) {
	t.Helper()
	stdout, stderr := os.Stdout, os.Stderr
	outFile, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	errFile, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outFile, errFile
	code := run(argv)
	os.Stdout, os.Stderr = stdout, stderr
	if err := outFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := errFile.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(outFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := os.ReadFile(errFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), string(errOut), code
}

func TestVersionReportsEveryIdentityField(t *testing.T) {
	withStamps(t, "1.0.0-rc.1", "deadbeef", "cafef00d", "release")
	stdout, stderr, code := captureRun(t, "--version")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty: a version query is not a diagnostic", stderr)
	}
	// One line, so a shell `read` and `jq` both consume it without joining.
	if lines := strings.Count(strings.TrimRight(stdout, "\n"), "\n"); lines != 0 {
		t.Fatalf("stdout spans %d extra lines, want exactly one line: %q", lines, stdout)
	}

	var got buildIdentity
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	want := buildIdentity{
		Component:   component,
		Version:     "1.0.0-rc.1",
		Commit:      "deadbeef",
		Tree:        "cafef00d",
		BuildClass:  "release",
		GoToolchain: got.GoToolchain, // runtime-derived; asserted separately below
	}
	want.OS, want.Arch = got.OS, got.Arch
	if got != want {
		t.Errorf("identity = %+v, want %+v", got, want)
	}
	if got.Component != "um-monitor-service" {
		t.Errorf("component = %q, want um-monitor-service", got.Component)
	}
	if got.GoToolchain == "" || !strings.HasPrefix(got.GoToolchain, "go") {
		t.Errorf("go_toolchain = %q, want a go version string", got.GoToolchain)
	}
	if got.OS == "" || got.Arch == "" {
		t.Errorf("os/arch = %q/%q, want both populated", got.OS, got.Arch)
	}
}

// The installer asks this on an unconfigured host. If `--version` ever started to require
// configuration, this test is the one that notices.
func TestVersionNeedsNoConfiguration(t *testing.T) {
	withStamps(t, "1.0.0-rc.1", "deadbeef", "cafef00d", "release")
	// A data dir that does not exist, a secret file that does not exist, and a port that
	// is not this test's business: none of it may be required to answer.
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	stdout, stderr, code := captureRun(t,
		"--version",
		"--data-dir", missing,
		"--secret-file", filepath.Join(missing, "secret"),
	)
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr)
	}
	if !strings.Contains(stdout, `"component":"um-monitor-service"`) {
		t.Fatalf("stdout = %q, want the component identity", stdout)
	}
	// Answering must not create the data directory as a side effect.
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("data dir %s exists after --version; a version query must not create state", missing)
	}
}

// A release artifact that cannot name its own source is refused rather than printing a
// half-identity an installer might accept.
func TestReleaseWithoutStampsIsRefused(t *testing.T) {
	cases := []struct {
		name                  string
		version, commit, tree string
		wantMention           string
	}{
		{"no commit", "1.0.0-rc.1", "", "cafef00d", "source_commit"},
		{"no tree", "1.0.0-rc.1", "deadbeef", "", "source_tree"},
		{"dev version", "dev", "deadbeef", "cafef00d", "version"},
		{"empty version", "", "deadbeef", "cafef00d", "version"},
		{"nothing stamped", "dev", "", "", "source_commit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withStamps(t, tc.version, tc.commit, tc.tree, "release")
			stdout, stderr, code := captureRun(t, "--version")
			if code != exitRefused {
				t.Fatalf("exit = %d, want %d (refused)", code, exitRefused)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty: a refusal must not print a parseable identity", stdout)
			}
			if !strings.Contains(stderr, tc.wantMention) {
				t.Errorf("stderr = %q, want it to name %q", stderr, tc.wantMention)
			}
		})
	}
}

// A dev build is honest about being one: it answers, and says build_class=dev.
func TestDevBuildAnswersAndDeclaresItself(t *testing.T) {
	withStamps(t, "dev", "", "", "dev")
	stdout, stderr, code := captureRun(t, "--version")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr)
	}
	var got buildIdentity
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if got.BuildClass != "dev" {
		t.Errorf("build_class = %q, want dev", got.BuildClass)
	}
	// Unstamped commit/tree stay empty rather than becoming a placeholder a consumer
	// could compare against a manifest value.
	if got.Commit != "" || got.Tree != "" {
		t.Errorf("commit/tree = %q/%q, want empty for an unstamped dev build", got.Commit, got.Tree)
	}
}

// The substitution this component must not make: an operator-supplied --monitor-version
// must never appear as the build identity.
func TestMonitorVersionIsNotBuildIdentity(t *testing.T) {
	withStamps(t, "1.0.0-rc.1", "deadbeef", "cafef00d", "release")
	stdout, _, code := captureRun(t, "--version", "--monitor-version", "9.9.9")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	var got buildIdentity
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if got.Version != "1.0.0-rc.1" {
		t.Errorf("version = %q, want the stamped 1.0.0-rc.1", got.Version)
	}
	if strings.Contains(stdout, "9.9.9") {
		t.Errorf("stdout = %q, want no trace of --monitor-version 9.9.9", stdout)
	}
}

// The identity must not vary with the flags that configure a deployment: two invocations
// that differ only in deployment flags describe the same bytes.
func TestIdentityIsIndependentOfDeploymentFlags(t *testing.T) {
	withStamps(t, "1.0.0-rc.1", "deadbeef", "cafef00d", "release")
	first, _, _ := captureRun(t, "--version")
	second, _, _ := captureRun(t, "--version",
		"--port", "45999", "--listen", "127.0.0.1", "--poll", "9")
	if first != second {
		t.Errorf("identity changed with deployment flags:\n%s\n%s", first, second)
	}
}

// A malformed sibling argument must not stop the version answer: an operator debugging an
// install should not have to fix their command line to learn which binary they have.
func TestVersionAnswersDespiteAMalformedSiblingArgument(t *testing.T) {
	withStamps(t, "1.0.0-rc.1", "deadbeef", "cafef00d", "release")
	stdout, _, code := captureRun(t, "--version", "--no-such-flag")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	if !strings.Contains(stdout, `"source_commit":"deadbeef"`) {
		t.Fatalf("stdout = %q, want the identity", stdout)
	}
}
