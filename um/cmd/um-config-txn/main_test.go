package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
)

// The fixtures below are structurally complete on purpose: the audit is the real one, so
// a fixture that skipped a field would fail every test for the wrong reason.
const liveConfig = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"}
    ]}
  ]
}
`

// inconsistentConfig has the two inbounds disagreeing about the client set, which is the
// refusal an operator actually hits.
const inconsistentConfig = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": []}
  ]
}
`

// The sentinel pair is the credential used to check that nothing leaks it. Both halves are
// distinctive strings so a grep over any surface is unambiguous.
const (
	sentinelUUID     = "5e17e17e-0000-4000-8000-000000000001"
	sentinelPassword = "SENTINEL-PASSWORD-8ab2-DO-NOT-LEAK"
)

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "um-config-txn-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "creating a build directory: %v\n", err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "um-config-txn")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", binPath, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "building the command under test: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// run executes the built binary and reports its streams and exit code.
//
// credential, when non-empty, is delivered on descriptor 0 (stdin) and the caller asks for
// --cred-fd 0. That keeps the transport testable on every platform: os/exec supports
// Stdin everywhere, while inheriting an ARBITRARY descriptor needs ExtraFiles, which is
// Unix-only. inheritCredentialFD covers the arbitrary-descriptor case on Unix.
func run(t *testing.T, credential string, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if env != nil {
		cmd.Env = env
	}
	if credential != "" {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		if _, err := pw.WriteString(credential); err != nil {
			t.Fatalf("writing the credential to the pipe: %v", err)
		}
		pw.Close()
		cmd.Stdin = pr
		defer pr.Close()
	}
	err := cmd.Run()
	code = 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatalf("running %v: %v", args, err)
		}
	}
	return out.String(), errBuf.String(), code
}

// credentialJSON renders the planned credential object the Shell would pipe in.
func credentialJSON(uuid, password string) string {
	return fmt.Sprintf(`{"uuid":%q,"password":%q}`, uuid, password)
}

// writeFile writes a fixture and returns its path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// --- add -------------------------------------------------------------------

func TestAddWritesAProtectedCandidateAndLeaksNoCredential(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)
	cand := filepath.Join(dir, "config.json.candidate")

	cred := credentialJSON(sentinelUUID, sentinelPassword)
	stdout, stderr, code := run(t, cred,
		os.Environ(),
		"add", "--config", live, "--name", "alice", "--out", cand, "--cred-fd", "0")
	if code != exitOK {
		t.Fatalf("add exited %d, want 0; stderr:\n%s", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("add wrote to stdout even though --out was given: %q", stdout)
	}
	// THE SENTINEL CHECK: the credential must not appear on either stream. stdout is the
	// document and stderr is diagnostics; a credential in either one is a leak.
	for _, stream := range []string{stdout, stderr} {
		if strings.Contains(stream, sentinelPassword) || strings.Contains(stream, sentinelUUID) {
			t.Fatalf("the credential leaked into the process output:\n%s", stream)
		}
	}

	body, err := os.ReadFile(cand)
	if err != nil {
		t.Fatalf("reading the candidate: %v", err)
	}
	// Asserted SEMANTICALLY, not by counting substrings: the candidate must parse, and the
	// new client must be present in BOTH inbounds. A candidate that added it to one only
	// is exactly what the consistency audit refuses, and a pretty-printed file would make
	// a substring count lie about it.
	doc, err := configengine.Parse(body)
	if err != nil {
		t.Fatalf("the candidate is not parseable: %v", err)
	}
	for _, tag := range []string{"vless-in", "hy2-in"} {
		names := configengine.ClientNames(doc, tag)
		if !contains(names, "alice") {
			t.Fatalf("%s does not carry the new client; it has %v", tag, names)
		}
		if !contains(names, "legacy") {
			t.Fatalf("%s lost the existing client; it has %v", tag, names)
		}
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cand)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("candidate mode is %#o, want 0600: it carries every client's credential", fi.Mode().Perm())
		}
	}
	// No temp file may survive the rename.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("a temp file was left behind: %s", e.Name())
		}
	}
}

// TestAddInheritsAnArbitraryDescriptor is the transport the Shell actually uses: a
// descriptor that is neither stdin nor stdout. os/exec can only inherit one through
// ExtraFiles, which does not exist on Windows.
func TestAddInheritsAnArbitraryDescriptor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os/exec ExtraFiles (inheriting an arbitrary descriptor) is Unix-only")
	}
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)
	cand := filepath.Join(dir, "config.json.candidate")

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	if _, err := pw.WriteString(credentialJSON(sentinelUUID, sentinelPassword)); err != nil {
		t.Fatalf("write: %v", err)
	}
	pw.Close()

	cmd := exec.Command(binPath, "add", "--config", live, "--name", "alice",
		"--out", cand, "--cred-fd", "3")
	cmd.ExtraFiles = []*os.File{pr} // ExtraFiles[0] is descriptor 3 in the child
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	pr.Close()
	if runErr != nil {
		t.Fatalf("add on descriptor 3: %v; stderr:\n%s", runErr, stderr.String())
	}
	if _, err := os.Stat(cand); err != nil {
		t.Fatalf("no candidate was produced: %v", err)
	}
}

// TestAddRefusalEmitsNothing: the dangerous failure is not "the add failed", it is "the
// add failed and still left something that looked like a candidate".
func TestAddRefusalEmitsNothing(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := run(t, credentialJSON(sentinelUUID, sentinelPassword),
		os.Environ(),
		"add", "--config", live, "--name", "legacy", "--cred-fd", "0")
	if code != exitRefused {
		t.Fatalf("adding an existing name exited %d, want %d; stderr:\n%s", code, exitRefused, stderr)
	}
	if stdout != "" {
		t.Fatalf("a refused add wrote %d bytes to stdout: %q", len(stdout), stdout)
	}
	after, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the live config changed during a refused add")
	}
}

func TestAddRefusesAnInconsistentLiveConfig(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", inconsistentConfig)
	stdout, stderr, code := run(t, credentialJSON(sentinelUUID, sentinelPassword),
		os.Environ(),
		"add", "--config", live, "--name", "alice", "--cred-fd", "0")
	if code != exitRefused {
		t.Fatalf("exited %d, want %d; stderr:\n%s", code, exitRefused, stderr)
	}
	if stdout != "" {
		t.Fatalf("a refused add wrote to stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "name_sets_differ") {
		t.Fatalf("the refusal does not name the problem:\n%s", stderr)
	}
}

// TestAddRefusesSecretsInTheEnvironment: "we do not read it" and "we refuse to run when
// it is there" are different promises, and only the second one is testable.
func TestAddRefusesSecretsInTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)

	env := append(os.Environ(), "CM_PLAN_PASSWORD="+sentinelPassword)
	stdout, stderr, code := run(t, credentialJSON(sentinelUUID, sentinelPassword),
		env,
		"add", "--config", live, "--name", "alice", "--cred-fd", "0")
	if code == exitOK {
		t.Fatal("the add ran with a credential in the environment")
	}
	if stdout != "" {
		t.Fatalf("a refused add wrote to stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "CM_PLAN_PASSWORD") {
		t.Fatalf("the refusal does not name the variable:\n%s", stderr)
	}
	// Naming the variable is useful; quoting its value is a second leak.
	if strings.Contains(stderr, sentinelPassword) {
		t.Fatalf("the refusal quoted the secret:\n%s", stderr)
	}
}

// TestAddRejectsACredentialFlag: there is no flag that takes a secret, so the attempt is
// a usage error rather than a silently-ignored argument.
func TestAddRejectsACredentialFlag(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)
	stdout, _, code := run(t, "",
		os.Environ(),
		"add", "--config", live, "--name", "alice", "--password", sentinelPassword)
	if code != exitUsage {
		t.Fatalf("exited %d, want %d", code, exitUsage)
	}
	if stdout != "" {
		t.Fatalf("a usage error wrote to stdout: %q", stdout)
	}
}

// --- audit -----------------------------------------------------------------

func TestAuditExitCodes(t *testing.T) {
	dir := t.TempDir()

	good := writeFile(t, dir, "good.json", `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"}
    ]}
  ]
}
`)
	bad := writeFile(t, dir, "bad.json", inconsistentConfig)

	if _, stderr, code := run(t, "", os.Environ(), "audit", good); code != exitOK {
		t.Fatalf("a committable candidate exited %d, want 0; stderr:\n%s", code, stderr)
	}
	stdout, _, code := run(t, "", os.Environ(), "audit", bad)
	if code != exitRefused {
		t.Fatalf("an inconsistent candidate exited %d, want %d", code, exitRefused)
	}
	if stdout != "" {
		t.Fatalf("a refusal wrote to stdout: %q", stdout)
	}
	// A missing file is a FAILURE, not a refusal: there is nothing to have an opinion
	// about, and reporting it as "not committable" would blame the document.
	if _, _, code := run(t, "", os.Environ(), "audit", filepath.Join(dir, "absent.json")); code != exitFailure {
		t.Fatalf("a missing candidate exited %d, want %d", code, exitFailure)
	}
}

// TestVerifyReportsUnverified pins exit 4, which is the code that stops a caller from
// reporting "nothing changed" when the bytes in fact moved. `verify` is the cheapest way
// to reach it, but the contract it encodes belongs to `replace`.
func TestVerifyReportsUnverified(t *testing.T) {
	dir := t.TempDir()
	bad := writeFile(t, dir, "bad.json", inconsistentConfig)

	stdout, stderr, code := run(t, "", os.Environ(), "verify", bad)
	if code != exitUnverified {
		t.Fatalf("verify exited %d, want %d; stderr:\n%s", code, exitUnverified, stderr)
	}
	if stdout != "" {
		t.Fatalf("a failed verify wrote to stdout: %q", stdout)
	}

	// THE case that matters: `replace` must NOT report 4 when it never renamed
	// anything. The Shell branches on 4 by rolling back, and a rollback triggered by a
	// missing candidate would restore a backup over a live config that never changed.
	live := writeFile(t, dir, "config.json", liveConfig)
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code = run(t, "", os.Environ(), "replace", filepath.Join(dir, "absent.json"), live)
	if code != exitFailure {
		t.Fatalf("replace with a missing candidate exited %d, want %d; stderr:\n%s", code, exitFailure, stderr)
	}
	after, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a replace that never ran still changed the live config")
	}
}

// --- digests ---------------------------------------------------------------

func TestDigestMatchesTheShellConcatenation(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)

	stdout, stderr, code := run(t, "", os.Environ(), "digest", "--config", live, "--name", "legacy")
	if code != exitOK {
		t.Fatalf("digest exited %d; stderr:\n%s", code, stderr)
	}
	// cm_cred_digest_of is sha256(uuid + "\n" + password), lowercase hex. Recomputed
	// here independently so the test fails if either side changes the concatenation.
	sum := sha256.Sum256([]byte("11111111-1111-1111-1111-111111111111\noldpass"))
	want := hex.EncodeToString(sum[:])
	if strings.TrimSpace(stdout) != want {
		t.Fatalf("digest is %q, want %q", strings.TrimSpace(stdout), want)
	}
}

func TestPlannedDigestAgreesWithTheStoredDigest(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, dir, "config.json", liveConfig)

	stored, _, code := run(t, "", os.Environ(), "digest", "--config", live, "--name", "legacy")
	if code != exitOK {
		t.Fatalf("digest exited %d", code)
	}
	planned, stderr, code := run(t,
		credentialJSON("11111111-1111-1111-1111-111111111111", "oldpass"),
		os.Environ(), "planned-digest", "--cred-fd", "0")
	if code != exitOK {
		t.Fatalf("planned-digest exited %d; stderr:\n%s", code, stderr)
	}
	if stored != planned {
		t.Fatalf("the same credential hashed differently: stored %q planned %q", stored, planned)
	}
}

// --- credential shapes -----------------------------------------------------

func TestParseCredentialRejectsEveryShapeTheJqCheckRejects(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"empty input", ""},
		{"not json", "uuid=abc"},
		{"array", `["a","b"]`},
		{"string", `"abc"`},
		{"uuid absent", `{"password":"p"}`},
		{"password absent", `{"uuid":"u"}`},
		{"uuid null", `{"uuid":null,"password":"p"}`},
		{"uuid empty", `{"uuid":"","password":"p"}`},
		{"password empty", `{"uuid":"u","password":""}`},
		{"uuid numeric", `{"uuid":5,"password":"p"}`},
		{"password boolean", `{"uuid":"u","password":true}`},
		{"uuid object", `{"uuid":{"a":1},"password":"p"}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCredential([]byte(tc.in)); err == nil {
				t.Fatalf("accepted %s", tc.in)
			}
		})
	}
	// The accepting side, so the table above cannot pass by rejecting everything.
	cred, err := parseCredential([]byte(`{"uuid":"u","password":"p","extra":"ignored"}`))
	if err != nil {
		t.Fatalf("rejected a valid credential with an extra field: %v", err)
	}
	if cred.UUID != "u" || cred.Password != "p" {
		t.Fatalf("parsed %q/%q", cred.UUID, cred.Password)
	}
}

// TestCredentialErrorsQuoteNoBytes: a malformed credential is still a credential.
func TestCredentialErrorsQuoteNoBytes(t *testing.T) {
	bad := fmt.Sprintf(`{"uuid":%q,"password":12345}`, sentinelPassword)
	_, err := parseCredential([]byte(bad))
	if err == nil {
		t.Fatal("accepted a numeric password")
	}
	if strings.Contains(err.Error(), sentinelPassword) {
		t.Fatalf("the error quoted the secret: %v", err)
	}
}

func TestParseMode(t *testing.T) {
	for _, ok := range []string{"0600", "600", "0644", "644", "0755", "755"} {
		if _, err := parseMode(ok); err != nil {
			t.Fatalf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0666", "0777", "rw-r--r--"} {
		if _, err := parseMode(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
