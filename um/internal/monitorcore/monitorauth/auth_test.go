package monitorauth

// Compatibility tests against the REAL Python AuthStore.
//
// A hash format is only worth having if the other runtime can read it. So these tests
// run web/auth.py's own hash_secret / verify_secret in a subprocess rather than
// restating their behaviour, and the two directions are checked separately:
//
//	Python wrote -> this package verifies (upgrade: the deployment's auth.json)
//	this package wrote -> Python verifies (rollback: the Python monitor restarts)

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const pythonHashScript = `import json, sys
mode, path, secret = sys.argv[1:4]
sys.path.insert(0, sys.argv[4])
from web.auth import hash_secret, verify_secret
if mode == "write":
    payload = {"version": 1, "password": hash_secret(secret)}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("OK")
else:
    with open(path, encoding="utf-8") as handle:
        payload = json.load(handle)
    print("OK" if verify_secret(secret, payload["password"]) else "REJECTED")
`

func pythonInterpreter(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"python3", "python"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skip("no python interpreter on PATH: the auth.json compatibility pair cannot run here")
	return ""
}

// runPythonHash runs the oracle's hashing helper.
func runPythonHash(t *testing.T, python, mode, path, secret string) string {
	t.Helper()
	monitorDir, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "monitor-v2"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, "-c", pythonHashScript, mode, path, secret, monitorDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python oracle %s: %v\n%s", mode, err, output)
	}
	return strings.TrimSpace(string(output))
}

// TestPythonHashIsAccepted pins the upgrade direction: a credential file the
// production monitor wrote must verify here without re-running setup.
func TestPythonHashIsAccepted(t *testing.T) {
	python := pythonInterpreter(t)
	dir := t.TempDir()
	secret := "correct horse battery staple"

	if verdict := runPythonHash(t, python, "write", Path(dir), secret); verdict != "OK" {
		t.Fatalf("python write = %q", verdict)
	}
	store, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !store.PasswordConfigured() {
		t.Fatal("a password record written by python was not loaded")
	}
	if !store.VerifyPassword(secret) {
		t.Fatal("python's hash did not verify")
	}
	if store.VerifyPassword(secret + "!") {
		t.Fatal("a wrong password verified")
	}
}

// TestGoHashIsAcceptedByPython pins the rollback direction: the file written here must
// be verifiable by the Python monitor, including the JSON layout.
func TestGoHashIsAcceptedByPython(t *testing.T) {
	python := pythonInterpreter(t)
	dir := t.TempDir()
	secret := "rollback remains possible"

	store, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword(secret); err != nil {
		t.Fatal(err)
	}
	if verdict := runPythonHash(t, python, "verify", Path(dir), secret); verdict != "OK" {
		t.Fatalf("python verdict = %q", verdict)
	}
	if verdict := runPythonHash(t, python, "verify", Path(dir), "not the password"); verdict != "REJECTED" {
		t.Fatalf("python accepted a wrong password: %q", verdict)
	}
}

// TestDocumentLayoutMatchesTheOracle pins the two properties a reader can depend on:
// the file is a JSON object with a numeric version, and every credential record is a
// scrypt record whose parameters travel WITH the hash.
func TestDocumentLayoutMatchesTheOracle(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword("eight characters"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(Path(dir))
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
	password, ok := document["password"].(map[string]any)
	if !ok {
		t.Fatalf("password is not an object: %T", document["password"])
	}
	for _, key := range []string{"algorithm", "n", "r", "p", "salt", "hash"} {
		if _, present := password[key]; !present {
			t.Fatalf("password record is missing %q", key)
		}
	}
	if password["algorithm"] != "scrypt" {
		t.Fatalf("algorithm = %v", password["algorithm"])
	}
	if password["n"] != float64(ScryptN) || password["r"] != float64(ScryptR) ||
		password["p"] != float64(ScryptP) {
		t.Fatalf("parameters = %v/%v/%v", password["n"], password["r"], password["p"])
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatal("document does not end with a newline")
	}
}

// TestUnknownShapesLoadAsUnconfigured pins the fail-closed read. A corrupt or
// non-object document must not be reported as "a password is configured", because
// that would make login answer 401 for every candidate instead of the honest 503.
func TestUnknownShapesLoadAsUnconfigured(t *testing.T) {
	cases := map[string]string{
		"null":           "null",
		"array":          "[]",
		"string":         `"nope"`,
		"no-algorithm":   `{"password": {"hash": "AAAA"}}`,
		"no-hash":        `{"password": {"algorithm": "scrypt"}}`,
		"truncated":      `{"password":`,
		"plain-password": `{"password": "hunter2"}`,
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(Path(dir), []byte(document), 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := Open(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if store.PasswordConfigured() {
				t.Fatal("an unusable document was reported as configured")
			}
			if store.VerifyPassword("anything") {
				t.Fatal("an unusable document verified a password")
			}
		})
	}
}

// TestFailedWriteLeavesTheOldCredential pins the atomicity contract: when the write
// fails, the in-memory hash must not advance to the value the disk never received.
func TestFailedWriteLeavesTheOldCredential(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword("first password"); err != nil {
		t.Fatal(err)
	}
	// Make the data directory a file: every subsequent write must fail.
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.dir = blocked
	if err := store.SetPassword("second password"); err == nil {
		t.Fatal("a write into a non-directory succeeded")
	}
	if !store.VerifyPassword("first password") {
		t.Fatal("the previous password stopped verifying after a failed write")
	}
	if store.VerifyPassword("second password") {
		t.Fatal("a password the disk never received was published in memory")
	}
}

// TestPasswordChangeDropsEverySession pins the authentication-root rule: a password
// change must not leave the caller (or anyone) a live session.
func TestPasswordChangeDropsEverySession(t *testing.T) {
	store, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword("initial password"); err != nil {
		t.Fatal(err)
	}
	token, err := store.Login("initial password")
	if err != nil {
		t.Fatal(err)
	}
	if store.Sessions.Resolve(token) == nil {
		t.Fatal("the login session does not resolve")
	}
	if err := store.SetPassword("replacement password"); err != nil {
		t.Fatal(err)
	}
	if store.Sessions.Resolve(token) != nil {
		t.Fatal("a session survived a password change")
	}
	if _, err := store.Login("initial password"); err != ErrInvalidCredentials {
		t.Fatalf("old password still logs in: %v", err)
	}
}

// TestSetPasswordValidatesLength pins the oracle's only password rule, counted in
// characters rather than bytes.
func TestSetPasswordValidatesLength(t *testing.T) {
	store, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword("1234567"); err == nil {
		t.Fatal("a 7-character password was accepted")
	}
	// Seven CJK characters are seven code points and seventeen bytes.
	if err := store.SetPassword("七个汉字的密码"); err == nil {
		t.Fatal("a 7-code-point password was accepted because its byte length passed")
	}
	if err := store.SetPassword("12345678"); err != nil {
		t.Fatalf("an 8-character password was refused: %v", err)
	}
}
