//go:build linux || windows || darwin

package main_test

// E7 privacy audit — operational surfaces.
//
// The wire-payload privacy scan (internal/contract) and the System/backup
// manifests already have their own assertions. What was NOT covered is the surface
// an operator actually reads when something goes wrong: the Center's own startup
// and error output. A credential echoed in a failed-start message is a real leak —
// it lands in systemd journal, log shippers and support tickets.
//
// This audit runs the REAL um-center binary with deliberately invalid
// secret-bearing configuration and asserts the secret never appears in the output.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
)

// sentinel is a distinctive value that can only come from our configuration.
const sentinel = "UM-E-PRIVACY-SENTINEL-9f2a1b3c4d5e"

func buildCenter(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "um-center")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build um-center: %v\n%s", err, out)
	}
	return bin
}

// runCenter executes the binary and returns its combined output.
func runCenter(t *testing.T, bin string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	// E2: the Center refuses to start without a disk-pressure measurement. Every case here is
	// about what the binary PRINTS, so give it a real temporary volume rather than the
	// unprotected escape hatch — a test that opts out of the gate would not notice if the gate
	// broke startup entirely.
	cmd.Env = append(append(os.Environ(), env...), "UM_CENTER_DISK_PATHS="+t.TempDir())
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// TestCenterOutputNeverEchoesDSNPassword proves a password embedded in the
// database DSN is not printed, even when the connection FAILS (the path where a
// driver error would most plausibly quote the connection string).
func TestCenterOutputNeverEchoesDSNPassword(t *testing.T) {
	bin := buildCenter(t)
	contracts := filepath.Join("..", "..", "..", "docs", "um", "contracts", "v1")
	out := runCenter(t, bin, []string{
		// Port 1 is closed, so the connect attempt fails deterministically.
		"UM_CENTER_DB=postgres://um_audit:" + sentinel + "@127.0.0.1:1/um_audit?sslmode=disable",
		"UM_CENTER_CONTRACTS=" + contracts,
		"UM_CENTER_LEDGER=" + filepath.Join(t.TempDir(), "private", "security-ledger.jsonl"),
		"UM_CENTER_INGEST_ADDR=127.0.0.1:0",
		"UM_CENTER_ADMIN_ADDR=127.0.0.1:0",
	})
	if strings.Contains(out, sentinel) {
		t.Fatalf("Center output echoed the DSN password:\n%s", out)
	}
	// The failure must still be reported, not silently swallowed.
	if strings.TrimSpace(out) == "" {
		t.Fatal("Center produced no diagnostic output at all for a failing DSN")
	}
	t.Logf("failing-DSN output carried no credential (%d bytes of diagnostics)", len(out))
}

// TestCenterOutputNeverEchoesLedgerSecret proves a ledger path is not treated as
// a place to dump credentials, and that a broken ledger fails loudly.
func TestCenterOutputNeverEchoesLedgerSecret(t *testing.T) {
	bin := buildCenter(t)
	contracts := filepath.Join("..", "..", "..", "docs", "um", "contracts", "v1")
	dir := t.TempDir()
	// A ledger file whose content is a sentinel "secret": a corrupt chain must be
	// reported WITHOUT quoting the record contents.
	privateDir := filepath.Join(dir, "private")
	if err := fileguard.EnsurePrivateDir(privateDir); err != nil {
		t.Fatalf("prepare private dir: %v", err)
	}
	ledgerPath := filepath.Join(privateDir, "security-ledger.jsonl")
	if err := os.WriteFile(ledgerPath, []byte(`{"seq":1,"at":1,"actor":"x","action":"node_revoked","target":"`+sentinel+`","result":"ok","detail_sha":"`+strings.Repeat("a", 64)+`","prev_hash":"`+strings.Repeat("0", 64)+`","record_hash":"`+strings.Repeat("b", 64)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A REACHABLE database is required so the ledger is actually loaded and its
	// corrupt record is what fails. With an unreachable DSN the store fails first and
	// this case would be vacuous (the review's P2-11).
	dbPath := filepath.Join(dir, "private", "center.db")
	out := runCenter(t, bin, []string{
		"UM_CENTER_ALLOW_SQLITE_RUNTIME=1",
		"UM_CENTER_DB=" + dbPath,
		"UM_CENTER_CONTRACTS=" + contracts,
		"UM_CENTER_LEDGER=" + ledgerPath,
		"UM_CENTER_INGEST_ADDR=127.0.0.1:0",
		"UM_CENTER_ADMIN_ADDR=127.0.0.1:0",
	})
	if strings.Contains(out, sentinel) {
		t.Fatalf("Center output quoted ledger record content:\n%s", out)
	}
	// The failure must be about the LEDGER, proving the loader actually ran.
	if !strings.Contains(strings.ToLower(out), "ledger") {
		t.Fatalf("the run did not reach the ledger loader:\n%s", out)
	}
}

// TestCenterOutputNeverEchoesAdminToken proves an admin bearer token is not
// printed by a startup failure.
func TestCenterOutputNeverEchoesAdminToken(t *testing.T) {
	bin := buildCenter(t)
	contracts := filepath.Join("..", "..", "..", "docs", "um", "contracts", "v1")
	dir := t.TempDir()
	authPath := filepath.Join(dir, "admin-auth.json")
	// Deliberately malformed so the loader fails; the point is that its CONTENT is
	// never echoed.
	if err := os.WriteFile(authPath, []byte(`{"principals":[{"id":"`+sentinel+`"`), 0o600); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(dir, "private")
	if err := fileguard.EnsurePrivateDir(privateDir); err != nil {
		t.Fatalf("prepare private dir: %v", err)
	}
	ledgerPath := filepath.Join(privateDir, "security-ledger.jsonl")
	if err := os.WriteFile(ledgerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Reachable database so the admin-auth loader is the thing that runs and fails.
	out := runCenter(t, bin, []string{
		"UM_CENTER_ALLOW_SQLITE_RUNTIME=1",
		"UM_CENTER_DB=" + filepath.Join(dir, "private", "center.db"),
		"UM_CENTER_CONTRACTS=" + contracts,
		"UM_CENTER_LEDGER=" + ledgerPath,
		"UM_CENTER_INGEST_ADDR=127.0.0.1:0",
		"UM_CENTER_ADMIN_ADDR=127.0.0.1:0",
	}, "-admin-auth-file", authPath)
	if strings.Contains(out, sentinel) {
		t.Fatalf("Center output echoed admin-auth content:\n%s", out)
	}
	// And the failure must be attributable to the auth file.
	if !strings.Contains(strings.ToLower(out), "auth") {
		t.Fatalf("the run did not reach the admin-auth loader:\n%s", out)
	}
}
