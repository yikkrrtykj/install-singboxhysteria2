//go:build linux || windows || darwin

package main_test

// CAPSTONE E3 integration rehearsal (UM-E).
//
// The unit tests each prove one link of the restore-protection chain. This rehearsal
// proves the WHOLE chain against a REAL PostgreSQL Center, in the exact scenario the
// contract is written about:
//
//	1. a Center serves and records a security fact (node revoked) into the
//	   independent ledger, fsynced before the DB commit;
//	2. an operator restores the database from an EARLIER point — the revocation is
//	   gone from the database, but the ledger (which lives outside) still has it;
//	3. the Center is started again with the real ledger and the restore marker;
//	4. the gate must REFUSE to serve, because the restored database does not reflect
//	   a revocation the authority still proves.
//
// This is the case that a database-only design cannot detect at all, and it is the
// reason the ledger is external.
//
// Requires a live PostgreSQL: UM_E_CAPSTONE=1 plus UM_TEST_POSTGRES_DSN pointing at a
// database the test may truncate, and UM_PG_BIN_DIR for psql.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestCapstoneRestoreQuarantineAgainstRealPostgres(t *testing.T) {
	if os.Getenv("UM_E_CAPSTONE") != "1" {
		t.Skip("UM_E_CAPSTONE not set: capstone rehearsal NOT-RUN")
	}
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set: capstone rehearsal NOT-RUN")
	}
	ctx := context.Background()

	// One private directory holds the ledger (outside the database) and the marker.
	dir := t.TempDir()
	private := filepath.Join(dir, "private")
	if err := fileguard.EnsurePrivateDir(private); err != nil {
		t.Fatalf("prepare private dir: %v", err)
	}
	ledgerPath := filepath.Join(private, "security-ledger.jsonl")

	// Signing key pair: the private half signs, the public half verifies.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(private, "checkpoint.key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}

	// ---- step 1: a Center-like mutation records the fact -----------------
	inter := store.OpenPostgresForTestDSN(t, dsn)
	now := int64(1_900_000_000)
	eventID := "ca000000-1111-4111-8111-000000000001"
	nodeID := "ca000000-2222-4222-8222-000000000002"
	if _, err := inter.CreateEvent(ctx, eventID, "Capstone", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := inter.CreateNode(ctx, store.Node{NodeID: nodeID, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	realLedger, err := ledger.Open(ledgerPath)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	inter.SetLedgerAppender(realLedger)
	if err := inter.RevokeNode(ctx, nodeID, now+1); err != nil {
		t.Fatalf("revoke node (this must also record the fact): %v", err)
	}
	seq, _ := realLedger.Head()
	if seq == 0 {
		t.Fatal("the revocation did not reach the independent ledger")
	}
	// Publish the checkpoint exactly as the Center does.
	cp, err := realLedger.SignCheckpoint(now+2, "um-center", priv)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	checkpointPath := ledgerPath + ".checkpoint.json"
	if err := ledger.WriteCheckpoint(checkpointPath, cp); err != nil {
		t.Fatalf("publish checkpoint: %v", err)
	}
	t.Logf("step 1: ledger seq=%d, node %s revoked in the database", seq, nodeID)
	_ = inter.Close()

	// ---- step 2: an operator restores an EARLIER database -----------------
	// Rewind the database by undoing the revocation (this is exactly what a restore
	// from a pre-revocation backup produces: the node is active again).
	rewound := store.OpenPostgresForTestDSN(t, dsn)
	// `nodes` has no revoked_at column: revocation is expressed by `state`.
	if _, err := rewound.DBForTest().ExecContext(ctx,
		`UPDATE nodes SET state = 'active' WHERE node_id = `+placeholder(1),
		nodeID); err != nil {
		t.Fatalf("simulate restore: %v", err)
	}
	_ = rewound.Close()
	t.Log("step 2: database restored to the pre-revocation state (node ACTIVE again)")

	// ---- step 3: start the real Center with the real ledger ---------------
	if err := os.WriteFile(ledgerPath+".restore-pending", []byte("restore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := buildCenterBinary(t)
	out, served := runCenterProcess(t, bin, map[string]string{
		"UM_CENTER_DB":                    dsn,
		"UM_CENTER_CONTRACTS":             contractsAbs(t),
		"UM_CENTER_LEDGER":                ledgerPath,
		"UM_CENTER_LEDGER_CHECKPOINT_KEY": hex.EncodeToString(pub),
		"UM_CENTER_CHECKPOINT_KEY_FILE":   keyFile,
		"UM_CENTER_INGEST_ADDR":           "127.0.0.1:0",
		"UM_CENTER_ADMIN_ADDR":            "127.0.0.1:0",
		"UM_CENTER_REQUIRE_QUARANTINE":    "1",
		// E2: a real measurement path, so the Center's startup disk gate is satisfied the same
		// way a deployment satisfies it.
		"UM_CENTER_DISK_PATHS": t.TempDir(),
	})

	// ---- step 4: the gate must refuse, FOR THE RIGHT REASON ---------------
	//
	// A bare "it refused" assertion is not enough. The Center refuses for several
	// distinct reasons (missing checkpoint, unverifiable checkpoint, quarantine not
	// released, ...), so a test that only matches the refusal sentence would still PASS
	// if checkpoint signing, key loading or ledger reconciliation were completely
	// broken. The decisive claim is the REASON CODE: the database is rewound while the
	// external ledger still proves a revocation, and only that combination produces
	// pending_security_replay.
	if served {
		t.Fatalf("the Center SERVED after a database restore that lost a revocation:\n%s", out)
	}
	if !strings.Contains(out, "restore quarantine is not released") {
		t.Fatalf("the refusal did not come from the quarantine gate:\n%s", out)
	}
	if !strings.Contains(out, "reasons=pending_security_replay") {
		t.Fatalf("the Center refused, but NOT for pending_security_replay — so this run "+
			"does not prove the restored-database-vs-ledger mismatch was detected. "+
			"A broken checkpoint or an unresolvable ledger would also refuse. Output:\n%s", out)
	}
	// The checkpoint must have VERIFIED; otherwise the reason above could be an artefact
	// of an unverifiable checkpoint rather than a genuine replay gap.
	if !strings.Contains(out, "reconcile the restored database with the independent security ledger") {
		t.Fatalf("the refusal did not carry the reconciliation guidance that accompanies "+
			"a detected replay gap:\n%s", out)
	}
	t.Logf("step 3/4: gate refused with reasons=pending_security_replay -> %s", lastOutputLine(out))
}

// placeholder renders the engine positional placeholder (PostgreSQL here).
func placeholder(int) string { return "$1" }

func lastOutputLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// buildCenterBinary compiles cmd/um-center into a temp dir.
func buildCenterBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "um-center")
	if strings.EqualFold(os.Getenv("OS"), "Windows_NT") {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build um-center: %v\n%s", err, out)
	}
	return bin
}

func contractsAbs(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "docs", "um", "contracts", "v1"))
	if err != nil {
		t.Fatalf("contracts path: %v", err)
	}
	return path
}

// runCenterProcess runs the binary and reports whether it kept serving.
func runCenterProcess(t *testing.T, bin string, env map[string]string) (string, bool) {
	t.Helper()
	out, ok := runCenterWithEnv(t, bin, env)
	return out, ok
}
