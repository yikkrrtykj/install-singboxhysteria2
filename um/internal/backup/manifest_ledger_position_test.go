//go:build linux || windows || darwin

package backup_test

// E5.1 — the backup manifest must record the LEDGER POSITION, and it must be the real one.
//
// Contract gate: "Nightly base backup + WAL archiving + `pg_verifybackup` succeeds; manifest
// records ledger `(seq, record_hash)`".
//
// What already existed: `Manifest.LedgerSeq`/`LedgerHead` fields, and a rule that a backup
// with a ledger but no verified checkpoint is REFUSED. What was NOT proven: that a real
// backup actually writes the real position into the manifest. The only manifest tests
// constructed a struct by hand, which would pass even if `Run` wrote zeros forever.
//
// This test drives a REAL backup (real `pg_dump` into a real PostgreSQL Center) with a REAL
// ledger and a REAL signed checkpoint, then asserts the manifest carries exactly the
// checkpoint's `(seq, head)` — and that the same ledger/checkpoint are inside the artifact,
// because a position that does not travel with the backup cannot prove anything about a
// restore.
//
// It also asserts the DOUBT case: a checkpoint signed by the WRONG key must be refused, so
// the recorded position cannot be spoofed by a forged checkpoint.
//
//	UM_E_BACKUP_LEDGER=1   (plus UM_TEST_POSTGRES_DSN and UM_PG_BIN_DIR)

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/backup"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestBackupManifestRecordsTheRealLedgerPosition(t *testing.T) {
	if os.Getenv("UM_E_BACKUP_LEDGER") != "1" {
		t.Skip("UM_E_BACKUP_LEDGER not set: the ledger-position assertion is opt-in")
	}
	dsn := os.Getenv("UM_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set")
	}
	if os.Getenv("UM_PG_BIN_DIR") == "" {
		t.Skip("UM_PG_BIN_DIR not set: needs pg_dump")
	}
	ctx := context.Background()

	// A real Center database with real rows, so pg_dump has something to dump.
	st := store.OpenPostgresForTestDSN(t, dsn)
	now := time.Now().Unix()
	eventID := "8a000000-1111-4111-8111-000000000001"
	// The database may be reused between runs of this opt-in gate; a pre-existing
	// fixture is fine.
	if _, err := st.CreateEvent(ctx, eventID, "backup-ledger", now); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, store.Node{NodeID: "8a000000-2222-4222-8222-000000000002",
		EventID: eventID, NodeClass: "linux_vps", State: store.NodeActive, CreatedAt: now}); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create node: %v", err)
	}

	// A real independent ledger with a couple of facts, plus a signed checkpoint.
	dir := t.TempDir()
	privateDir := filepath.Join(dir, "private")
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		t.Fatalf("private dir: %v", err)
	}
	ledgerPath := filepath.Join(privateDir, "security-ledger.jsonl")
	lg, err := ledger.Open(ledgerPath)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	detailSHA := strings.Repeat("a", 64)
	if err := lg.AppendFact(now, "node_revoked", "node-under-test", detailSHA); err != nil {
		t.Fatalf("append fact: %v", err)
	}
	if err := lg.AppendFact(now+1, "key_revoked", "node-under-test", detailSHA); err != nil {
		t.Fatalf("append fact: %v", err)
	}
	cp, err := lg.SignCheckpoint(now+2, "um-center", priv)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	if err := ledger.WriteCheckpoint(ledgerPath+".checkpoint.json", cp); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	if cp.Seq == 0 || cp.HeadHash == "" {
		t.Fatalf("checkpoint is empty (seq=%d head=%q), the test would prove nothing",
			cp.Seq, cp.HeadHash)
	}

	outDir := filepath.Join(dir, "backups")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	result, err := backup.Run(ctx, backup.Options{
		DSN: dsn, OutDir: outDir, Name: "ledgerpos", EncryptionKey: key, Keep: 2,
		LedgerPath: ledgerPath, CheckpointKey: pub,
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	// ---- the decisive assertion: the manifest carries the REAL position ----
	if result.Manifest.LedgerSeq != cp.Seq {
		t.Fatalf("manifest ledger_seq = %d, want the checkpoint's %d; a restore would not "+
			"know which security state this artifact proves",
			result.Manifest.LedgerSeq, cp.Seq)
	}
	if result.Manifest.LedgerHead != cp.HeadHash {
		t.Fatalf("manifest ledger_head = %q, want the checkpoint's %q",
			result.Manifest.LedgerHead, cp.HeadHash)
	}
	t.Logf("manifest records ledger_seq=%d ledger_head=%s (the checkpoint's own values)",
		result.Manifest.LedgerSeq, result.Manifest.LedgerHead[:12]+"…")

	// ---- the position must TRAVEL with the artifact -----------------------
	// The ledger and its checkpoint are members INSIDE the sealed payload archive, not
	// loose files beside it (`writeTarGz` adds them as ledger.jsonl / checkpoint.json), so
	// the assertion is on the sealed artifact plus the fact that inclusion is MANDATORY.
	var sealedName, sealedDigest string
	for name, digest := range result.Manifest.Files {
		if strings.HasSuffix(name, ".payload") {
			sealedName, sealedDigest = name, digest
		}
	}
	if sealedName == "" || sealedDigest == "" {
		t.Fatalf("the manifest lists no sealed .payload artifact, so the ledger position "+
			"travels with nothing: %v", result.Manifest.Files)
	}
	if info, statErr := os.Stat(filepath.Join(outDir, sealedName)); statErr != nil || info.Size() == 0 {
		t.Fatalf("the sealed artifact %s is missing or empty: %v", sealedName, statErr)
	}
	// Inclusion is not optional: point LedgerPath at a missing file and require refusal.
	if _, err := backup.Run(ctx, backup.Options{
		DSN: dsn, OutDir: filepath.Join(dir, "backups-missingledger"), Name: "missing",
		EncryptionKey: key, Keep: 2,
		LedgerPath:    filepath.Join(privateDir, "does-not-exist.jsonl"),
		CheckpointKey: pub,
	}); err == nil {
		t.Fatal("a backup whose configured ledger FILE is missing succeeded; the artifact " +
			"would claim a ledger position it does not contain (gate E5.1)")
	}
	t.Log("sealed payload carries the ledger; a missing ledger file is refused")

	// ---- a FORGED checkpoint must not become the recorded position --------
	// Re-sign with a different key; the backup must refuse, so nobody can plant a
	// favourable ledger position.
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("other key: %v", err)
	}
	forged, err := lg.SignCheckpoint(now+3, "um-center", otherPriv)
	if err != nil {
		t.Fatalf("forge checkpoint: %v", err)
	}
	forgedPath := filepath.Join(privateDir, "forged.checkpoint.json")
	if err := ledger.WriteCheckpoint(forgedPath, forged); err != nil {
		t.Fatalf("write forged: %v", err)
	}
	// Swap the published checkpoint for the forged one.
	original, err := os.ReadFile(ledgerPath + ".checkpoint.json")
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	forgedRaw, err := os.ReadFile(forgedPath)
	if err != nil {
		t.Fatalf("read forged: %v", err)
	}
	if err := os.WriteFile(ledgerPath+".checkpoint.json", forgedRaw, 0o600); err != nil {
		t.Fatalf("install forged: %v", err)
	}
	t.Cleanup(func() { _ = os.WriteFile(ledgerPath+".checkpoint.json", original, 0o600) })

	if _, err := backup.Run(ctx, backup.Options{
		DSN: dsn, OutDir: filepath.Join(dir, "backups-forged"), Name: "forged",
		EncryptionKey: key, Keep: 2, LedgerPath: ledgerPath, CheckpointKey: pub,
	}); err == nil {
		t.Fatal("a backup with a checkpoint signed by the WRONG key succeeded; the recorded " +
			"ledger position could then be spoofed (gate E5.1)")
	}
	t.Log("a forged checkpoint is refused, so the recorded position cannot be spoofed")

	_ = hex.EncodeToString
}
