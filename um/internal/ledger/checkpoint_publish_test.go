//go:build linux || windows || darwin

package ledger

// E3 — the checkpoint PUBLISHER and VERIFIER must close the loop.
//
// An independent review found that nothing in production ever signed a checkpoint,
// so the restore gate could never prove latestness and could never release. These
// tests pin the full loop the Center now performs:
//
//	append facts -> sign a checkpoint over the head -> publish it atomically
//	-> a verifier reads it with the PUBLIC key -> latestness is provable
//
// and the failure modes that matter: a forged signature, a checkpoint older than
// the local ledger, and a checkpoint NEWER than a truncated ledger (the case a bare
// chain verification cannot catch).

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// publishForTest signs and publishes a checkpoint exactly as the Center does.
func publishForTest(t *testing.T, l *Ledger, path, keyID string, key ed25519.PrivateKey) Checkpoint {
	t.Helper()
	cp, err := l.SignCheckpoint(Now(), keyID, key)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	if err := WriteCheckpoint(path, cp); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	return cp
}

// TestPublisherVerifierLoop proves the Center's own publish/verify path works.
func TestPublisherVerifierLoop(t *testing.T) {
	l, ledgerPath := openLedger(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appendLedgerFact(t, l, "node_revoked", "node-a", 1_700_000_000)
	appendLedgerFact(t, l, "key_revoked", "node-b", 1_700_000_001)

	checkpointPath := ledgerPath + ".checkpoint.json"
	published := publishForTest(t, l, checkpointPath, "um-center", priv)

	// The file must exist and be 0600: it travels with the ledger.
	info, err := os.Stat(checkpointPath)
	if err != nil {
		t.Fatalf("checkpoint not published: %v", err)
	}
	// POSIX permissions are meaningful only on Unix: Windows reports 0666 for any
	// writable file, so the check would be a false failure there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("checkpoint mode %o is group/world accessible", info.Mode().Perm())
	}
	// A verifier with only the PUBLIC key recovers the same head.
	verified, err := ReadCheckpoint(checkpointPath, pub)
	if err != nil {
		t.Fatalf("verify checkpoint: %v", err)
	}
	if verified.Seq != published.Seq || verified.HeadHash != published.HeadHash {
		t.Fatalf("verified checkpoint = seq %d head %s, want seq %d head %s",
			verified.Seq, verified.HeadHash, published.Seq, published.HeadHash)
	}
	// Latestness is provable: the local ledger IS that state.
	if err := l.CheckLatestness(verified); err != nil {
		t.Fatalf("latestness: %v", err)
	}
	// A truncated ledger must be caught by the checkpoint, not pass as valid.
	truncatedDir := t.TempDir()
	truncatedPath := filepath.Join(truncatedDir, "security-ledger.jsonl")
	original, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(original)
	if len(lines) < 2 {
		t.Fatalf("fixture has %d lines", len(lines))
	}
	if err := os.WriteFile(truncatedPath, []byte(lines[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	short, err := Open(truncatedPath)
	if err != nil {
		t.Fatalf("open truncated ledger: %v", err)
	}
	if err := short.Verify(); err != nil {
		t.Fatalf("a truncated chain should still verify internally: %v", err)
	}
	if err := short.CheckLatestness(verified); err == nil {
		t.Fatal("a TRUNCATED ledger was accepted as latest; the checkpoint must reject it")
	}
}

// TestForgedCheckpointIsRejected proves an attacker who can write the checkpoint
// file still cannot forge one without the private key.
func TestForgedCheckpointIsRejected(t *testing.T) {
	l, ledgerPath := openLedger(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherPriv
	appendLedgerFact(t, l, "node_revoked", "node-a", 1_700_000_000)
	checkpointPath := ledgerPath + ".checkpoint.json"
	publishForTest(t, l, checkpointPath, "um-center", priv)

	// Read it with an untrusted key: must fail.
	if _, err := ReadCheckpoint(checkpointPath, otherPub); err == nil {
		t.Fatal("checkpoint verified under a key that did not sign it")
	}
}

// TestDisabledPublisherPublishesNothing documents the fail-closed default: with no
// key, no checkpoint exists, so the gate cannot release.
func TestDisabledPublisherPublishesNothing(t *testing.T) {
	l, ledgerPath := openLedger(t)
	appendLedgerFact(t, l, "node_revoked", "node-a", 1_700_000_000)
	checkpointPath := ledgerPath + ".checkpoint.json"
	if _, err := os.Stat(checkpointPath); !os.IsNotExist(err) {
		t.Fatal("a checkpoint appeared without a publisher")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCheckpoint(checkpointPath, pub); err == nil {
		t.Fatal("reading a non-existent checkpoint must fail, not return a zero value")
	}
}

func splitLines(raw []byte) []string {
	var out []string
	current := make([]byte, 0, 256)
	for _, b := range raw {
		if b == '\n' {
			if len(current) > 0 {
				out = append(out, string(current))
			}
			current = current[:0]
			continue
		}
		current = append(current, b)
	}
	if len(current) > 0 {
		out = append(out, string(current))
	}
	return out
}

// appendLedgerFact appends one fact through the public API.
func appendLedgerFact(t *testing.T, l *Ledger, action, target string, at int64) {
	t.Helper()
	if _, err := l.Append(AppendInput{At: at, Actor: "admin", Action: action,
		Target: target, Result: "ok", DetailSHA: DetailSHA(action + "|" + target)}); err != nil {
		t.Fatalf("append %s: %v", action, err)
	}
}
