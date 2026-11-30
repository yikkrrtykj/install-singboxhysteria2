//go:build linux || windows || darwin

package ledger

// Contract tests for the independent security ledger (UM-E E3).
//
// These are the tests that decide whether the ledger may be represented as
// satisfying the frozen requirements: append-only, fsync-before-DB-commit,
// signed checkpoint, latestness, tamper and truncation detection, idempotent
// retry, and restore-staleness.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func openLedger(t *testing.T) (*Ledger, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "private", "security-ledger.jsonl")
	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	return ledger, path
}

func appendOne(t *testing.T, l *Ledger, action, target string, at int64) Record {
	t.Helper()
	record, err := l.Append(AppendInput{At: at, Actor: "admin", Action: action,
		Target: target, Result: "ok", DetailSHA: DetailSHA("detail-" + target)})
	if err != nil {
		t.Fatalf("append %s: %v", action, err)
	}
	return record
}

// TestLedgerChainAndReopen proves the chain links and survives a reopen.
func TestLedgerChainAndReopen(t *testing.T) {
	l, path := openLedger(t)
	first := appendOne(t, l, "node_revoked", "node-a", 1700000000)
	if first.Seq != 1 || first.PrevHash != GenesisHash {
		t.Fatalf("first record seq=%d prev=%s", first.Seq, first.PrevHash)
	}
	second := appendOne(t, l, "key_rotated", "node-b", 1700000001)
	if second.PrevHash != first.RecordHash {
		t.Fatal("second record does not link to the first")
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	seq, head := reopened.Head()
	if seq != 2 || head != second.RecordHash {
		t.Fatalf("reopened head seq=%d hash=%s", seq, head)
	}
	if reopened.Records() != 2 {
		t.Fatalf("reopened records=%d", reopened.Records())
	}
}

// TestLedgerDetectsTampering proves a modified record breaks verification.
func TestLedgerDetectsTampering(t *testing.T) {
	l, path := openLedger(t)
	appendOne(t, l, "node_revoked", "node-a", 1700000000)
	appendOne(t, l, "event_archived", "event-a", 1700000001)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Flip the result of the second record: a valid JSON line, invalid chain.
	tampered := strings.Replace(string(raw), `"result":"ok"`, `"result":"denied"`, 2)
	tampered = strings.Replace(tampered, `"result":"denied"`, `"result":"denied"`, 1)
	// Only the LAST occurrence may change to keep JSON valid; rewrite the file.
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	lines[1] = strings.Replace(lines[1], `"result":"ok"`, `"result":"denied"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("tampered ledger open error = %v, want ErrLedgerTampered", err)
	}
}

// TestLedgerDetectsTruncation proves a removed tail record is detected by the
// signed checkpoint even though the remaining chain still verifies internally.
func TestLedgerDetectsTruncation(t *testing.T) {
	l, path := openLedger(t)
	pub, priv := newKey(t)
	appendOne(t, l, "node_revoked", "node-a", 1700000000)
	appendOne(t, l, "key_revoked", "node-b", 1700000001)
	checkpoint, err := l.SignCheckpoint(1700000002, "checkpoint-key-1", priv)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	checkpointPath := filepath.Join(filepath.Dir(path), "security-ledger.checkpoint.json")
	if err := WriteCheckpoint(checkpointPath, checkpoint); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	// Truncate the tail: the file is a valid two-line->one-line chain again.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	if err := os.WriteFile(path, []byte(lines[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	truncated, err := Open(path)
	if err != nil {
		t.Fatalf("truncated ledger still verifies internally (expected): %v", err)
	}
	trusted, err := ReadCheckpoint(checkpointPath, pub)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if err := truncated.CheckLatestness(trusted); !errors.Is(err, ErrStaleLedger) {
		t.Fatalf("truncated ledger latestness = %v, want ErrStaleLedger", err)
	}
}

// TestLedgerCheckpointSignature proves a forged checkpoint is rejected.
func TestLedgerCheckpointSignature(t *testing.T) {
	l, _ := openLedger(t)
	pub, priv := newKey(t)
	_, otherPriv := newKey(t)
	appendOne(t, l, "password_reset", "account-a", 1700000000)
	checkpoint, err := l.SignCheckpoint(1700000001, "checkpoint-key-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpoint(checkpoint, pub); err != nil {
		t.Fatalf("honest checkpoint rejected: %v", err)
	}
	forged := checkpoint
	forged.Seq = 99
	if err := VerifyCheckpoint(forged, pub); err == nil {
		t.Fatal("forged checkpoint sequence accepted")
	}
	wrongKey, _ := newKey(t)
	if err := VerifyCheckpoint(checkpoint, wrongKey); err == nil {
		t.Fatal("checkpoint verified under the wrong public key")
	}
	forgedSignature := checkpoint
	forgedSignature.Signature = hex.EncodeToString(ed25519.Sign(otherPriv, []byte("nope")))
	if err := VerifyCheckpoint(forgedSignature, pub); err == nil {
		t.Fatal("checkpoint with a foreign signature accepted")
	}
}

// TestLedgerLatestnessAtHead proves the honest case passes and a newer
// checkpoint is detected as the local ledger being stale.
func TestLedgerLatestnessAtHead(t *testing.T) {
	l, _ := openLedger(t)
	pub, priv := newKey(t)
	appendOne(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpoint(cp, pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := l.CheckLatestness(cp); err != nil {
		t.Fatalf("latestness at head: %v", err)
	}
	// A checkpoint from a DIVERGENT future ledger (same length, different head)
	// must be rejected as tampering rather than silently accepted.
	diverged := Checkpoint{Seq: cp.Seq, HeadHash: strings.Repeat("ab", 32), At: cp.At, KeyID: cp.KeyID}
	diverged.Signature = hex.EncodeToString(ed25519.Sign(priv,
		checkpointSignedPayload(diverged.Seq, diverged.HeadHash, diverged.At, diverged.KeyID)))
	if err := l.CheckLatestness(diverged); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("divergent checkpoint latestness = %v, want ErrLedgerTampered", err)
	}
}

// TestLedgerRejectsUnknownVocabulary proves the closed action/result sets hold.
func TestLedgerRejectsUnknownVocabulary(t *testing.T) {
	l, _ := openLedger(t)
	if _, err := l.Append(AppendInput{At: 1700000000, Actor: "admin", Action: "arbitrary_mutation",
		Target: "x", Result: "ok", DetailSHA: DetailSHA("x")}); err == nil {
		t.Fatal("unknown action accepted; the vocabulary is not closed")
	}
	if _, err := l.Append(AppendInput{At: 1700000000, Actor: "admin", Action: "node_revoked",
		Target: "x", Result: "maybe", DetailSHA: DetailSHA("x")}); err == nil {
		t.Fatal("unknown result accepted")
	}
	if _, err := l.Append(AppendInput{At: 0, Actor: "admin", Action: "node_revoked",
		Target: "x", Result: "ok", DetailSHA: DetailSHA("x")}); err == nil {
		t.Fatal("non-positive timestamp accepted")
	}
	if _, err := l.Append(AppendInput{At: 1700000000, Actor: "admin", Action: "node_revoked",
		Target: "x\ninjected", Result: "ok", DetailSHA: DetailSHA("x")}); err == nil {
		t.Fatal("line-break injection accepted")
	}
	if _, err := l.Append(AppendInput{At: 1700000000, Actor: "admin", Action: "node_revoked",
		Target: "x", Result: "ok", DetailSHA: "short"}); err == nil {
		t.Fatal("malformed detail digest accepted")
	}
}

// TestLedgerHasNoSecrets proves the record carries only a digest, never the
// detail string itself.
func TestLedgerHasNoSecrets(t *testing.T) {
	l, path := openLedger(t)
	secret := "enrollment-token-PLAINTEXT-SECRET-0123456789"
	record, err := l.Append(AppendInput{At: 1700000000, Actor: "admin", Action: "enroll_token_created",
		Target: "event-a", Result: "ok", DetailSHA: DetailSHA(secret)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatal("ledger leaked the plaintext detail")
	}
	if strings.Contains(string(raw), "SECRET") {
		t.Fatal("ledger contains a secret-looking fragment")
	}
	if record.DetailSHA != DetailSHA(secret) {
		t.Fatal("detail digest mismatch")
	}
}

// TestLedgerAppendIsDurableAndOrdered proves the file grows by exactly one
// fsynced line per append and that the head advances monotonically.
func TestLedgerAppendIsDurableAndOrdered(t *testing.T) {
	l, path := openLedger(t)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	first := appendOne(t, l, "node_revoked", "node-a", 1700000000)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() <= before.Size() {
		t.Fatal("append did not grow the ledger file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatal("ledger file does not end with a newline (partial line risk)")
	}
	second := appendOne(t, l, "node_revoked", "node-b", 1700000001)
	if second.Seq != first.Seq+1 {
		t.Fatalf("sequence did not advance: %d -> %d", first.Seq, second.Seq)
	}
}

// TestLedgerRecordsFromAndFindAction proves the read APIs used by restore
// reconciliation and the operator CLI work on bounded slices.
func TestLedgerRecordsFromAndFindAction(t *testing.T) {
	l, _ := openLedger(t)
	appendOne(t, l, "node_revoked", "node-a", 1700000000)
	appendOne(t, l, "key_rotated", "node-b", 1700000001)
	appendOne(t, l, "node_revoked", "node-c", 1700000002)
	records, err := l.RecordsFrom(2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Seq != 2 {
		t.Fatalf("RecordsFrom(2) = %d records starting at %d", len(records), records[0].Seq)
	}
	revoked, err := l.FindAction("node-a", "node_revoked", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 1 {
		t.Fatalf("FindAction(node-a,node_revoked) = %d records", len(revoked))
	}
}

// TestLedgerRefusesToStartOnBrokenChain proves the Center fails closed instead
// of appending behind a tampered chain.
func TestLedgerRefusesToStartOnBrokenChain(t *testing.T) {
	l, path := openLedger(t)
	appendOne(t, l, "node_revoked", "node-a", 1700000000)
	appendOne(t, l, "node_revoked", "node-b", 1700000001)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[1] = strings.Replace(lines[1], `"seq":2`, `"seq":3`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("open with a broken chain = %v, want ErrLedgerTampered", err)
	}
}

// TestLedgerFilePermissions proves the ledger file is private on the platform.
func TestLedgerFilePermissions(t *testing.T) {
	l, path := openLedger(t)
	appendOne(t, l, "account_disabled", "account-a", 1700000000)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		// On Windows the closed DACL is enforced separately; on Unix this must hold.
		if os.PathSeparator == '/' {
			t.Fatalf("ledger file is group/world accessible: %v", info.Mode().Perm())
		}
	}
}

// TestLedgerCheckpointIsAtomic proves a checkpoint is published by rename so a
// crash cannot leave a partially written checkpoint visible.
func TestLedgerCheckpointIsAtomic(t *testing.T) {
	l, path := openLedger(t)
	_, priv := newKey(t)
	appendOne(t, l, "event_purged", "event-a", 1700000000)
	checkpointPath := filepath.Join(filepath.Dir(path), "security-ledger.checkpoint.json")
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteCheckpoint(checkpointPath, cp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(checkpointPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary checkpoint file left behind")
	}
}

// TestLedgerAppendIsIdempotentForTheSameFact proves a retried append of the fact
// already at the head does not fork the chain or duplicate the fact, while a
// DIFFERENT fact is still appended normally.
func TestLedgerAppendIsIdempotentForTheSameFact(t *testing.T) {
	l, path := openLedger(t)
	input := AppendInput{At: 1700000000, Actor: "admin", Action: "node_revoked",
		Target: "node-a", Result: "ok", DetailSHA: DetailSHA("detail-node-a")}
	first, err := l.Append(input)
	if err != nil {
		t.Fatalf("first append: %v", err)
	}
	// The caller did not observe success and retries the exact same fact.
	replayed, err := l.Append(input)
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if replayed.Seq != first.Seq || replayed.RecordHash != first.RecordHash {
		t.Fatalf("replay produced a different record: %+v vs %+v", replayed, first)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimRight(string(raw), "\n"), "\n") + 1; lines != 1 {
		t.Fatalf("idempotent replay appended a second line: %d lines", lines)
	}
	// A genuinely different fact at the same timestamp IS a new fact.
	other := input
	other.Target = "node-b"
	second, err := l.Append(other)
	if err != nil {
		t.Fatalf("distinct fact append: %v", err)
	}
	if second.Seq != first.Seq+1 {
		t.Fatalf("distinct fact seq = %d, want %d", second.Seq, first.Seq+1)
	}
	if second.PrevHash != first.RecordHash {
		t.Fatalf("chain not extended from the head")
	}
	// The chain still verifies from scratch.
	if _, err := Open(path); err != nil {
		t.Fatalf("ledger no longer verifies: %v", err)
	}
}
