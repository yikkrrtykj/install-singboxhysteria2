//go:build linux || windows || darwin

package recovery

// Restore-quarantine contract tests (UM-E E3).
//
// These are the tests that decide whether a restored Center can be allowed to
// serve traffic. The central property: a restore that rewinds revocations must
// stay quarantined, and a stale-but-valid ledger must NOT be accepted as current.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

func newLedger(t *testing.T) (*ledger.Ledger, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "private", "security-ledger.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return l, pub, priv
}

func appendFact(t *testing.T, l *ledger.Ledger, action, target string, at int64) ledger.Record {
	t.Helper()
	record, err := l.Append(ledger.AppendInput{At: at, Actor: "admin", Action: action,
		Target: target, Result: "ok", DetailSHA: ledger.DetailSHA(action + "|" + target)})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return record
}

// alwaysReflected simulates a database that already contains every fact.
func alwaysReflected(context.Context, SecurityFact) (bool, error) { return true, nil }

// neverReflected simulates a database restored to a state before any fact.
func neverReflected(context.Context, SecurityFact) (bool, error) { return false, nil }

// TestQuarantineReleasedWhenStateIsCurrent proves the happy path.
func TestQuarantineReleasedWhenStateIsCurrent(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: alwaysReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateReleased {
		t.Fatalf("state = %s reasons=%v", assessment.State, assessment.Reasons)
	}
	decision := Decide(assessment, nil)
	if !decision.IngestEnabled {
		t.Fatalf("ingest not enabled: %s", decision.Summary())
	}
}

// TestQuarantineKeptWhenDatabaseRewound proves the core anti-resurrection rule:
// the ledger knows a revocation the restored database does not.
func TestQuarantineKeptWhenDatabaseRewound(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	appendFact(t, l, "key_revoked", "node-b", 1700000001)
	appendFact(t, l, "event_purged", "event-c", 1700000002)
	cp, err := l.SignCheckpoint(1700000003, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: neverReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatalf("rewound database was released: %s", assessment.State)
	}
	if len(assessment.PendingFacts) != 3 {
		t.Fatalf("pending facts = %d, want 3", len(assessment.PendingFacts))
	}
	decision := Decide(assessment, nil)
	if decision.IngestEnabled {
		t.Fatal("ingest enabled for a rewound database")
	}
}

// TestQuarantineKeptWithoutCheckpoint proves an unsigned ledger is not trusted
// for latestness.
func TestQuarantineKeptWithoutCheckpoint(t *testing.T) {
	l, pub, _ := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, CheckpointKey: pub, Observer: alwaysReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatal("released without a signed checkpoint")
	}
	if len(assessment.Reasons) == 0 || assessment.Reasons[0] != ReasonCheckpointInvalid {
		t.Fatalf("reasons = %v", assessment.Reasons)
	}
}

// TestQuarantineKeptOnForgedCheckpoint proves a checkpoint signed by the wrong
// key does not release quarantine.
func TestQuarantineKeptOnForgedCheckpoint(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _ := newLedgerKey(t)
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: otherPub, Observer: alwaysReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatal("released on a checkpoint signed by an untrusted key")
	}
	_ = pub
}

// TestQuarantineKeptWhenLedgerIsStale proves the mirror-image rule: a checkpoint
// NEWER than the ledger we hold means our ledger is not the newest state.
func TestQuarantineKeptWhenLedgerIsStale(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	// Sign a checkpoint for a LONGER ledger (as if a newer ledger existed elsewhere).
	// Build it through the ledger package so the signature is over the exact
	// canonical payload.
	newer := ledger.Checkpoint{Seq: 99, HeadHash: repeat("ab", 32), At: 1700000002, KeyID: "k1"}
	newer.Signature = signCheckpoint(t, newer, priv)
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &newer, CheckpointKey: pub, Observer: alwaysReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatal("released with a ledger older than the checkpoint")
	}
	found := false
	for _, reason := range assessment.Reasons {
		if reason == ReasonLedgerStale {
			found = true
		}
	}
	if !found {
		t.Fatalf("reasons = %v, want %s", assessment.Reasons, ReasonLedgerStale)
	}
}

// TestQuarantineKeptOnTamperedLedger proves a broken chain quarantines.
func TestQuarantineKeptOnTamperedLedger(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	appendFact(t, l, "node_revoked", "node-b", 1700000001)
	cp, err := l.SignCheckpoint(1700000002, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with the file behind the handle.
	path := ledgerPath(t, l)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(string(raw))
	tampered[10] = tampered[10] ^ 0xff
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: alwaysReflected,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatal("released with a tampered ledger")
	}
}

// TestManualReleaseRequiresCompleteConfirmation proves a partial confirmation
// cannot release quarantine.
func TestManualReleaseRequiresCompleteConfirmation(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: neverReflected,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Missing acknowledgements.
	partial := Confirmation{Operator: "owner", At: 1700000002, BackupIdentity: "manifest-1",
		LedgerSeq: assessment.LedgerSeq, LedgerHead: assessment.LedgerHead,
		Acknowledged: []string{"backup_manifest_sha256_verified"}, Note: "restore drill"}
	if decision := Decide(assessment, &partial); decision.IngestEnabled {
		t.Fatal("partial confirmation released quarantine")
	}
	// Mismatched ledger head.
	wrongHead := partial
	wrongHead.Acknowledged = append([]string{}, RequiredAcknowledgements...)
	wrongHead.LedgerHead = repeat("cd", 32)
	if decision := Decide(assessment, &wrongHead); decision.IngestEnabled {
		t.Fatal("confirmation for a different ledger head released quarantine")
	}
	// Complete and matching.
	complete := wrongHead
	complete.LedgerHead = assessment.LedgerHead
	decision := Decide(assessment, &complete)
	if !decision.IngestEnabled || !decision.ManualRelease {
		t.Fatalf("complete confirmation did not release: %s", decision.Summary())
	}
	if decision.Reasons[len(decision.Reasons)-1] != ReasonConfirmed {
		t.Fatalf("release reasons = %v", decision.Reasons)
	}
}

// TestQuarantineFailsClosedOnObserverError proves an unreadable database keeps
// quarantine rather than releasing optimistically.
func TestQuarantineFailsClosedOnObserverError(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &cp, CheckpointKey: pub,
		Observer: func(context.Context, SecurityFact) (bool, error) {
			return false, errors.New("database unavailable")
		},
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.State != StateQuarantined {
		t.Fatal("released when the database was unreadable")
	}
}

// TestSummaryLeaksNothing proves the operator-facing summary contains no secret
// and no free-text note.
func TestSummaryLeaksNothing(t *testing.T) {
	decision := Decision{State: StateQuarantined, Reasons: []string{ReasonPendingReplay}}
	summary := decision.Summary()
	for _, forbidden := range []string{"password", "token", "secret", "note"} {
		if containsFold(summary, forbidden) {
			t.Fatalf("summary leaked %q: %s", forbidden, summary)
		}
	}
	if !containsFold(summary, "quarantined") {
		t.Fatalf("summary = %s", summary)
	}
}

// helpers ------------------------------------------------------------------

func newLedgerKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return pub, priv
}

func ledgerPath(t *testing.T, l *ledger.Ledger) string {
	t.Helper()
	return l.Path()
}

func repeat(pair string, count int) string {
	out := make([]byte, 0, len(pair)*count)
	for i := 0; i < count; i++ {
		out = append(out, pair...)
	}
	return string(out)
}

func containsFold(haystack, needle string) bool {
	return len(needle) == 0 || indexFold(haystack, needle) >= 0
}

func indexFold(haystack, needle string) int {
	h := make([]byte, len(haystack))
	n := make([]byte, len(needle))
	for i := 0; i < len(haystack); i++ {
		h[i] = lowerByte(haystack[i])
	}
	for i := 0; i < len(needle); i++ {
		n[i] = lowerByte(needle[i])
	}
	for i := 0; i+len(n) <= len(h); i++ {
		match := true
		for j := range n {
			if h[i+j] != n[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func lowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

// signCheckpoint signs a checkpoint over the package's canonical payload by
// round-tripping through a real ledger head: the exported API only signs the
// CURRENT head, so a divergent future head is constructed here explicitly.
func signCheckpoint(t *testing.T, cp ledger.Checkpoint, key ed25519.PrivateKey) string {
	t.Helper()
	payload := []byte("um-security-ledger-checkpoint-v1\n" +
		strconv.FormatInt(cp.Seq, 10) + "\n" + cp.HeadHash + "\n" +
		strconv.FormatInt(cp.At, 10) + "\n" + cp.KeyID)
	return hex.EncodeToString(ed25519.Sign(key, payload))
}
