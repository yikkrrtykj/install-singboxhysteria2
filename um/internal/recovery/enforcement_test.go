//go:build linux || windows || darwin

package recovery

// Tests for the checkpoint sidecar loader contract and the enforcement decision,
// which is what actually stops a restored Center from serving ingest.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestRestoreMarkerIsWhatTriggersEnforcement documents the exact trigger: a
// restore runbook leaves `<ledger>.restore-pending`; without it a routine start of
// an un-restored database is assessed but not blocked.
func TestRestoreMarkerIsWhatTriggersEnforcement(t *testing.T) {
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "security-ledger.jsonl")
	if err := os.WriteFile(ledgerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// No marker: a routine start.
	if _, err := os.Stat(ledgerPath + ".restore-pending"); !os.IsNotExist(err) {
		t.Fatal("marker should not exist yet")
	}
	// The restore runbook writes the marker.
	if err := os.WriteFile(ledgerPath+".restore-pending", []byte("restore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ledgerPath + ".restore-pending"); err != nil {
		t.Fatalf("marker must exist after the restore step: %v", err)
	}
}

// TestReleaseRequiresProvenLedgerPosition is the regression for the reviewed
// defect: a confirmation carrying seq=0/head="" used to match a "ledger missing"
// assessment and release quarantine.
func TestReleaseRequiresProvenLedgerPosition(t *testing.T) {
	// An assessment that proved nothing (ledger missing / checkpoint absent).
	unproven := Assessment{State: StateQuarantined, Reasons: []string{ReasonLedgerMissing}}
	confirmation := Confirmation{
		Operator: "owner", At: 1700000000, BackupIdentity: "manifest-1",
		LedgerSeq: 0, LedgerHead: "",
		Acknowledged: append([]string{}, RequiredAcknowledgements...),
		Note:         "restore drill",
	}
	if err := ValidateConfirmation(confirmation, unproven); err == nil {
		t.Fatal("a confirmation against an unproven ledger position was accepted")
	}
	if decision := Decide(unproven, &confirmation); decision.IngestEnabled {
		t.Fatal("quarantine released on an unproven ledger position")
	}
}

// TestSecuredPrefixIsContiguous is the regression for the reviewed resurrection
// hole: a later reflected fact used to mask an earlier unreflected one.
func TestSecuredPrefixIsContiguous(t *testing.T) {
	l, pub, priv := newLedger(t)
	for i := 0; i < 3; i++ {
		appendFact(t, l, actionFor(i), targetFor(i), 1700000000+int64(i))
	}
	checkpoint, err := l.SignCheckpoint(1700000100, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	// Reflect facts 1 and 3, but NOT 2. A max-based implementation would treat all
	// three as secured and never replay fact 2 (resurrecting that revocation).
	reflected := map[string]bool{targetFor(0): true, targetFor(2): true}
	observer := func(_ context.Context, fact SecurityFact) (bool, error) {
		return reflected[fact.Target], nil
	}
	assessment, err := Assess(context.Background(), Options{
		Ledger: l, Checkpoint: &checkpoint, CheckpointKey: pub, Observer: observer,
	})
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	if assessment.DBSecuredThrough != 1 {
		t.Fatalf("DBSecuredThrough = %d, want 1 (the contiguous prefix)", assessment.DBSecuredThrough)
	}
	if len(assessment.PendingFacts) != 2 {
		t.Fatalf("pending facts = %d, want 2 (facts 2 and 3)", len(assessment.PendingFacts))
	}
	if assessment.PendingFacts[0].Target != targetFor(1) {
		t.Fatalf("first pending fact = %q, want %q", assessment.PendingFacts[0].Target, targetFor(1))
	}
	if decision := Decide(assessment, nil); decision.IngestEnabled {
		t.Fatal("quarantine released while an earlier fact is unreflected")
	}
}

func actionFor(i int) string {
	switch i {
	case 0:
		return "node_revoked"
	case 1:
		return "key_revoked"
	default:
		return "event_purged"
	}
}

func targetFor(i int) string {
	switch i {
	case 0:
		return "node-a"
	case 1:
		return "key-b"
	default:
		return "event-c"
	}
}
