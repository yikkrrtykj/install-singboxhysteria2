//go:build linux || windows || darwin

package recovery_test

// E5.7 — the replay must be SAFE-BY-ASYMMETRY, and that asymmetry must be asserted.
//
// The dangerous failure is not "replay does nothing"; it is "replay applies a destructive
// fact automatically". A test that only checked "restrictive facts are replayed" would pass
// even if a purge were replayed too — and that would delete a restored database.
//
// Every case below asserts BOTH halves: what is applied AND what is withheld.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/recovery"
)

type recordingReplayer struct {
	applied []string
	failOn  string
}

func (r *recordingReplayer) ReplaySecurityFact(_ context.Context, fact recovery.SecurityFact) error {
	if r.failOn != "" && fact.Action == r.failOn {
		return errors.New("injected replay failure")
	}
	r.applied = append(r.applied, fact.Action+"|"+fact.Target)
	return nil
}

func assessmentWith(facts ...recovery.SecurityFact) recovery.Assessment {
	return recovery.Assessment{
		State:        recovery.StateQuarantined,
		Reasons:      []string{recovery.ReasonPendingReplay},
		PendingFacts: facts,
	}
}

func TestReplayAppliesRestrictiveFactsOnly(t *testing.T) {
	replayer := &recordingReplayer{}
	assessment := assessmentWith(
		recovery.SecurityFact{Seq: 2, Action: "node_revoked", Target: "node-a"},
		recovery.SecurityFact{Seq: 3, Action: "key_revoked", Target: "node-a"},
		recovery.SecurityFact{Seq: 4, Action: "account_disabled", Target: "user-1"},
		recovery.SecurityFact{Seq: 5, Action: "enroll_token_revoked", Target: "event-1"},
	)
	result, err := recovery.Replay(context.Background(), assessment, replayer)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(result.Applied) != 4 {
		t.Fatalf("applied %d restrictive fact(s), want 4: %+v", len(result.Applied), result.Applied)
	}
	if len(result.Withheld) != 0 {
		t.Fatalf("withheld %d fact(s) that are all restrictive: %+v", len(result.Withheld), result.Withheld)
	}
	if !result.ReleasesQuarantine() {
		t.Fatal("a replay of only restrictive facts did not permit release")
	}
	// Oldest-first ordering matters: a revocation after a rotation must replay second.
	wantOrder := []string{"node_revoked|node-a", "key_revoked|node-a",
		"account_disabled|user-1", "enroll_token_revoked|event-1"}
	for i, want := range wantOrder {
		if replayer.applied[i] != want {
			t.Fatalf("replay order %v, want %v", replayer.applied, wantOrder)
		}
	}
}

// TestReplayWithholdsDestructiveFacts is the decisive safety assertion.
func TestReplayWithholdsDestructiveFacts(t *testing.T) {
	replayer := &recordingReplayer{}
	assessment := assessmentWith(
		recovery.SecurityFact{Seq: 1, Action: "node_revoked", Target: "node-a"},
		recovery.SecurityFact{Seq: 2, Action: "event_purged", Target: "event-z"},
		recovery.SecurityFact{Seq: 3, Action: "event_archived", Target: "event-y"},
	)
	result, err := recovery.Replay(context.Background(), assessment, replayer)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(result.Applied) != 1 || result.Applied[0].Action != "node_revoked" {
		t.Fatalf("applied set = %+v, want exactly the restrictive node_revoked", result.Applied)
	}
	if len(result.Withheld) != 2 {
		t.Fatalf("withheld %d fact(s), want 2 destructive ones: %+v", len(result.Withheld), result.Withheld)
	}
	// The destructive facts must NOT reach the replayer at all.
	for _, applied := range replayer.applied {
		if strings.Contains(applied, "event_purged") || strings.Contains(applied, "event_archived") {
			t.Fatalf("a DESTRUCTIVE fact was applied automatically: %s", applied)
		}
	}
	if result.ReleasesQuarantine() {
		t.Fatal("a replay that withheld a destructive fact permitted release; the Owner " +
			"must decide, because applying a purge could destroy the restored database")
	}
	summary := result.Summary()
	if !strings.Contains(summary, "WITHHELD") || !strings.Contains(summary, "event_purged") {
		t.Fatalf("the summary does not surface the withheld destructive facts: %s", summary)
	}
}

// TestReplayWithholdsUnknownActions: an unrecognised action is NOT guessed at.
func TestReplayWithholdsUnknownActions(t *testing.T) {
	replayer := &recordingReplayer{}
	assessment := assessmentWith(
		recovery.SecurityFact{Seq: 1, Action: "some_future_action", Target: "x"},
	)
	result, err := recovery.Replay(context.Background(), assessment, replayer)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(result.Applied) != 0 {
		t.Fatalf("an UNKNOWN action was applied; replay must never guess: %+v", result.Applied)
	}
	if len(result.Withheld) != 1 || result.ReleasesQuarantine() {
		t.Fatalf("an unknown action must be withheld and keep quarantine: %+v", result)
	}
}

// TestReplayPropagatesFailures: a failed application must not be reported as success.
func TestReplayPropagatesFailures(t *testing.T) {
	replayer := &recordingReplayer{failOn: "key_revoked"}
	assessment := assessmentWith(
		recovery.SecurityFact{Seq: 1, Action: "node_revoked", Target: "node-a"},
		recovery.SecurityFact{Seq: 2, Action: "key_revoked", Target: "node-a"},
	)
	result, err := recovery.Replay(context.Background(), assessment, replayer)
	if err == nil {
		t.Fatal("a failing replay reported success; the operator would release quarantine " +
			"believing the revocation was re-applied")
	}
	if len(result.Applied) != 1 {
		t.Fatalf("partial progress should be visible: %+v", result.Applied)
	}
}

// TestReplayRefusesNilReplayer guards the obvious programming error.
func TestReplayRefusesNilReplayer(t *testing.T) {
	if _, err := recovery.Replay(context.Background(), assessmentWith(), nil); err == nil {
		t.Fatal("replay accepted a nil Replayer")
	}
}
