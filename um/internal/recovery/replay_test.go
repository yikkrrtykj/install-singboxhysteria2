//go:build linux || windows || darwin

package recovery

// E5.7 — REPLAY MUST BE CALLABLE, AND MUST REFUSE WHAT IT CANNOT DO EXACTLY.
//
// Before this file the gate had a quarantine that could DETECT a rewound database but no way
// to CLOSE the gap: replay was a declared, unimplemented gap. It is now implemented, and the
// property that matters most is not "replay works" but "replay refuses to guess". A replay
// that revoked every key of a node because that is the only thing the ledger recorded would
// withdraw credentials the ledger never withdrew — a security incident dressed as a recovery.
//
// These tests drive `ReplayPending`, which is the caller the gate needs: assess → replay each
// pending fact → RE-ASSESS. The re-assessment is what makes the outcome trustworthy; a replay
// is never allowed to declare itself successful.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

// reflectedSet is an observer over a mutable set, so a test can model a database that
// acquires a fact when replay applies it.
func reflectedSet(set map[string]bool) FactObserver {
	return func(_ context.Context, fact SecurityFact) (bool, error) {
		return set[fact.Action+"|"+fact.Target], nil
	}
}

// TestReplayClosesTheGapAndReleasesQuarantine is the positive path end to end: a database
// missing two facts, a replay that applies both, and a RE-ASSESSMENT that releases.
func TestReplayClosesTheGapAndReleasesQuarantine(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	appendFact(t, l, "event_purged", "event-c", 1700000001)
	cp, err := l.SignCheckpoint(1700000002, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	reflected := map[string]bool{}
	opts := Options{Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: reflectedSet(reflected)}

	before, err := Assess(context.Background(), opts)
	if err != nil {
		t.Fatalf("assess before replay: %v", err)
	}
	if before.State != StateQuarantined || len(before.PendingFacts) != 2 {
		t.Fatalf("before replay: state=%s pending=%d, want quarantined/2", before.State, len(before.PendingFacts))
	}

	replay := func(_ context.Context, fact SecurityFact) error {
		reflected[fact.Action+"|"+fact.Target] = true
		return nil
	}
	after, report, err := ReplayPending(context.Background(), opts, replay)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(report.Applied) != 2 || len(report.Refused) != 0 {
		t.Fatalf("report applied=%v refused=%v, want 2 applied / 0 refused", report.Applied, report.Refused)
	}
	if after.State != StateReleased {
		t.Fatalf("after replay: state=%s reasons=%v pending=%d, want released",
			after.State, after.Reasons, len(after.PendingFacts))
	}
	if !Decide(after, nil).IngestEnabled {
		t.Fatal("ingest not enabled after a successful replay and re-assessment")
	}
	t.Logf("replay applied %v and the re-assessment released quarantine", report.Applied)
}

// TestReplayRefusesAnImpreciseFact is the decisive negative: a fact the ledger recorded with
// only the node id must NOT be replayed as "revoke everything for this node".
func TestReplayRefusesAnImpreciseFact(t *testing.T) {
	l, pub, priv := newLedger(t)
	// A v1 target: bare node id, exactly what the pre-v2 producer wrote for key_revoked.
	appendFact(t, l, "key_revoked", "node-b", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	reflected := map[string]bool{}
	opts := Options{Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: reflectedSet(reflected)}

	applied := 0
	replay := func(_ context.Context, fact SecurityFact) error {
		applied++
		if strings.HasPrefix(fact.Target, "v2|") {
			reflected[fact.Action+"|"+fact.Target] = true
			return nil
		}
		return errors.New("the ledger records only the node id; the revoked KEY is not identifiable")
	}
	after, report, err := ReplayPending(context.Background(), opts, replay)
	if err == nil {
		t.Fatal("replay accepted a fact whose target it cannot identify; that is a security " +
			"regression, not a recovery")
	}
	if len(report.Refused) != 1 {
		t.Fatalf("refused=%d, want 1: %+v", len(report.Refused), report)
	}
	if applied != 1 {
		t.Fatalf("the replay function was invoked %d time(s), want 1 (the fact must be offered "+
			"so the refusal can be specific, but it must not be acted on)", applied)
	}
	if after.State != StateQuarantined {
		t.Fatalf("state after a refused replay = %s; a refusal must keep the Center quarantined",
			after.State)
	}
	if len(reflected) != 0 {
		t.Fatalf("a refused fact was still applied: %v", reflected)
	}
	t.Logf("imprecise fact refused and quarantine kept: %s", report.Refused[0].Reason)
}

// TestReplayIsIdempotent proves a second run over an already-covered ledger changes nothing
// and still releases: a recovery that can only succeed once is a recovery an operator cannot
// safely retry.
func TestReplayIsIdempotent(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	reflected := map[string]bool{}
	opts := Options{Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: reflectedSet(reflected)}
	calls := 0
	replay := func(_ context.Context, fact SecurityFact) error {
		calls++
		reflected[fact.Action+"|"+fact.Target] = true
		return nil
	}
	if _, _, err := ReplayPending(context.Background(), opts, replay); err != nil {
		t.Fatalf("first replay: %v", err)
	}
	after, report, err := ReplayPending(context.Background(), opts, replay)
	if err != nil {
		t.Fatalf("second replay: %v", err)
	}
	if after.State != StateReleased {
		t.Fatalf("state after the second replay = %s, want released", after.State)
	}
	if len(report.Attempted) != 0 {
		t.Fatalf("the second run attempted %d fact(s); nothing was pending, so nothing may be "+
			"replayed", len(report.Attempted))
	}
	if calls != 1 {
		t.Fatalf("the replay function ran %d time(s) in total, want 1", calls)
	}
	t.Log("second replay was a no-op and quarantine stayed released")
}

// TestReplayStopsAtTheFirstRefusal keeps a partial replay honest: facts after a refusal must
// not be applied, because applying a later fact while an earlier one is unresolved can change
// what the earlier one means.
func TestReplayStopsAtTheFirstRefusal(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	appendFact(t, l, "key_revoked", "node-b", 1700000001)
	appendFact(t, l, "event_purged", "event-c", 1700000002)
	cp, err := l.SignCheckpoint(1700000003, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	reflected := map[string]bool{}
	opts := Options{Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: reflectedSet(reflected)}
	replay := func(_ context.Context, fact SecurityFact) error {
		if fact.Action == "key_revoked" {
			return errors.New("not precisely replayable")
		}
		reflected[fact.Action+"|"+fact.Target] = true
		return nil
	}
	_, report, err := ReplayPending(context.Background(), opts, replay)
	if err == nil {
		t.Fatal("a refused replay reported success")
	}
	if len(report.Attempted) != 2 {
		t.Fatalf("attempted %v, want the first two facts and nothing after the refusal", report.Attempted)
	}
	if _, applied := reflected["event_purged|event-c"]; applied {
		t.Fatal("a fact AFTER the refused one was applied; the run must stop at the refusal")
	}
	t.Logf("replay stopped after the refusal: applied=%v refused=%d", report.Applied, len(report.Refused))
}

// TestReplayRequiresALedgerPosition refuses to replay against an untrusted ledger. Replaying
// against a ledger that did not verify would apply facts that may have been tampered with.
func TestReplayRequiresALedgerPosition(t *testing.T) {
	after, report, err := ReplayPending(context.Background(), Options{}, func(context.Context, SecurityFact) error {
		return nil
	})
	if err != nil {
		t.Fatalf("assess with no ledger should not error, it should stay quarantined: %v", err)
	}
	if after.State != StateQuarantined {
		t.Fatalf("state with no ledger = %s, want quarantined", after.State)
	}
	if len(report.Attempted) != 0 {
		t.Fatalf("attempted %d fact(s) with no ledger", len(report.Attempted))
	}
}

// TestReplayWithoutAFunctionIsAnError catches the wiring mistake where a caller asks for a
// replay and supplies nothing to do it with. Silently releasing would be catastrophic.
func TestReplayWithoutAFunctionIsAnError(t *testing.T) {
	l, pub, priv := newLedger(t)
	appendFact(t, l, "node_revoked", "node-a", 1700000000)
	cp, err := l.SignCheckpoint(1700000001, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Ledger: l, Checkpoint: &cp, CheckpointKey: pub, Observer: neverReflected}
	after, _, err := ReplayPending(context.Background(), opts, nil)
	if err == nil {
		t.Fatal("a replay with no function reported success")
	}
	if after.State != StateQuarantined {
		t.Fatalf("state = %s, want quarantined", after.State)
	}
}

// TestLedgerRecordsTheExactObject pins the v2 target encoding through the real ledger, so the
// producer and the parser cannot drift.
func TestLedgerRecordsTheExactObject(t *testing.T) {
	l, _, _ := newLedger(t)
	record := appendFact(t, l, "key_revoked", "v2|key=k-1|node=n-1", 1700000000)
	if record.Seq != 1 {
		t.Fatalf("seq = %d", record.Seq)
	}
	// The record must survive the on-disk format unchanged: replay reads it back from disk.
	records, err := l.RecordsFrom(1, 10)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(records) != 1 || records[0].Target != "v2|key=k-1|node=n-1" {
		t.Fatalf("target round-tripped as %q", records[0].Target)
	}
	_ = ledger.Record{}
}
