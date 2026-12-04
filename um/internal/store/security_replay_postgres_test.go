//go:build linux || windows || darwin

package store

// E5.7 — REPLAY ON THE REAL POSTGRESQL SCHEMA, INCLUDING WHAT IT MUST REFUSE.
//
// The recovery package proves the state machine. This file proves the part that touches
// credentials: what `ReplaySecurityFacts` actually does to `node_keys`, `enroll_tokens` and
// `event_catalog`, and — decisively — that a fact it cannot identify does NOT become "revoke
// everything that might be related".
//
// The failure this file exists to prevent is specific: `key_revoked` historically recorded
// only the node id. A replay that treated that as "revoke this node's keys" would withdraw
// keys the ledger never withdrew, and a node whose SECOND key was rotated in legitimately
// would be locked out by its own recovery. That is a security incident wearing a recovery's
// clothes, and every assertion below is about not doing it.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

// addSecondKey inserts an independent ACTIVE key for an existing node, so a replay test can
// prove it revokes one key and leaves the sibling alone. It writes through the store's own
// connection, which is the same path a real rotation uses.
func addSecondKey(t *testing.T, st *Store, nodeID, keyID string, now int64) {
	t.Helper()
	if _, err := st.DBForTest().ExecContext(context.Background(),
		`INSERT INTO node_keys(key_id,node_id,public_key,state,created_at,activated_at,revoked_at)
		 VALUES($1,$2,$3,'active',$4,$4,NULL)`, keyID, nodeID, testPublicKey(t), now); err != nil {
		t.Fatalf("add second key %s: %v", keyID, err)
	}
}

// TestReplayRevokesExactlyTheNamedKey is the positive half on real rows.
func TestReplayRevokesExactlyTheNamedKey(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)

	// A second, independent key for the same node: the one that must SURVIVE.
	addSecondKey(t, st, id.NodeID, "key-survivor", now)

	fact := SecurityReplayFact{Seq: 1, At: now, Action: "key_revoked",
		Target: factTargetNodeKey(id.NodeID, id.KeyID), RecordHash: strings.Repeat("a", 64)}
	report, err := st.ReplaySecurityFacts(ctx, []SecurityReplayFact{fact})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(report.Applied) != 1 {
		t.Fatalf("applied=%v, want the one fact", report.Applied)
	}
	revoked, err := st.KeyRevokedReflected(ctx, id.NodeID, id.KeyID)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !revoked {
		t.Fatalf("the named key was NOT revoked by the replay")
	}
	survivor, err := st.KeyRevokedReflected(ctx, id.NodeID, "key-survivor")
	if err != nil {
		t.Fatalf("read survivor: %v", err)
	}
	if survivor {
		t.Fatal("the replay revoked a DIFFERENT key of the same node. The ledger named one key; " +
			"withdrawing another one is exactly the damage a guessed replay causes")
	}
	t.Log("replay revoked the named key and left the sibling key active")
}

// TestReplayRefusesAnImpreciseKeyFact is the decisive negative on real rows: the ledger knows
// a key revocation happened for a node but not which key, and the replay must decline rather
// than revoke the node's whole keyring.
func TestReplayRefusesAnImpreciseKeyFact(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)
	addSecondKey(t, st, id.NodeID, "key-sibling", now)

	// The v1 shape: a bare node id, as every pre-v2 producer wrote it.
	fact := SecurityReplayFact{Seq: 1, At: now, Action: "key_revoked",
		Target: id.NodeID, RecordHash: strings.Repeat("b", 64)}
	report, err := st.ReplaySecurityFacts(ctx, []SecurityReplayFact{fact})
	if !errors.Is(err, ErrFactNotReplayable) {
		t.Fatalf("replay error = %v, want ErrFactNotReplayable", err)
	}
	if len(report.Refused) != 1 || report.Refused[0].Seq != 1 {
		t.Fatalf("refused=%+v, want the fact to be named as refused", report.Refused)
	}
	if len(report.Applied) != 0 {
		t.Fatalf("applied=%v; a refused fact must not be partially applied", report.Applied)
	}
	for _, keyID := range []string{id.KeyID, "key-sibling"} {
		revoked, kerr := st.KeyRevokedReflected(ctx, id.NodeID, keyID)
		if kerr != nil {
			t.Fatalf("read %s: %v", keyID, kerr)
		}
		if revoked {
			t.Fatalf("key %s was revoked by a replay the code said it refused; the refusal is "+
				"not real", keyID)
		}
	}
	t.Logf("imprecise key fact refused with no key touched: %s", report.Refused[0].Reason)
}

// TestReplayRevokesExactlyTheNamedToken is the token analogue. `enroll_token_revoked`
// historically recorded the EVENT, so the risk is revoking every live token of an event when
// the ledger named one.
func TestReplayRevokesExactlyTheNamedToken(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "0e000000-1111-4111-8111-0000000000e5"

	_, named, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	_, sibling, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	for _, hash := range []string{named, sibling} {
		if err := st.CreateEnrollToken(ctx, hash, eventID, NodeClassLinuxVPS, now+3600, now); err != nil {
			t.Fatalf("create token: %v", err)
		}
	}

	fact := SecurityReplayFact{Seq: 1, At: now, Action: "enroll_token_revoked",
		Target: factTargetEventToken(eventID, named), RecordHash: strings.Repeat("c", 64)}
	if _, err := st.ReplaySecurityFacts(ctx, []SecurityReplayFact{fact}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	namedRevoked, err := st.EnrollTokenRevokedReflected(ctx, eventID, named)
	if err != nil {
		t.Fatalf("read named token: %v", err)
	}
	if !namedRevoked {
		t.Fatal("the named enrollment token was not revoked")
	}
	siblingRevoked, err := st.EnrollTokenRevokedReflected(ctx, eventID, sibling)
	if err != nil {
		t.Fatalf("read sibling token: %v", err)
	}
	if siblingRevoked {
		t.Fatal("the replay revoked a DIFFERENT token of the same event; the ledger named one " +
			"token and withdrawing a sibling would lock out an operator holding a valid one")
	}
	t.Log("replay revoked the named token and left the sibling live")
}

// TestReplayRefusesAnImpreciseTokenFact mirrors the key case for events.
func TestReplayRefusesAnImpreciseTokenFact(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "0e000000-2222-4222-8222-0000000000e6"

	_, named, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if err := st.CreateEnrollToken(ctx, named, eventID, NodeClassLinuxVPS, now+3600, now); err != nil {
		t.Fatalf("create token: %v", err)
	}
	fact := SecurityReplayFact{Seq: 1, At: now, Action: "enroll_token_revoked",
		Target: eventID, RecordHash: strings.Repeat("d", 64)}
	if _, err := st.ReplaySecurityFacts(ctx, []SecurityReplayFact{fact}); !errors.Is(err, ErrFactNotReplayable) {
		t.Fatalf("replay error = %v, want ErrFactNotReplayable", err)
	}
	revoked, err := st.EnrollTokenRevokedReflected(ctx, eventID, named)
	if err != nil {
		t.Fatalf("read token: %v", err)
	}
	if revoked {
		t.Fatal("a token was revoked by a replay reported as refused")
	}
	t.Log("imprecise token fact refused and the live token survived")
}

// TestReplayIsIdempotentOnRealRows proves a retried replay changes nothing.
func TestReplayIsIdempotentOnRealRows(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)

	facts := []SecurityReplayFact{
		{Seq: 1, At: now, Action: "key_revoked", Target: factTargetNodeKey(id.NodeID, id.KeyID),
			RecordHash: strings.Repeat("e", 64)},
		{Seq: 2, At: now, Action: "node_revoked", Target: id.NodeID, RecordHash: strings.Repeat("f", 64)},
	}
	first, err := st.ReplaySecurityFacts(ctx, facts)
	if err != nil {
		t.Fatalf("first replay: %v", err)
	}
	if len(first.Applied) != 2 {
		t.Fatalf("first replay applied %v, want both facts", first.Applied)
	}
	if first.HighWater != 2 {
		t.Fatalf("high-water = %d, want 2", first.HighWater)
	}
	second, err := st.ReplaySecurityFacts(ctx, facts)
	if err != nil {
		t.Fatalf("second replay: %v", err)
	}
	if len(second.Applied) != 0 {
		t.Fatalf("second replay applied %v; replay must be idempotent", second.Applied)
	}
	if len(second.AlreadyCurrent) != 2 {
		t.Fatalf("second replay already-current = %v, want both facts", second.AlreadyCurrent)
	}
	// The durable high-water is what makes a RESUME possible after a restart: it survives in
	// the database, not in a session setting.
	var stored int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT last_seq FROM security_replay_state WHERE id = 1`).Scan(&stored); err != nil {
		t.Fatalf("read durable high-water: %v", err)
	}
	if stored != 2 {
		t.Fatalf("durable high-water = %d, want 2", stored)
	}
	t.Log("replay idempotent; durable high-water = 2")
}

// TestReplayResumesFromTheDurableHighWater proves an INTERRUPTED run resumes rather than
// starting over. This is what makes replay safe to run behind a restart, which is exactly the
// situation a restore creates.
func TestReplayResumesFromTheDurableHighWater(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)

	// Run 1 applies only the first fact, as an interrupted run would.
	firstBatch := []SecurityReplayFact{
		{Seq: 1, At: now, Action: "key_revoked", Target: factTargetNodeKey(id.NodeID, id.KeyID),
			RecordHash: strings.Repeat("1", 64)},
	}
	if _, err := st.ReplaySecurityFacts(ctx, firstBatch); err != nil {
		t.Fatalf("first batch: %v", err)
	}

	// Run 2 is handed the whole set again, as a resumed run would be.
	all := append(firstBatch, SecurityReplayFact{
		Seq: 2, At: now, Action: "node_revoked", Target: id.NodeID, RecordHash: strings.Repeat("2", 64),
	})
	report, err := st.ReplaySecurityFacts(ctx, all)
	if err != nil {
		t.Fatalf("resumed batch: %v", err)
	}
	if len(report.AlreadyCurrent) != 1 || len(report.Applied) != 1 || report.Applied[0] != 2 {
		t.Fatalf("resumed run already-current=%v applied=%v, want [1] / [2]",
			report.AlreadyCurrent, report.Applied)
	}
	t.Log("resumed run skipped the durable fact and applied only the new one")
}

// TestReplayAuditsEveryAppliedFact keeps the recovery reconstructible: an operator must be
// able to say afterwards which facts were re-applied, from the database alone.
func TestReplayAuditsEveryAppliedFact(t *testing.T) {
	st := requirePostgres(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	id := testEnroll(t, st, NodeClassLinuxVPS, now)

	if _, err := st.ReplaySecurityFacts(ctx, []SecurityReplayFact{
		{Seq: 1, At: now, Action: "key_revoked", Target: factTargetNodeKey(id.NodeID, id.KeyID),
			RecordHash: strings.Repeat("3", 64)},
	}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	var audited int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM admin_audit
		 WHERE actor = 'recovery-replay' AND action = 'security_fact_replay' AND result = 'ok'
		   AND detail LIKE 'outcome=applied ledger_seq=1 %'`).Scan(&audited); err != nil {
		t.Fatalf("count replay audit: %v", err)
	}
	if audited != 1 {
		t.Fatalf("replay audit rows = %d, want exactly 1", audited)
	}
	t.Log("replay recorded one audit row naming the ledger sequence")
}

// TestSecurityFactTargetRoundTrip pins the encoding and the refusal to guess.
func TestSecurityFactTargetRoundTrip(t *testing.T) {
	encoded := factTargetNodeKey("node-1", "key-abc")
	if encoded != "v2|key=key-abc|node=node-1" {
		t.Fatalf("encoded = %q (field order must be stable: it is compared byte-for-byte "+
			"against ledger records)", encoded)
	}
	parsed := ParseSecurityFactTarget(encoded)
	if !parsed.Precise() || parsed.Node != "node-1" || parsed.Key != "key-abc" {
		t.Fatalf("parsed = %+v", parsed)
	}

	// A bare id is v1: recognised, not precise.
	bare := ParseSecurityFactTarget("node-1")
	if bare.Precise() || bare.Version != "v1" || bare.Subject != "node-1" {
		t.Fatalf("bare id parsed as %+v; it must stay a v1 fact", bare)
	}

	// A v2-looking value this reader cannot understand must degrade to v1, never be acted on.
	for _, raw := range []string{"v2|node=node-1|unknown=x", "v2|garbage", "v2|node"} {
		got := ParseSecurityFactTarget(raw)
		if got.Precise() {
			t.Fatalf("%q parsed as a precise target: %+v; an unparseable authority record must "+
				"never be acted on", raw, got)
		}
	}

	// A separator inside a component is refused, and the producer degrades to a v1 fact
	// rather than writing an ambiguous one.
	if got := factTargetNodeKey("node|1", "key-abc"); got != "node|1" {
		t.Fatalf("an ambiguous target was encoded as %q; it must degrade to the bare id", got)
	}
}

// TestLedgerFactVocabularyAcceptsTheV2Targets proves the external ledger's closed vocabulary
// still accepts these facts: the target encoding changes WHAT is recorded, never WHICH actions
// exist.
func TestLedgerFactVocabularyAcceptsTheV2Targets(t *testing.T) {
	for _, kind := range []string{"key_revoked", "enroll_token_revoked", "node_revoked"} {
		if _, ok := ledger.StoreFactKinds[kind]; !ok {
			t.Fatalf("ledger has no external mapping for %q; an unmapped kind fails closed and "+
				"would roll back every real revocation", kind)
		}
	}
}
