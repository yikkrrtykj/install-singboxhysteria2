//go:build linux || windows || darwin

package store

// E2 — DISK PRESSURE ENFORCEMENT, PROVEN ON THE REAL INGEST PATHS.
//
// The measurement and the ladder already existed and were already reported. What did not exist
// was any behaviour: the three ladder flags were computed into a struct that nothing read. These
// tests are about what the serving path DOES when the volume is at the emergency rung, and —
// just as important — what it does NOT do at the lower rungs.
//
// WHY THE GATE IS DRIVEN, NOT THE FILESYSTEM
// ------------------------------------------
// Filling a real volume to 95 % inside a test suite would damage the machine running it, and a
// test that could only run on a doomed host would never run at all. The gate is therefore a
// function the Center installs at startup (see cmd/um-center/main.go), and the tests replace that
// function. The assertion is not "the gate returns emergency" — that is already covered by the
// management package's ladder tests — but "the ingest paths, given an emergency verdict, write
// nothing, advance nothing, ACK nothing, and append nothing to the security ledger".

import (
	"errors"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
)

// File: disk_pressure_gate_test.go

// TestIngestRefusedAtTheEmergencyRung is the core assertion: a node's report is REFUSED, and
// nothing at all is durable afterwards.
func TestIngestRefusedAtTheEmergencyRung(t *testing.T) {
	f := newIngestFixture(t)
	f.store.SetIngestGateForTest(func() PressureClass { return PressureEmergency })
	t.Cleanup(func() { f.store.SetIngestGateForTest(nil) })

	prechecks := 0
	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("m", 32), Seq: 1, Fingerprint: "fp-emergency"}
	_, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-emergency",
		func(*Tx) error { prechecks++; return nil }, f.snapshotApply("report-emergency", &runs))

	if err == nil {
		t.Fatal("ingest succeeded while the volume was at the emergency rung; the ladder is " +
			"reported but not enforced")
	}
	if !IsIngestRefused(err) {
		t.Fatalf("the failure is not identifiable as a pressure refusal, so a node cannot tell "+
			"it apart from a validation failure: %v", err)
	}
	// A refusal BEFORE the transaction opens must leave every trace untouched. The three counts
	// below are the difference between "refused" and "refused after doing work".
	if prechecks != 0 || runs != 0 {
		t.Fatalf("the refusal happened after starting the attempt: prechecks=%d payload=%d. "+
			"A refused write must cost nothing", prechecks, runs)
	}
	var snapshots, boots int
	if qerr := f.store.DBForTest().QueryRowContext(f.ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1`, f.id.NodeID).Scan(&snapshots); qerr != nil {
		t.Fatalf("count snapshots: %v", qerr)
	}
	if qerr := f.store.DBForTest().QueryRowContext(f.ctx,
		`SELECT count(*) FROM node_boot WHERE node_id = $1`, f.id.NodeID).Scan(&boots); qerr != nil {
		t.Fatalf("count node_boot: %v", qerr)
	}
	if snapshots != 0 {
		t.Fatalf("%d snapshot row(s) were stored despite the refusal", snapshots)
	}
	if boots != 0 {
		t.Fatal("the high-water advanced despite the refusal; the node would receive an ACK for a " +
			"report that was never written")
	}
	t.Logf("emergency rung refused the report before any write: %v", err)
}

// TestTransportAlsoRefusedAtTheEmergencyRung covers the other production entry point.
func TestTransportAlsoRefusedAtTheEmergencyRung(t *testing.T) {
	f := newIngestFixture(t)
	f.store.SetIngestGateForTest(func() PressureClass { return PressureEmergency })
	t.Cleanup(func() { f.store.SetIngestGateForTest(nil) })

	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("n", 32), Seq: 1, Fingerprint: "fp-em-transport"}
	res, err := f.store.ApplyTransport(f.ctx, f.id.NodeID, attempt, "fp-em-transport",
		func(*Tx) error { runs++; return nil })
	if err == nil {
		t.Fatalf("transport succeeded at the emergency rung (result %+v)", res)
	}
	if !IsIngestRefused(err) {
		t.Fatalf("transport failure is not a pressure refusal: %v", err)
	}
	if runs != 0 {
		t.Fatalf("the transport payload ran %d time(s) despite the refusal", runs)
	}
	if _, berr := f.store.GetBoot(f.ctx, f.id.NodeID); berr == nil {
		t.Fatal("the high-water was written despite the refusal")
	}
}

// TestEmergencyRefusalAppendsNothingToTheLedger proves the pressure path cannot be used to skip a
// security fact — and, more importantly, that it does not disable ledger durability to make room.
func TestEmergencyRefusalAppendsNothingToTheLedger(t *testing.T) {
	f := newIngestFixture(t)
	// Establish a real high-water at generation 1 so the next attempt is an audit gap, which is
	// the ingest path that appends a security fact.
	runs := 0
	first := protocol.Attempt{Gen: 1, BootID: strings.Repeat("o", 32), Seq: 1, Fingerprint: "fp-led-1"}
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, first, "fp-led-1",
		func(*Tx) error { return nil }, f.snapshotApply("report-led-1", &runs)); err != nil {
		t.Fatalf("seed ingest: %v", err)
	}

	ledgerPath := t.TempDir() + "/pressure-ledger.jsonl"
	lg, err := ledger.Open(ledgerPath)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	f.store.SetLedgerAppender(lg)
	t.Cleanup(func() { f.store.SetLedgerAppender(nil) })
	f.store.SetIngestGateForTest(func() PressureClass { return PressureEmergency })
	t.Cleanup(func() { f.store.SetIngestGateForTest(nil) })

	gapRuns := 0
	second := protocol.Attempt{Gen: 3, BootID: strings.Repeat("o", 32), Seq: 1, Fingerprint: "fp-led-3"}
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, second, "fp-led-3",
		func(*Tx) error { return nil }, f.snapshotApply("report-led-3", &gapRuns)); !IsIngestRefused(err) {
		t.Fatalf("an audit-gap ingest was not refused under pressure: %v", err)
	}
	if facts := len(readLedgerLines(t, ledgerPath)); facts != 0 {
		t.Fatalf("a refused ingest appended %d security fact(s) to the independent ledger; the "+
			"pressure path must not touch the authority", facts)
	}
	if err := lg.Verify(); err != nil {
		t.Fatalf("ledger does not verify: %v", err)
	}
}

// TestLowerRungsDoNotRefuse is the assertion that keeps the enforcement honest.
//
// At 70/80/90 % the contract does NOT authorise refusing ingest: it degrades query granularity
// and stops producing summaries. Turning those rungs into a refusal would be a behaviour change
// nobody approved, and it would look like enforcement while doing something else. This test pins
// that the lower rungs admit the write, so the emergency rung is the only refusal.
func TestLowerRungsDoNotRefuse(t *testing.T) {
	for _, class := range []PressureClass{
		PressureUnknown, PressureNormal, PressureWarning, PressureDegrade, PressureStopSummaries,
	} {
		t.Run(string(class), func(t *testing.T) {
			f := newIngestFixture(t)
			f.store.SetIngestGateForTest(func() PressureClass { return class })
			t.Cleanup(func() { f.store.SetIngestGateForTest(nil) })

			runs := 0
			attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("p", 32), Seq: 1,
				Fingerprint: "fp-" + string(class)}
			if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-"+string(class),
				func(*Tx) error { return nil }, f.snapshotApply("report-"+string(class), &runs)); err != nil {
				t.Fatalf("ingest was refused at the %q rung (%v); only the emergency rung may "+
					"refuse, and the contract does not authorise a refusal here", class, err)
			}
			if runs != 1 {
				t.Fatalf("payload ran %d time(s) at the %q rung", runs, class)
			}
		})
	}
}

// TestUnknownPressureAdmitsButIsNotAnAllClear pins the semantics of "not measured".
//
// `unknown` must ADMIT writes — refusing traffic because the operator did not configure a volume
// size would turn a missing setting into an outage — but it must never be reported as `normal`.
// The second half of that claim lives in the management package; here the admission is asserted.
func TestUnknownPressureAdmitsButIsNotAnAllClear(t *testing.T) {
	f := newIngestFixture(t)
	f.store.SetIngestGateForTest(func() PressureClass { return PressureUnknown })
	t.Cleanup(func() { f.store.SetIngestGateForTest(nil) })

	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("q", 32), Seq: 1, Fingerprint: "fp-unknown"}
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-unknown",
		func(*Tx) error { return nil }, f.snapshotApply("report-unknown", &runs)); err != nil {
		t.Fatalf("an unconfigured volume size refused ingest (%v); a missing denominator must "+
			"not become an outage", err)
	}
	if PressureUnknown == PressureNormal {
		t.Fatal("unknown and normal collapsed into one value")
	}
}

// TestNoGateMeansNoRefusal documents the default for the SQLite compatibility path and for tests:
// the absence of a gate is not a refusal.
func TestNoGateMeansNoRefusal(t *testing.T) {
	f := newIngestFixture(t)
	f.store.SetIngestGateForTest(nil)
	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("r", 32), Seq: 1, Fingerprint: "fp-nogate"}
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-nogate",
		func(*Tx) error { return nil }, f.snapshotApply("report-nogate", &runs)); err != nil {
		t.Fatalf("ingest failed with no gate installed: %v", err)
	}
}

// TestPressureRefusalIsRetryableNotPermanent proves a refused report is still the node's to keep.
//
// The refusal must be recoverable: after pressure drops, the SAME attempt must be accepted. If
// the refusal had consumed anything (a dedupe row, a sequence slot), the retry would be rejected
// as a duplicate or a replay and the report would be lost — which is precisely the silent data
// loss the "keep it in the spool" rule exists to avoid.
func TestPressureRefusalIsRetryableNotPermanent(t *testing.T) {
	f := newIngestFixture(t)
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("s", 32), Seq: 1, Fingerprint: "fp-retryable"}

	f.store.SetIngestGateForTest(func() PressureClass { return PressureEmergency })
	runs := 0
	if _, _, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-retryable",
		func(*Tx) error { return nil }, f.snapshotApply("report-retryable", &runs)); !IsIngestRefused(err) {
		t.Fatalf("expected a pressure refusal: %v", err)
	}

	// Pressure clears; the node retries the SAME report.
	f.store.SetIngestGateForTest(func() PressureClass { return PressureNormal })
	res, disp, err := f.store.ApplyIngest(f.ctx, f.id.NodeID, attempt, "fp-retryable",
		func(*Tx) error { return nil }, f.snapshotApply("report-retryable", &runs))
	if err != nil {
		t.Fatalf("the retry after pressure cleared was rejected (%v); a pressure refusal must "+
			"cost the node nothing, or the report is silently lost", err)
	}
	if res.Outcome != protocol.Accepted || disp != DispositionAccepted {
		t.Fatalf("retry outcome = %+v/%q, want accepted/accepted", res.Outcome, disp)
	}
	var stored int
	if err := f.store.DBForTest().QueryRowContext(f.ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1 AND report_id = 'report-retryable'`,
		f.id.NodeID).Scan(&stored); err != nil {
		t.Fatalf("count: %v", err)
	}
	if stored != 1 {
		t.Fatalf("the retried report was stored %d time(s), want 1", stored)
	}
	t.Log("a refused report was accepted unchanged once pressure cleared")
}

// TestPressureClassVocabularyMatchesManagement keeps the two closed vocabularies identical.
//
// The store cannot import the management package (that would invert the dependency), so the
// strings are duplicated. A drift would mean the Center's gate returns a class the store does not
// recognise — which, because only `emergency` refuses, would silently disable enforcement while
// every unit test on both sides kept passing.
func TestPressureClassVocabularyMatchesManagement(t *testing.T) {
	expected := map[PressureClass]bool{
		"unknown": true, "normal": true, "warning": true,
		"degrade": true, "stop_summaries": true, "emergency": true,
	}
	actual := map[PressureClass]bool{
		PressureUnknown: true, PressureNormal: true, PressureWarning: true,
		PressureDegrade: true, PressureStopSummaries: true, PressureEmergency: true,
	}
	if len(actual) != len(expected) {
		t.Fatalf("store declares %d classes, want %d", len(actual), len(expected))
	}
	for class := range expected {
		if !actual[class] {
			t.Fatalf("store is missing the %q class; the Center's gate would return a value the "+
				"store does not recognise, silently disabling enforcement", class)
		}
	}
}

// TestIngestRefusedErrorIsNotAValidationFailure keeps the refusal distinguishable, so a node is
// told "retry later" rather than "your request was invalid" (which the agent would drop).
func TestIngestRefusedErrorIsNotAValidationFailure(t *testing.T) {
	err := &IngestRefusedError{Class: PressureEmergency, Reason: "test"}
	if !errors.Is(err, err) {
		t.Fatal("the refusal does not identify itself")
	}
	if !IsIngestRefused(err) {
		t.Fatal("IsIngestRefused does not recognise its own error")
	}
	if IsIngestRefused(errors.New("some other failure")) {
		t.Fatal("IsIngestRefused matched an unrelated error")
	}
	if !strings.Contains(err.Error(), "remains the node's responsibility to retry") {
		t.Fatalf("the message does not tell the operator the data is safe: %v", err)
	}
}
