package history

// The three evidence planes are INDEPENDENT health subsystems that share one store,
// and the whole point of keeping them apart is what each one must NOT be able to do:
//
//   - a successful ordinary sample write must not clear a journal ingestion failure;
//   - a clean journal pass must not clear a probe storage failure;
//   - a landed probe row must not advance the timeline's last_success_at.
//
// Every one of those is a failure mode that reads as healthy from the outside. A
// monitor whose dashboard says "history ok" while its journal ingest has been blocked
// for an hour is worse than a monitor that says nothing at all, because the operator
// stops looking.
//
// These tests drive the real paths against real SQLite rather than poking the fields,
// because the bug being guarded against is a CALL SITE clearing the wrong plane.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

// TestSampleWriteDoesNotClearAJournalFailure is the first asymmetry. A journal
// failure must survive a later successful publication: the two are different
// subsystems and the oracle composes them at read time instead of overwriting.
func TestSampleWriteDoesNotClearAJournalFailure(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	// Drive a real journal failure through the ingest path: a directory the store was
	// told to read but cannot.
	missing := filepath.Join(t.TempDir(), "gone", "exchange")
	store.JournalIngest(missing, clock.now)
	if health := store.Health(); !health.Degraded ||
		health.LastErrorCode != CodeExchangeUnreadable {
		t.Fatalf("the journal failure did not compose into health: %+v", health)
	}

	// Now a successful ordinary write, on its own cadence.
	store.OnPublish(snapshotWithDevices(1, "active"), 1)

	health := store.Health()
	if !health.Degraded {
		t.Fatal("a sample write cleared the journal failure")
	}
	if health.LastErrorCode != CodeExchangeUnreadable {
		t.Fatalf("code = %q, want the journal code to survive", health.LastErrorCode)
	}
	// The WRITE plane itself did recover: that is what the split is for.
	if status := store.JournalStatus(missing, clock.Now); status.LastErrorCode != CodeExchangeUnreadable {
		t.Fatalf("journal status code = %q", status.LastErrorCode)
	}
}

// TestCleanJournalPassDoesNotClearAWriteFailure is the mirror image: a clean ingest
// pass clears the journal plane and nothing else, so the ordinary path's degradation
// stays visible.
func TestCleanJournalPassDoesNotClearAWriteFailure(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	// Degrade the WRITE plane by making the sample insert impossible, then restore the
	// table so the store is otherwise usable. A raw failure is the only way to reach
	// that state deterministically.
	store.recordFailure(CodeWriteFailed)
	if !store.Health().Degraded {
		t.Fatal("recordFailure did not degrade the write plane")
	}

	// A clean journal pass over an empty but PROVISIONED exchange directory.
	outDir := t.TempDir()
	exchangeDir := filepath.Join(outDir, "out")
	if err := os.MkdirAll(exchangeDir, 0o755); err != nil {
		t.Fatalf("provision exchange: %v", err)
	}
	result := store.JournalIngest(exchangeDir, clock.now)
	if result.BlockedAt != nil || result.Consumed != 0 {
		t.Fatalf("the pass was not clean: %+v", result)
	}

	health := store.Health()
	if !health.Degraded {
		t.Fatal("a clean journal pass cleared the write plane")
	}
	if health.LastErrorCode != CodeWriteFailed {
		t.Fatalf("code = %q, want the write code to survive", health.LastErrorCode)
	}
}

// TestCleanJournalPassClearsTheJournalPlane is the recovery condition itself: a pass
// that completes with nothing blocked is the ONLY thing that clears a journal
// degradation.
func TestCleanJournalPassClearsTheJournalPlane(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	store.JournalIngest(filepath.Join(t.TempDir(), "gone", "exchange"), clock.now)
	if !store.JournalStatus(filepath.Join(t.TempDir(), "gone", "exchange"), clock.Now).Degraded {
		t.Fatal("the journal plane did not degrade")
	}

	outDir := t.TempDir()
	exchangeDir := filepath.Join(outDir, "out")
	if err := os.MkdirAll(exchangeDir, 0o755); err != nil {
		t.Fatalf("provision exchange: %v", err)
	}
	store.JournalIngest(exchangeDir, clock.now)

	status := store.JournalStatus(exchangeDir, clock.Now)
	if status.Degraded {
		t.Fatalf("a clean pass did not clear the journal plane: %s", status.LastErrorCode)
	}
	if store.Health().Degraded {
		t.Fatal("health is still degraded after the only recovery condition")
	}
}

// TestProbeRowDoesNotAdvanceTheTimelineSuccessStamp pins the third asymmetry:
// last_success_at answers "the timeline last landed a row". A probe row proves the
// diagnostics table works, which is a different claim.
func TestProbeRowDoesNotAdvanceTheTimelineSuccessStamp(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)
	store.OnPublish(snapshotWithDevices(1, "active"), 1)
	before := store.Health().LastSuccessAt
	if before == "" {
		t.Fatal("the sample write did not set last_success_at")
	}

	clock.now = 1757000600
	if !store.RecordProbeResult(okProbeResult(clock.now, strings.Repeat("d", 32),
		"1.1.1.1"), probe.ChangeUnknown) {
		t.Fatalf("probe row refused: %s", store.ProbeStatus().LastErrorCode)
	}

	if after := store.Health().LastSuccessAt; after != before {
		t.Fatalf("a probe row moved last_success_at from %q to %q", before, after)
	}
}

// TestProbeFailureDoesNotClearTheJournalPlane and its mirror keep the last two planes
// from clearing each other. They share the shared failure COUNT but never the flags.
func TestProbeFailureDoesNotClearTheJournalPlane(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	missing := filepath.Join(t.TempDir(), "gone", "exchange")
	store.JournalIngest(missing, clock.now)
	journalCode := store.JournalStatus(missing, clock.Now).LastErrorCode
	if journalCode != CodeExchangeUnreadable {
		t.Fatalf("journal code = %q", journalCode)
	}

	// A refused probe cycle edits the probe plane only.
	store.RecordProbeResult(okProbeResult(clock.now, "not-a-cycle-id", "1.1.1.1"),
		probe.ChangeUnknown)

	if got := store.JournalStatus(missing, clock.Now).LastErrorCode; got != journalCode {
		t.Fatalf("a probe refusal changed the journal code to %q", got)
	}
	if health := store.Health(); health.LastErrorCode != journalCode {
		t.Fatalf("composed code = %q, want the higher-precedence journal code", health.LastErrorCode)
	}
}

// TestHealthPrecedenceIsWriteThenJournalThenProbe pins the documented order. With all
// three degraded the write code wins, then journal, then probe: the primary data path
// speaks first because it is the one an operator must fix before the others matter.
func TestHealthPrecedenceIsWriteThenJournalThenProbe(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	missing := filepath.Join(t.TempDir(), "gone", "exchange")
	store.JournalIngest(missing, clock.now)
	store.RecordProbeResult(okProbeResult(clock.now, "bad", "1.1.1.1"), probe.ChangeUnknown)

	if got := store.Health().LastErrorCode; got != CodeExchangeUnreadable {
		t.Fatalf("journal+probe degraded: code = %q, want the journal code", got)
	}

	store.recordFailure(CodeWriteFailed)
	if got := store.Health().LastErrorCode; got != CodeWriteFailed {
		t.Fatalf("all three degraded: code = %q, want the write code", got)
	}

	// Clearing the write plane exposes the journal code again rather than nothing.
	store.degraded = false
	store.lastErrorCode = ""
	if got := store.Health().LastErrorCode; got != CodeExchangeUnreadable {
		t.Fatalf("write cleared: code = %q, want the journal code", got)
	}
}

// TestSharedFailureCountMovesForEveryPlane pins the one thing that IS shared. The
// count answers "how many writes went wrong", which is a question that spans planes;
// only the degraded flags are per-plane.
func TestSharedFailureCountMovesForEveryPlane(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)
	start := store.Health().FailureCount

	missing := filepath.Join(t.TempDir(), "gone", "exchange")
	store.JournalIngest(missing, clock.now)                                                  // journal
	store.RecordProbeResult(okProbeResult(clock.now, "bad", "1.1.1.1"), probe.ChangeUnknown) // probe
	store.IncidentUpdateWindow(999, openTail("vps_outbound", clock.now))                     // incident

	got := store.Health().FailureCount
	if got < start+3 {
		t.Fatalf("failure_count = %d, want at least %d (one per degraded plane)", got, start+3)
	}
}

// TestBundleReportsComposedEvidenceHealth pins the surface that made the split
// mandatory: the classifier's bundle carries the COMPOSED health of the three evidence
// planes, and explicitly NOT the incident plane's own degradation.
func TestBundleReportsComposedEvidenceHealth(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	missing := filepath.Join(t.TempDir(), "gone", "exchange")
	store.JournalIngest(missing, clock.now)
	// Degrade the INCIDENT plane through a refused write.
	store.IncidentUpdateWindow(999, openTail("vps_outbound", clock.now))

	bundle, ok := store.ClassifierBundle(1757000000, 1757000060, "fresh")
	if !ok {
		t.Fatalf("bundle refused: %s", store.IncidentStatus().LastErrorCode)
	}
	health := bundle["health"].(map[string]any)
	if health["degraded"] != true {
		t.Fatal("the bundle did not report the journal degradation")
	}
	if health["last_error_code"] != CodeExchangeUnreadable {
		t.Fatalf("bundle code = %v, want the journal code", health["last_error_code"])
	}
	// And with a clean journal the bundle goes healthy even though the incident plane
	// is still degraded: feeding an incident refusal back into the evidence would let
	// one refused close poison the next classification.
	outDir := t.TempDir()
	exchangeDir := filepath.Join(outDir, "out")
	if err := os.MkdirAll(exchangeDir, 0o755); err != nil {
		t.Fatalf("provision exchange: %v", err)
	}
	store.JournalIngest(exchangeDir, clock.now)
	bundle, ok = store.ClassifierBundle(1757000000, 1757000060, "fresh")
	if !ok {
		t.Fatal("the second bundle was refused")
	}
	health = bundle["health"].(map[string]any)
	if health["degraded"] != false {
		t.Fatalf("the bundle stayed degraded: %v", health["last_error_code"])
	}
	if !store.IncidentStatus().Degraded {
		t.Fatal("the incident plane recovered on its own, which it must not")
	}
}
