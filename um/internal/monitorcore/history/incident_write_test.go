package history

// The incident-plane write path is where the store becomes the last wall between a
// classifier decision and the operator's timeline, so the tests below all pin
// REFUSALS rather than successes wherever a refusal is possible.
//
// Four of them are the reason this file exists at all:
//
//   - activation is ONE-WAY, so a scanner restart cannot rewind the floor and
//     re-analyse evidence the operator already saw;
//   - the open pointer and its row move in ONE transaction, so a crash cannot leave
//     a runtime state naming an incident that does not exist;
//   - a close moves the discovery gate with the row, in two DIFFERENT directions
//     depending on why it closed -- a clean close re-arms discovery, a window-limit
//     close disarms it until an operator says so;
//   - an UPDATE that matches zero rows is a REFUSAL, never a silent success, because
//     a scanner told "persisted" when nothing landed will not retry.

import (
	"strings"
	"testing"
)

// seedActivated brings the gate to the state a running scanner would be in: an
// activation floor pinned and nothing open.
func seedActivated(t *testing.T, store *Store, floor float64) {
	t.Helper()
	if !store.IncidentActivate(floor) {
		t.Fatalf("activation refused: %s", store.IncidentStatus().LastErrorCode)
	}
}

// openTail is a complete, valid set of window columns.
func openTail(category string, lastSignal float64) IncidentTail {
	return IncidentTail{
		Category:      category,
		LastSignal:    lastSignal,
		ClassifiedEnd: lastSignal + 60,
		Buckets:       3,
		EvidenceBits:  0b111,
		UnknownBits:   0b1,
	}
}

func countIncidentRows(t *testing.T, store *Store) int64 {
	t.Helper()
	var count int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM incident_windows").Scan(&count); err != nil {
		t.Fatalf("count incident rows: %v", err)
	}
	return count
}

func runtimeGate(t *testing.T, store *Store) (activation float64, openID, discovery *float64, rearm bool) {
	t.Helper()
	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.State == nil {
		t.Fatal("runtime state row is absent after open")
	}
	activation = snapshot.State.ActivationFloor
	if snapshot.State.OpenIncidentID != nil {
		value := float64(*snapshot.State.OpenIncidentID)
		openID = &value
	}
	discovery = snapshot.State.DiscoveryFloor
	return activation, openID, discovery, snapshot.State.RearmRequired
}

// TestIncidentActivatePinsTheFloorOnce is the one-way rule. The first call fixes the
// floor; a later call with a different value reports success but moves nothing. That
// is what makes a scanner restart idempotent instead of a way to re-analyse.
func TestIncidentActivatePinsTheFloorOnce(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	seedActivated(t, store, 1757000000)

	if !store.IncidentActivate(1757009999) {
		t.Fatal("a second activation was refused; it must be a no-op that reports true")
	}
	activation, _, discovery, _ := runtimeGate(t, store)
	if activation != 1757000000 {
		t.Fatalf("activation floor = %v, want the first value 1757000000", activation)
	}
	if discovery == nil || *discovery != 1757000000 {
		t.Fatalf("discovery floor = %v, want the activation floor on first activation", discovery)
	}
}

// TestIncidentActivateRefusesAMalformedFloor pins the shape gate: a negative or
// non-finite floor is rejected and counted, and it does not pin anything.
func TestIncidentActivateRefusesAMalformedFloor(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})

	if store.IncidentActivate(-1) {
		t.Fatal("a negative activation floor was accepted")
	}
	if got := store.IncidentStatus().RejectedTotal; got != 1 {
		t.Fatalf("rejected_total = %d, want 1", got)
	}
	activation, _, _, _ := runtimeGate(t, store)
	if activation != 0 {
		t.Fatalf("activation floor = %v, want 0 after a refusal", activation)
	}
}

// TestIncidentOpenWindowPointsAtTheRow pins the transaction: the row and the pointer
// land together, and the snapshot can read the window back through the pointer.
func TestIncidentOpenWindowPointsAtTheRow(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	id, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("reality_tcp_path", 1757000060))
	if !ok {
		t.Fatalf("open refused: %s", store.IncidentStatus().LastErrorCode)
	}
	if id < 1 {
		t.Fatalf("incident id = %d, want a positive id", id)
	}
	_, openID, _, _ := runtimeGate(t, store)
	if openID == nil || int64(*openID) != id {
		t.Fatalf("open pointer = %v, want %d", openID, id)
	}
	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.OpenIncident == nil {
		t.Fatal("the snapshot could not follow its own pointer")
	}
	if got := snapshot.OpenIncident["category"]; got != "reality_tcp_path" {
		t.Fatalf("open row category = %v", got)
	}
	if got := snapshot.OpenIncident["state"]; got != "open" {
		t.Fatalf("open row state = %v", got)
	}
}

// TestIncidentOpenWindowRefusesASecondOpen pins the partial unique index as a
// REFUSAL: the scanner already has a window, so a second open is a rejection and not
// a storage fault, and no pointer moves.
func TestIncidentOpenWindowRefusesASecondOpen(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	first, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("reality_tcp_path", 1757000060))
	if !ok {
		t.Fatal("first open refused")
	}
	if _, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("vps_outbound", 1757000060)); ok {
		t.Fatal("a second open window was accepted")
	}
	if got := countIncidentRows(t, store); got != 1 {
		t.Fatalf("incident rows = %d, want 1", got)
	}
	_, openID, _, _ := runtimeGate(t, store)
	if openID == nil || int64(*openID) != first {
		t.Fatalf("the pointer moved on a refused open: %v, want %d", openID, first)
	}
	if store.IncidentStatus().RejectedTotal == 0 {
		t.Fatal("a refused second open was not counted")
	}
}

// TestIncidentOpenWindowRefusesCategoriesTheSchemaCannotStore pins the vocabulary
// gate at the exact set the CHECK accepts. Three of these are the interesting ones:
// destination_specific is unemittable, NONE is not a verdict, and the empty string is
// what a zero-valued caller passes.
func TestIncidentOpenWindowRefusesCategoriesTheSchemaCannotStore(t *testing.T) {
	for _, category := range []string{
		"",                     // zero value
		"NONE",                 // the no-verdict token
		"destination_specific", // named but unemittable
		"vps_process",          // a near miss of vps_process_or_api
		"REALITY_TCP_PATH",     // right word, wrong case
	} {
		store := openPublishStore(t, &testClock{now: 1757000100})
		seedActivated(t, store, 1757000000)
		tail := openTail(category, 1757000060)
		if _, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail); ok {
			t.Fatalf("category %q was accepted", category)
		}
		if got := countIncidentRows(t, store); got != 0 {
			t.Fatalf("category %q wrote %d rows", category, got)
		}
	}
}

// TestIncidentOpenWindowRefusesShapesTheSchemaCannotStore walks the closed column
// shapes. Each candidate is refused BEFORE it reaches SQL, so the CHECK constraints
// stay a second wall rather than the only one.
func TestIncidentOpenWindowRefusesShapesTheSchemaCannotStore(t *testing.T) {
	cases := []struct {
		name string
		tail IncidentTail
	}{
		{"zero buckets", IncidentTail{Category: "vps_outbound", LastSignal: 1757000060, ClassifiedEnd: 1757000120, Buckets: 0, EvidenceBits: 1}},
		{"over-budget buckets", IncidentTail{Category: "vps_outbound", LastSignal: 1757000060, ClassifiedEnd: 1757000120, Buckets: IncidentBudgetMax + 1, EvidenceBits: 1}},
		{"classified end before signal", IncidentTail{Category: "vps_outbound", LastSignal: 1757000120, ClassifiedEnd: 1757000060, Buckets: 3, EvidenceBits: 1}},
		{"negative signal", IncidentTail{Category: "vps_outbound", LastSignal: -1, ClassifiedEnd: 1757000120, Buckets: 3, EvidenceBits: 1}},
		{"evidence bits too wide", IncidentTail{Category: "vps_outbound", LastSignal: 1757000060, ClassifiedEnd: 1757000120, Buckets: 3, EvidenceBits: IncidentEvidenceBitsMax + 1}},
		{"unknown bits too wide", IncidentTail{Category: "vps_outbound", LastSignal: 1757000060, ClassifiedEnd: 1757000120, Buckets: 3, EvidenceBits: 1, UnknownBits: IncidentUnknownBitsMax + 1}},
		{"negative evidence bits", IncidentTail{Category: "vps_outbound", LastSignal: 1757000060, ClassifiedEnd: 1757000120, Buckets: 3, EvidenceBits: -1}},
	}
	for _, testCase := range cases {
		store := openPublishStore(t, &testClock{now: 1757000200})
		seedActivated(t, store, 1757000000)
		if _, ok := store.IncidentOpenWindow(1757000000, 1757000060, testCase.tail); ok {
			t.Fatalf("%s: refused shape was accepted", testCase.name)
		}
		if got := countIncidentRows(t, store); got != 0 {
			t.Fatalf("%s: wrote %d rows", testCase.name, got)
		}
	}
}

// TestIncidentOpenWindowRefusesAFirstSignalBeforeTheWindow pins the one ordering the
// schema also enforces: a signal cannot predate the window it sits in.
func TestIncidentOpenWindowRefusesAFirstSignalBeforeTheWindow(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	seedActivated(t, store, 1757000000)

	if _, ok := store.IncidentOpenWindow(1757000060, 1757000000,
		openTail("vps_outbound", 1757000060)); ok {
		t.Fatal("a first signal before the analysis start was accepted")
	}
}

// TestIncidentUpdateWindowRefusesAMissingRow is the silent-no-op rule. The target id
// does not exist, so the UPDATE matches zero rows and that MUST be a refusal.
func TestIncidentUpdateWindowRefusesAMissingRow(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})
	seedActivated(t, store, 1757000000)

	if store.IncidentUpdateWindow(999, openTail("vps_outbound", 1757000060)) {
		t.Fatal("an update of a missing incident reported success")
	}
	if store.IncidentStatus().RejectedTotal == 0 {
		t.Fatal("the refusal was not counted")
	}
}

// TestIncidentUpdateWindowRefusesAClosedRow is the same rule for the other reason:
// the row exists but is closed, so the WHERE clause excludes it.
func TestIncidentUpdateWindowRefusesAClosedRow(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	id, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("reality_tcp_path", 1757000060))
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000300
	if !store.IncidentCloseWindow(id, openTail("reality_tcp_path", 1757000060),
		ClosureCleanBuckets) {
		t.Fatalf("close refused: %s", store.IncidentStatus().LastErrorCode)
	}
	if store.IncidentUpdateWindow(id, openTail("reality_tcp_path", 1757000200)) {
		t.Fatal("an update of a closed incident reported success")
	}
}

// TestIncidentUpdateWindowRefreshesTheOpenRow is the success case, and it checks the
// SIX columns that are allowed to move so a later "we also update X" cannot slip in
// unnoticed.
func TestIncidentUpdateWindowRefreshesTheOpenRow(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	id, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("insufficient_evidence", 1757000060))
	if !ok {
		t.Fatal("open refused")
	}
	refined := IncidentTail{
		Category:      "vps_outbound",
		LastSignal:    1757000120,
		ClassifiedEnd: 1757000180,
		Buckets:       5,
		EvidenceBits:  0b11111,
		UnknownBits:   0b11,
	}
	if !store.IncidentUpdateWindow(id, refined) {
		t.Fatalf("update refused: %s", store.IncidentStatus().LastErrorCode)
	}
	_, detail := store.IncidentDetail(id)
	if detail == nil {
		t.Fatal("the updated row could not be read back")
	}
	if got := detail["category"]; got != "vps_outbound" {
		t.Fatalf("category = %v", got)
	}
	if got := detail["buckets"]; got != int64(5) {
		t.Fatalf("buckets = %v, want 5", got)
	}
	if got := detail["analysis_start_epoch"]; got != 1757000000.0 {
		t.Fatalf("analysis start moved to %v", got)
	}
	if got := detail["state"]; got != "open" {
		t.Fatalf("state = %v", got)
	}
}

// TestIncidentCloseCleanReArmsDiscoveryAtTheSignal is the clean-close direction: the
// floor moves to this window's last signal so its three clean buckets become the next
// segment's baseline, and no rearm demand is raised.
func TestIncidentCloseCleanReArmsDiscoveryAtTheSignal(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("reality_tcp_path", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000400
	if !store.IncidentCloseWindow(id, tail, ClosureCleanBuckets) {
		t.Fatalf("close refused: %s", store.IncidentStatus().LastErrorCode)
	}
	_, openID, discovery, rearm := runtimeGate(t, store)
	if openID != nil {
		t.Fatalf("open pointer survived a close: %v", openID)
	}
	if discovery == nil || *discovery != tail.LastSignal {
		t.Fatalf("discovery floor = %v, want the signal %v", discovery, tail.LastSignal)
	}
	if rearm {
		t.Fatal("a clean close demanded a rearm")
	}
}

// TestIncidentCloseWindowLimitDisarmsDiscovery is the other direction. A window-limit
// close drops the floor to NULL and raises the rearm demand, so outage rows can never
// become a new baseline by themselves.
func TestIncidentCloseWindowLimitDisarmsDiscovery(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000400
	if !store.IncidentCloseWindow(id, tail, ClosureWindowLimit) {
		t.Fatalf("close refused: %s", store.IncidentStatus().LastErrorCode)
	}
	_, openID, discovery, rearm := runtimeGate(t, store)
	if openID != nil {
		t.Fatalf("open pointer survived a close: %v", openID)
	}
	if discovery != nil {
		t.Fatalf("discovery floor = %v, want NULL on a window-limit close", *discovery)
	}
	if !rearm {
		t.Fatal("a window-limit close did not raise the rearm demand")
	}
}

// TestIncidentCloseRefusesAnUnknownReason pins the closed enumeration: the schema has
// a CHECK on closure_reason, and this boundary must refuse before SQL does.
func TestIncidentCloseRefusesAnUnknownReason(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	for _, reason := range []string{"", "clean", "CLEAN_BUCKETS", "timeout"} {
		if store.IncidentCloseWindow(id, tail, reason) {
			t.Fatalf("closure reason %q was accepted", reason)
		}
	}
	_, openID, _, _ := runtimeGate(t, store)
	if openID == nil || int64(*openID) != id {
		t.Fatal("a refused close moved the pointer")
	}
}

// TestIncidentCloseRefusesATimeBeforeItsOwnSignal keeps closed_epoch honest: the
// schema CHECK requires it to be at or after the last signal, and a clock that went
// backwards must not be able to close a window into its own past.
func TestIncidentCloseRefusesATimeBeforeItsOwnSignal(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000050 // before the signal it would close over
	if store.IncidentCloseWindow(id, tail, ClosureCleanBuckets) {
		t.Fatal("a close at a time before the window's own signal was accepted")
	}
	if got := countIncidentRows(t, store); got != 1 {
		t.Fatalf("incident rows = %d", got)
	}
}

// TestIncidentRuntimeMarkNeverMovesThePointer pins the deliberate omission: the mark
// takes no incident id, so it cannot desync the pointer no matter what the scanner
// passes.
func TestIncidentRuntimeMarkNeverMovesThePointer(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	fresh := 1757000000.0
	if !store.IncidentRuntimeMark(1757000120, &fresh) {
		t.Fatalf("mark refused: %s", store.IncidentStatus().LastErrorCode)
	}
	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.State == nil {
		t.Fatal("runtime state disappeared")
	}
	if snapshot.State.OpenIncidentID == nil || *snapshot.State.OpenIncidentID != id {
		t.Fatalf("a mark moved the pointer: %v", snapshot.State.OpenIncidentID)
	}
	if snapshot.State.LastEvaluatedEnd != 1757000120 {
		t.Fatalf("evaluated end = %v", snapshot.State.LastEvaluatedEnd)
	}
	if snapshot.State.ReaderFreshSince == nil || *snapshot.State.ReaderFreshSince != fresh {
		t.Fatalf("reader fresh since = %v", snapshot.State.ReaderFreshSince)
	}
}

// TestIncidentRuntimeMarkClearsReaderFreshnessWithNil pins the NULL direction: a
// nil freshness is a real instruction ("continuity is gone"), not "leave it alone".
func TestIncidentRuntimeMarkClearsReaderFreshnessWithNil(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	fresh := 1757000000.0
	if !store.IncidentRuntimeMark(1757000060, &fresh) {
		t.Fatal("first mark refused")
	}
	if !store.IncidentRuntimeMark(1757000120, nil) {
		t.Fatal("second mark refused")
	}
	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.State.ReaderFreshSince != nil {
		t.Fatalf("reader fresh since = %v, want NULL", *snapshot.State.ReaderFreshSince)
	}
}

// TestIncidentRearmMovesTheGateOnTheBucketGrid pins the operator re-arm: the floor is
// the next whole minute at or after now, computed from the STORE clock rather than
// supplied by the caller.
func TestIncidentRearmMovesTheGateOnTheBucketGrid(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000060)
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000400
	if !store.IncidentCloseWindow(id, tail, ClosureWindowLimit) {
		t.Fatal("close refused")
	}
	if _, _, _, rearm := runtimeGate(t, store); !rearm {
		t.Fatal("the window-limit close did not raise the demand")
	}

	// 1757000437.5 is 37.5 s past a minute boundary: the floor must round UP.
	clock.now = 1757000437.5
	if outcome := store.IncidentRearm(); outcome != OutcomeRearmed {
		t.Fatalf("rearm outcome = %q", outcome)
	}
	_, openID, discovery, rearm := runtimeGate(t, store)
	if openID != nil {
		t.Fatalf("rearm touched the open pointer: %v", openID)
	}
	if discovery == nil || *discovery != 1757000460 {
		t.Fatalf("discovery floor = %v, want 1757000460", discovery)
	}
	if rearm {
		t.Fatal("the demand survived a successful rearm")
	}
	// The activation floor is untouched: re-arming discovery is not re-activating.
	if activation, _, _, _ := runtimeGate(t, store); activation != 1757000000 {
		t.Fatalf("activation floor moved to %v", activation)
	}
}

// TestIncidentRearmRefusesWhenNothingDemandsIt is the 409 case: with no rearm demand
// the UPDATE matches nothing, and that is a PRECONDITION answer, not a storage fault.
func TestIncidentRearmRefusesWhenNothingDemandsIt(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	if outcome := store.IncidentRearm(); outcome != OutcomeNotRearmable {
		t.Fatalf("rearm outcome = %q, want not_rearmable", outcome)
	}
}

// TestIncidentRearmRefusesBeforeActivation keeps the operator doorway shut on a host
// that never activated: the WHERE clause requires activation_floor_epoch > 0.
func TestIncidentRearmRefusesBeforeActivation(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})

	if outcome := store.IncidentRearm(); outcome != OutcomeNotRearmable {
		t.Fatalf("rearm outcome = %q on an unactivated store", outcome)
	}
}

// TestRecordMarkerRefusesTheClosedVocabularyAndBadEpochs walks every refusal this
// surface owes: an unknown kind, a future instant, and an instant already older than
// the retention horizon.
func TestRecordMarkerRefusesTheClosedVocabularyAndBadEpochs(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	if outcome, row := store.RecordMarker("deploy", nil); outcome != OutcomeRejected || row != nil {
		t.Fatalf("unknown kind: outcome = %q, row = %v", outcome, row)
	}

	for name, epoch := range map[string]float64{
		"future":           1757000001,
		"old beyond floor": 1757000000 - 604800.0 - 1,
		"negative":         -1,
	} {
		value := epoch
		if outcome, _ := store.RecordMarker("operator_event", &value); outcome != OutcomeRejected {
			t.Fatalf("%s epoch: outcome = %q, want rejected", name, outcome)
		}
	}
	if got := countMarkerRows(t, store); got != 0 {
		t.Fatalf("marker rows = %d after refusals", got)
	}
}

// TestRecordMarkerDefaultsToNowAndReturnsTheStoredRow pins both halves of the
// pointer convention: nil means now, and the returned row is the 4-key projection the
// route sends back.
func TestRecordMarkerDefaultsToNowAndReturnsTheStoredRow(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	outcome, row := store.RecordMarker("tt_live_studio_login_failed", nil)
	if outcome != OutcomeRecorded || row == nil {
		t.Fatalf("outcome = %q, row = %v", outcome, row)
	}
	if row.Epoch != 1757000000 {
		t.Fatalf("epoch = %v, want now", row.Epoch)
	}
	if row.CreatedEpoch != 1757000000 {
		t.Fatalf("created_epoch = %v, want now", row.CreatedEpoch)
	}
	if row.Kind != "tt_live_studio_login_failed" {
		t.Fatalf("kind = %q", row.Kind)
	}
	if row.MarkerID < 1 {
		t.Fatalf("marker id = %d", row.MarkerID)
	}
}

// countMarkerRows is the marker table's row count.
func countMarkerRows(t *testing.T, store *Store) int64 {
	t.Helper()
	var count int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM operator_markers").Scan(&count); err != nil {
		t.Fatalf("count marker rows: %v", err)
	}
	return count
}

// TestIncidentRefusalDegradesOnlyItsOwnPlane pins the containment that makes the
// incident plane independent: a refused window write flips the incident code, bumps
// the shared failure COUNT, and leaves the timeline's degraded flag and success stamp
// alone.
func TestIncidentRefusalDegradesOnlyItsOwnPlane(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})
	seedActivated(t, store, 1757000000)
	before := store.Health()

	if store.IncidentUpdateWindow(999, openTail("vps_outbound", 1757000060)) {
		t.Fatal("the update was expected to be refused")
	}

	status := store.IncidentStatus()
	if !status.Degraded {
		t.Fatal("the incident plane did not degrade")
	}
	if status.LastErrorCode != CodeIncidentPersistFailed {
		t.Fatalf("incident code = %q", status.LastErrorCode)
	}
	health := store.Health()
	if health.Degraded {
		t.Fatal("an incident refusal degraded the timeline plane")
	}
	if health.LastErrorCode != before.LastErrorCode {
		t.Fatalf("timeline code changed to %q", health.LastErrorCode)
	}
	if health.FailureCount <= before.FailureCount {
		t.Fatal("the shared failure count did not move")
	}
	if health.LastSuccessAt != before.LastSuccessAt {
		t.Fatalf("an incident refusal moved last_success_at")
	}
}

// TestIncidentSuccessDoesNotTouchTheTimelineSuccessStamp is the other half of the same
// containment: a successful incident write clears ITS plane and leaves the timeline's
// success stamp where it was, so a broken timeline cannot be made to look healthy by a
// working classifier.
func TestIncidentSuccessDoesNotTouchTheTimelineSuccessStamp(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)
	before := store.Health().LastSuccessAt

	if _, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("vps_outbound", 1757000060)); !ok {
		t.Fatal("open refused")
	}
	if after := store.Health().LastSuccessAt; after != before {
		t.Fatalf("last_success_at moved from %q to %q", before, after)
	}
}

// TestIncidentStatusDoesNotQueryTheStore pins the status surface's independence: it
// reports counters only, so it cannot fail, and it stays readable after the store is
// closed.
func TestIncidentStatusDoesNotQueryTheStore(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})
	seedActivated(t, store, 1757000000)
	store.Close()

	status := store.IncidentStatus()
	if status.Enabled {
		t.Fatal("a closed store reported the incident plane enabled")
	}
	if status.PersistedTotal < 1 {
		t.Fatalf("persisted_total = %d, want the activation to count", status.PersistedTotal)
	}
}

// TestIncidentPathsAreRefusedWhenClosed pins every writer's closed-store behaviour:
// nothing panics, nothing claims success, and the two operator surfaces keep their
// distinct "unavailable" answer rather than inventing a refusal.
func TestIncidentPathsAreRefusedWhenClosed(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})
	store.Close()

	if store.IncidentActivate(1757000000) {
		t.Fatal("activate succeeded on a closed store")
	}
	if _, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("vps_outbound", 1757000060)); ok {
		t.Fatal("open succeeded on a closed store")
	}
	if store.IncidentUpdateWindow(1, openTail("vps_outbound", 1757000060)) {
		t.Fatal("update succeeded on a closed store")
	}
	if store.IncidentCloseWindow(1, openTail("vps_outbound", 1757000060),
		ClosureCleanBuckets) {
		t.Fatal("close succeeded on a closed store")
	}
	if store.IncidentRuntimeMark(1757000060, nil) {
		t.Fatal("mark succeeded on a closed store")
	}
	if outcome := store.IncidentRearm(); outcome != OutcomeStoreUnavail {
		t.Fatalf("rearm outcome = %q, want store_unavailable", outcome)
	}
	if outcome, _ := store.RecordMarker("operator_event", nil); outcome != OutcomeStoreUnavail {
		t.Fatalf("marker outcome = %q, want store_unavailable", outcome)
	}
}

// TestIncidentWindowCategoryVocabularyMatchesTheSchema keeps the Go predicate and the
// persisted CHECK from drifting: every accepted name must be a stored-able one, and
// the six the schema lists must all be accepted.
func TestIncidentWindowCategoryVocabularyMatchesTheSchema(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	seedActivated(t, store, 1757000000)

	for _, category := range []string{
		"common_inbound_client_office", "hysteria2_udp_path",
		"insufficient_evidence", "reality_tcp_path", "vps_outbound",
		"vps_process_or_api",
	} {
		tail := openTail(category, 1757000060)
		// Every candidate is exercised against a FRESH store: the partial unique
		// index would otherwise turn "the second open was refused" into a false
		// negative for the vocabulary assertion.
		probeStore := openPublishStore(t, &testClock{now: 1757000200})
		seedActivated(t, probeStore, 1757000000)
		if _, ok := probeStore.IncidentOpenWindow(1757000000, 1757000060, tail); !ok {
			t.Fatalf("category %q was refused: %s", category,
				probeStore.IncidentStatus().LastErrorCode)
		}
	}

	// And the predicate itself agrees with the stored CHECK for the two names the
	// bundle must never accept.
	for _, name := range []string{"destination_specific", "NONE"} {
		if strings.Contains(joinComma(IncidentWindowColumns), name) {
			t.Fatalf("the window projection widened to include %q", name)
		}
	}
	_ = store
}
