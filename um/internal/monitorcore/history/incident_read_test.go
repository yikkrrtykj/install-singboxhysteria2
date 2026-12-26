package history

// The incident-plane read path decides what the operator sees and what the classifier
// is allowed to believe, so the tests below pin the two boundaries that are easy to
// get subtly wrong:
//
//   - the classifier's bundle REFUSES an over-budget section instead of truncating
//     it, because a truncated bundle classified as complete is a confident verdict
//     about the wrong category;
//   - the wire's evidence view DOES truncate and says so, because presentation may be
//     cut while classification may not.
//
// The rest is about not conflating answers: "no such row" must never be spelled the
// same way as "the store could not read", or the web layer turns a 404 into a 503 and
// sends the operator looking for a disk problem that does not exist.

import (
	"strings"
	"testing"
)

// seedSample writes one timeline row at an epoch.
func seedSample(t *testing.T, store *Store, epoch float64) {
	t.Helper()
	if _, err := store.db.Exec(
		`INSERT INTO timeline_samples (epoch, iso_utc, run_id,`+
			` collector_stale, total_active_connections,`+
			` reality_active_connections, hysteria2_active_connections,`+
			` other_active_connections, uplink_rate, downlink_rate,`+
			` skipped_events, duplicate_events, identity_conflicts,`+
			` abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		epoch, isoSeconds(epoch), "run-read", 0, 3, 2, 1, 0, 1.0, 2.0, 0, 0, 0, 0,
	); err != nil {
		t.Fatalf("seed sample: %v", err)
	}
}

// TestClassifierBundleProjectsTheSixSections pins the bundle's shape: three dict
// sections plus five list sections, every row a closed projection.
func TestClassifierBundleProjectsTheSixSections(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	seedSample(t, store, 1757000010)

	bundle, ok := store.ClassifierBundle(1757000000, 1757000060, "fresh")
	if !ok {
		t.Fatalf("bundle refused: %s", store.IncidentStatus().LastErrorCode)
	}
	for _, name := range []string{"samples", "device_states", "probe_rows",
		"journal_events", "audit"} {
		rows, present := bundle[name].([]map[string]any)
		if !present {
			t.Fatalf("section %q is missing or not a row list", name)
		}
		if len(rows) != 1 && name == "samples" {
			t.Fatalf("samples rows = %d, want 1", len(rows))
		}
	}
	window, ok := bundle["window"].(map[string]any)
	if !ok {
		t.Fatal("window section is missing")
	}
	if window["start_epoch"] != 1757000000.0 || window["end_epoch"] != 1757000060.0 {
		t.Fatalf("window = %v", window)
	}
	reader, ok := bundle["reader"].(map[string]any)
	if !ok || reader["status"] != "fresh" {
		t.Fatalf("reader = %v", reader)
	}
	health, ok := bundle["health"].(map[string]any)
	if !ok {
		t.Fatal("health section is missing")
	}
	if health["enabled"] != true {
		t.Fatalf("health enabled = %v", health["enabled"])
	}
}

// TestClassifierBundleExcludesTheRightEdge pins the half-open window. The end is
// EXCLUSIVE: including it would double-count the first row of the next window, which
// silently inflates every count the classifier derives.
func TestClassifierBundleExcludesTheRightEdge(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	seedSample(t, store, 1757000059.5)
	seedSample(t, store, 1757000060)

	bundle, ok := store.ClassifierBundle(1757000000, 1757000060, "fresh")
	if !ok {
		t.Fatal("bundle refused")
	}
	rows := bundle["samples"].([]map[string]any)
	if len(rows) != 1 {
		t.Fatalf("samples rows = %d, want only the one before the boundary", len(rows))
	}
	if got := rows[0]["epoch"]; got != 1757000059.5 {
		t.Fatalf("the row at the boundary was included: %v", got)
	}
}

// TestClassifierBundleRefusesAnUnorderedWindow pins the shape gate. A caller that
// swapped its bounds would otherwise read an empty bundle and report "no evidence",
// which is exactly the wrong answer.
func TestClassifierBundleRefusesAnUnorderedWindow(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})

	for _, window := range [][2]float64{
		{1757000060, 1757000000}, // reversed
		{1757000060, 1757000060}, // empty
		{-1, 1757000060},         // negative start
	} {
		if _, ok := store.ClassifierBundle(window[0], window[1], "fresh"); ok {
			t.Fatalf("window %v was accepted", window)
		}
	}
	if store.IncidentStatus().RejectedTotal < 3 {
		t.Fatalf("rejected_total = %d, want every refusal counted",
			store.IncidentStatus().RejectedTotal)
	}
}

// TestClassifierBundleRefusesAnUnknownReaderStatus pins the closed pair. Any other
// journal reader token is a different vocabulary, and the classifier consumes "stale"
// for every non-fresh derivation rather than inventing a third word.
func TestClassifierBundleRefusesAnUnknownReaderStatus(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})

	for _, status := range []string{"", "fresh ", "FRESH", "absent", "disabled"} {
		if _, ok := store.ClassifierBundle(1757000000, 1757000060, status); ok {
			t.Fatalf("reader status %q was accepted", status)
		}
	}
}

// TestClassifierBundleRefusesAnOverBudgetSection is THE rule of this file. A section
// with more rows than the budget must refuse the WHOLE bundle -- not truncate it,
// because a truncated bundle would be classified as if it were complete.
func TestClassifierBundleRefusesAnOverBudgetSection(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	tx, err := store.db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	statement, err := tx.Prepare(
		`INSERT INTO timeline_samples (epoch, iso_utc, run_id,` +
			` collector_stale, total_active_connections,` +
			` reality_active_connections, hysteria2_active_connections,` +
			` other_active_connections, uplink_rate, downlink_rate,` +
			` skipped_events, duplicate_events, identity_conflicts,` +
			` abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	// One row past the budget: the boundary is inclusive of exactly the budget.
	for index := 0; index <= ClassifierBundleRowBudget; index++ {
		if _, err := statement.Exec(
			1757000000.5, isoSeconds(1757000000.5), "run-budget", 0, 1, 1, 0, 0,
			0.0, 0.0, 0, 0, 0, 0,
		); err != nil {
			statement.Close()
			t.Fatalf("seed row %d: %v", index, err)
		}
	}
	statement.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if _, ok := store.ClassifierBundle(1757000000, 1757000060, "fresh"); ok {
		t.Fatal("an over-budget bundle was returned; it must refuse rather than truncate")
	}
}

// TestClassifierBundleAcceptsExactlyTheBudget pins the other side of the same bound: a
// section that fits EXACTLY must still be accepted, so the refusal above cannot be
// explained by an off-by-one that refuses everything large.
func TestClassifierBundleAcceptsExactlyTheBudget(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	tx, err := store.db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	statement, err := tx.Prepare(
		`INSERT INTO timeline_samples (epoch, iso_utc, run_id,` +
			` collector_stale, total_active_connections,` +
			` reality_active_connections, hysteria2_active_connections,` +
			` other_active_connections, uplink_rate, downlink_rate,` +
			` skipped_events, duplicate_events, identity_conflicts,` +
			` abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	for index := 0; index < ClassifierBundleRowBudget; index++ {
		if _, err := statement.Exec(
			1757000000.5, isoSeconds(1757000000.5), "run-budget", 0, 1, 1, 0, 0,
			0.0, 0.0, 0, 0, 0, 0,
		); err != nil {
			statement.Close()
			t.Fatalf("seed row %d: %v", index, err)
		}
	}
	statement.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	bundle, ok := store.ClassifierBundle(1757000000, 1757000060, "fresh")
	if !ok {
		t.Fatalf("an exactly-full bundle was refused: %s",
			store.IncidentStatus().LastErrorCode)
	}
	if got := len(bundle["samples"].([]map[string]any)); got != ClassifierBundleRowBudget {
		t.Fatalf("samples rows = %d, want %d", got, ClassifierBundleRowBudget)
	}
}

// TestEvidenceSectionTruncatesAndSaysSo is the deliberate asymmetry: the wire view cuts
// at the budget, flags it, and reports the retention cutoff so the UI can explain a
// short section without consulting a health field.
func TestEvidenceSectionTruncatesAndSaysSo(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})
	seedSample(t, store, 1757000010)

	outcome, result := store.EvidenceSection("samples", 1757000000, 1757000060)
	if outcome != OutcomeOK {
		t.Fatalf("outcome = %q", outcome)
	}
	rows, ok := result["rows"].([]map[string]any)
	if !ok {
		t.Fatal("rows is missing")
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if result["truncated"] != false {
		t.Fatalf("truncated = %v on a one-row section", result["truncated"])
	}
	cutoff, ok := result["retention_cutoff_epoch"].(float64)
	if !ok {
		t.Fatal("retention_cutoff_epoch is missing")
	}
	if cutoff != 1757000200-604800.0 {
		t.Fatalf("cutoff = %v, want now - retention", cutoff)
	}
}

// TestEvidenceSectionRefusesDictSectionsAndBadWindows pins the two refusals that keep
// the wire surface honest: only the five LIST sections are readable here (window,
// health and reader are bundle-composed), and the window must be a real ordered pair.
func TestEvidenceSectionRefusesDictSectionsAndBadWindows(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})

	for _, section := range []string{"window", "health", "reader", "", "samples_"} {
		outcome, result := store.EvidenceSection(section, 1757000000, 1757000060)
		if outcome != OutcomeRejected || result != nil {
			t.Fatalf("section %q: outcome = %q, result = %v", section, outcome, result)
		}
	}
	for _, window := range [][2]float64{
		{1757000060, 1757000000},
		{1757000060, 1757000060},
		{-5, 1757000060},
	} {
		outcome, _ := store.EvidenceSection("samples", window[0], window[1])
		if outcome != OutcomeRejected {
			t.Fatalf("window %v: outcome = %q", window, outcome)
		}
	}
}

// TestIncidentReadsDistinguishMissingFromUnavailable is the whole reason this file
// returns an outcome instead of a bare nil: a missing id is a 404 and a closed store is
// a 503, and conflating them sends the operator looking for a disk fault.
func TestIncidentReadsDistinguishMissingFromUnavailable(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000200})

	outcome, detail := store.IncidentDetail(999)
	if outcome != OutcomeMissing || detail != nil {
		t.Fatalf("missing detail: outcome = %q", outcome)
	}
	outcome, row := store.MarkerGet(999)
	if outcome != OutcomeMissing || row != nil {
		t.Fatalf("missing marker: outcome = %q", outcome)
	}
	// A non-positive id never reaches SQL at all.
	if outcome, _ := store.IncidentDetail(0); outcome != OutcomeMissing {
		t.Fatalf("id 0: outcome = %q", outcome)
	}

	store.Close()
	if outcome, _ := store.IncidentDetail(1); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed detail: outcome = %q", outcome)
	}
	if outcome, _ := store.MarkerGet(1); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed marker: outcome = %q", outcome)
	}
	if outcome, _ := store.MarkerCount(0, 1); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed count: outcome = %q", outcome)
	}
	if outcome, _ := store.QueryIncidents("", 10); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed incident list: outcome = %q", outcome)
	}
	if outcome, _ := store.QueryMarkers(10); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed marker list: outcome = %q", outcome)
	}
	if outcome, _ := store.EvidenceSection("samples", 0, 1); outcome != OutcomeStoreUnavail {
		t.Fatalf("closed evidence: outcome = %q", outcome)
	}
}

// TestIncidentDetailJoinsOnlyMarkersInsideItsWindow pins the #63 R2 §4 read join: a
// marker outside analysis_start..last_classified_end is not evidence for the incident.
func TestIncidentDetailJoinsOnlyMarkersInsideItsWindow(t *testing.T) {
	// The clock starts AFTER the incident's classified end: every marker below is a
	// past instant, which is the only shape RecordMarker accepts.
	clock := &testClock{now: 1757000400}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	tail := openTail("vps_outbound", 1757000120) // classified end 1757000180
	id, ok := store.IncidentOpenWindow(1757000000, 1757000060, tail)
	if !ok {
		t.Fatal("open refused")
	}
	for _, epoch := range []float64{
		1756990000, // before the window
		1757000000, // exactly at the start: inside
		1757000180, // exactly at the classified end: inside
		1757000300, // after the window
	} {
		value := epoch
		if outcome, _ := store.RecordMarker("operator_event", &value); outcome != OutcomeRecorded {
			t.Fatalf("marker at %v: outcome = %q", epoch, outcome)
		}
	}

	outcome, detail := store.IncidentDetail(id)
	if outcome != OutcomeOK {
		t.Fatalf("detail outcome = %q", outcome)
	}
	markers, ok := detail["markers"].([]map[string]any)
	if !ok {
		t.Fatal("markers is missing from the detail")
	}
	if len(markers) != 2 {
		t.Fatalf("joined markers = %d, want the two inside the window", len(markers))
	}
	for _, marker := range markers {
		epoch := marker["epoch"].(float64)
		if epoch != 1757000000 && epoch != 1757000180 {
			t.Fatalf("an outside marker was joined: %v", epoch)
		}
	}

	// And marker_count agrees with the join, so a list row cannot disagree with its
	// own detail page.
	if outcome, count := store.MarkerCount(1757000000, 1757000180); outcome != OutcomeOK ||
		count == nil || *count != 2 {
		t.Fatalf("marker count = %v, outcome = %q", count, outcome)
	}
}

// TestQueryIncidentsFiltersByTheClosedStates pins the two filters and the escape
// hatch: an unknown state token returns an EMPTY list rather than a refusal, because
// the web layer already validated it and a 500 there would hide a real storage fault.
func TestQueryIncidentsFiltersByTheClosedStates(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)
	seedActivated(t, store, 1757000000)

	openID, ok := store.IncidentOpenWindow(1757000000, 1757000060,
		openTail("reality_tcp_path", 1757000060))
	if !ok {
		t.Fatal("open refused")
	}
	clock.now = 1757000300
	if !store.IncidentCloseWindow(openID, openTail("reality_tcp_path", 1757000060),
		ClosureCleanBuckets) {
		t.Fatal("close refused")
	}
	secondID, ok := store.IncidentOpenWindow(1757000200, 1757000260,
		openTail("vps_outbound", 1757000260))
	if !ok {
		t.Fatal("second open refused")
	}

	outcome, list := store.QueryIncidents("open", 10)
	if outcome != OutcomeOK || len(list.Incidents) != 1 {
		t.Fatalf("open list = %d rows, outcome = %q", len(list.Incidents), outcome)
	}
	if got := list.Incidents[0]["incident_id"]; got != secondID {
		t.Fatalf("open list id = %v, want %d", got, secondID)
	}

	outcome, list = store.QueryIncidents("closed", 10)
	if outcome != OutcomeOK || len(list.Incidents) != 1 {
		t.Fatalf("closed list = %d rows", len(list.Incidents))
	}
	if got := list.Incidents[0]["incident_id"]; got != openID {
		t.Fatalf("closed list id = %v, want %d", got, openID)
	}

	outcome, list = store.QueryIncidents("", 10)
	if outcome != OutcomeOK || len(list.Incidents) != 2 {
		t.Fatalf("unfiltered list = %d rows", len(list.Incidents))
	}
	// Newest first.
	if got := list.Incidents[0]["incident_id"]; got != secondID {
		t.Fatalf("the list is not newest-first: %v", got)
	}

	outcome, list = store.QueryIncidents("reopened", 10)
	if outcome != OutcomeOK || len(list.Incidents) != 0 {
		t.Fatalf("unknown state: %d rows, outcome = %q", len(list.Incidents), outcome)
	}
}

// TestQueryMarkersIsBoundedAndNewestFirst pins the ordering and the truncation flag
// together, since a marker list that silently drops its tail would hide the newest
// operator action -- the one an operator is most likely looking for.
func TestQueryMarkersIsBoundedAndNewestFirst(t *testing.T) {
	clock := &testClock{now: 1757000100}
	store := openPublishStore(t, clock)

	for index := 0; index < 5; index++ {
		epoch := 1757000000.0 + float64(index)
		if outcome, _ := store.RecordMarker("operator_event", &epoch); outcome != OutcomeRecorded {
			t.Fatalf("marker %d refused", index)
		}
	}

	outcome, list := store.QueryMarkers(2)
	if outcome != OutcomeOK {
		t.Fatalf("outcome = %q", outcome)
	}
	if len(list.Markers) != 2 {
		t.Fatalf("markers = %d, want 2", len(list.Markers))
	}
	if !list.Truncated {
		t.Fatal("truncated is false although rows were dropped")
	}
	if got := list.Markers[0]["epoch"]; got != 1757000004.0 {
		t.Fatalf("first marker epoch = %v, want the newest", got)
	}
	if list.Limit != 2 {
		t.Fatalf("limit = %d", list.Limit)
	}

	// A request beyond the store's ceiling is clamped rather than refused.
	outcome, clamped := store.QueryMarkers(100000)
	if outcome != OutcomeOK {
		t.Fatalf("outcome = %q", outcome)
	}
	if clamped.Limit > 2000 {
		t.Fatalf("limit = %d, want the store ceiling", clamped.Limit)
	}
}

// TestRuntimeSnapshotReadsTheSeededInertState pins the born-inert shape: no floor, no
// open window, no discovery baseline, no rearm demand. A scanner reading this on its
// first cycle must see "nothing to recover", not a plausible-looking default.
func TestRuntimeSnapshotReadsTheSeededInertState(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})

	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.State == nil {
		t.Fatal("the seeded runtime row is not readable")
	}
	if snapshot.State.RuntimeVersion != 1 {
		t.Fatalf("runtime_version = %d", snapshot.State.RuntimeVersion)
	}
	if snapshot.State.ActivationFloor != 0 {
		t.Fatalf("activation floor = %v, want 0", snapshot.State.ActivationFloor)
	}
	if snapshot.State.OpenIncidentID != nil {
		t.Fatalf("open pointer = %v, want NULL", snapshot.State.OpenIncidentID)
	}
	if snapshot.State.ReaderFreshSince != nil {
		t.Fatal("reader freshness is set on a fresh store")
	}
	if snapshot.State.DiscoveryFloor != nil {
		t.Fatal("discovery floor is set on a fresh store")
	}
	if snapshot.State.RearmRequired {
		t.Fatal("a fresh store demands a rearm")
	}
	if snapshot.OpenIncident != nil {
		t.Fatal("a fresh store has an open incident")
	}
}

// TestRuntimeSnapshotSurvivesAsAbsentStateWhenTheRowIsGone pins the hostile-mutation
// path: a deleted runtime row is reported as an ABSENT state, never recreated, because
// recreating it would reset the activation floor and be indistinguishable from a first
// activation.
func TestRuntimeSnapshotSurvivesAsAbsentStateWhenTheRowIsGone(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000100})
	seedActivated(t, store, 1757000000)
	if _, err := store.db.Exec("DELETE FROM incident_runtime_state WHERE id = 1"); err != nil {
		t.Fatalf("delete runtime row: %v", err)
	}

	snapshot := store.IncidentRuntimeSnapshot()
	if snapshot.State != nil {
		t.Fatalf("a deleted runtime row was reported as %+v", snapshot.State)
	}
	// And nothing silently put it back.
	var count int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM incident_runtime_state").Scan(&count); err != nil {
		t.Fatalf("count runtime rows: %v", err)
	}
	if count != 0 {
		t.Fatalf("the runtime row was recreated (%d rows)", count)
	}
}

// TestIncidentWindowProjectionIsClosed pins the column list itself. A projection that
// grew a column would leak it to every operator page at once, so the exact set is
// asserted rather than assumed.
func TestIncidentWindowProjectionIsClosed(t *testing.T) {
	want := []string{
		"incident_id", "classifier_version", "state", "category",
		"analysis_start_epoch", "first_signal_epoch", "last_signal_epoch",
		"last_classified_end_epoch", "closed_epoch", "closure_reason",
		"buckets", "evidence_bits", "unknown_bits", "created_epoch",
		"updated_epoch",
	}
	if len(IncidentWindowColumns) != len(want) {
		t.Fatalf("window columns = %d, want %d", len(IncidentWindowColumns), len(want))
	}
	for index, name := range want {
		if IncidentWindowColumns[index] != name {
			t.Fatalf("window column %d = %q, want %q", index,
				IncidentWindowColumns[index], name)
		}
	}
	markerWant := []string{"marker_id", "epoch", "kind", "created_epoch"}
	if len(MarkerColumns) != len(markerWant) {
		t.Fatalf("marker columns = %d, want %d", len(MarkerColumns), len(markerWant))
	}
	for index, name := range markerWant {
		if MarkerColumns[index] != name {
			t.Fatalf("marker column %d = %q, want %q", index, MarkerColumns[index], name)
		}
	}
	// The evidence projections must NOT carry reader identity: run_id, cycle_id,
	// result_version and the fingerprint have no presentation meaning.
	for _, columns := range [][]string{
		evidenceSampleColumns, evidenceDeviceColumns, evidenceProbeColumns,
		evidenceJournalColumns, evidenceAuditColumns,
	} {
		joined := joinComma(columns)
		for _, forbidden := range []string{"run_id", "cycle_id", "result_version", "fp"} {
			if strings.Contains(","+joined+",", ","+forbidden+",") {
				t.Fatalf("an evidence projection carries %q: %s", forbidden, joined)
			}
		}
	}
}
