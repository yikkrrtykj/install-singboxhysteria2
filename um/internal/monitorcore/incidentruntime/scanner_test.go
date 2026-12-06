package incidentruntime

import (
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
)

// The fixtures below describe an incident by SHAPE rather than by hand, so a test
// reads as "a drop in bucket 3 that the journal corroborates" and the bundle it feeds
// the classifier is built from that sentence. The verdicts they produce are pinned by
// the classifier's own differential corpus (incident/testdata/incidentcases.json): a
// five-bucket window with one dropped, journal-corroborated bucket at index 3 is
// reality_tcp_path with anomaly indices [3].
const fixtureBase = 1756999980.0

// at converts a bucket index to the epoch that bucket starts at.
func at(start float64, index int) float64 { return start + float64(index)*60 }

// epochSet makes a set literal for the fixture maps.
func epochSet(epochs ...float64) map[float64]bool {
	out := make(map[float64]bool, len(epochs))
	for _, epoch := range epochs {
		out[epoch] = true
	}
	return out
}

// sampleRow is one timeline_samples row carrying the four consumed counts.
func sampleRow(epoch float64, total, reality, hy2 int) map[string]any {
	return map[string]any{
		"epoch":                        epoch,
		"collector_stale":              0,
		"api_status":                   "CONNECTED",
		"total_active_connections":     total,
		"reality_active_connections":   reality,
		"hysteria2_active_connections": hy2,
		"other_active_connections":     0,
	}
}

// buildFixture assembles one admissible bundle: six samples per bucket, connections
// collapsing in the DROPPED buckets, and one corroborating journal burst in each
// JOURNAL bucket.
func buildFixture(start, end float64, dropped, journals map[float64]bool) map[string]any {
	samples := []any{}
	for bucket := start; bucket < end; bucket += 60 {
		for slot := 0; slot < 6; slot++ {
			if dropped[bucket] {
				samples = append(samples, sampleRow(bucket+float64(slot)*10, 0, 0, 0))
				continue
			}
			samples = append(samples, sampleRow(bucket+float64(slot)*10, 10, 6, 4))
		}
	}
	events := []any{}
	for bucket := start; bucket < end; bucket += 60 {
		if journals[bucket] {
			events = append(events, map[string]any{
				"ts":    bucket + 1,
				"cls":   "reset",
				"proto": "Reality",
				"port":  0,
				"dcls":  "NONE",
				"n":     5,
			})
		}
	}
	return map[string]any{
		"window":         map[string]any{"start_epoch": start, "end_epoch": end},
		"health":         map[string]any{"enabled": true, "degraded": false, "last_error_code": nil},
		"reader":         map[string]any{"status": "fresh"},
		"samples":        samples,
		"device_states":  []any{},
		"probe_rows":     []any{},
		"journal_events": events,
		"audit":          []any{},
	}
}

// movableClock lets a test advance time between cycles without sleeping.
type movableClock struct{ now float64 }

func (c *movableClock) Now() float64 { return c.now }

// armedFake is a fake whose runtime state has already been activated at floor, with
// the discovery gate parked at the same value and no rearm demand.
func armedFake(floor float64) *fakeHistory {
	fake := newFakeHistory()
	fake.state.ActivationFloor = floor
	fake.state.LastEvaluatedEnd = floor
	fake.state.DiscoveryFloor = ptrFloat(floor)
	fake.state.RearmRequired = false
	return fake
}

// startedScanner builds, starts and registers the stop of a scanner over fake.
func startedScanner(t *testing.T, fake *fakeHistory, clock *movableClock) *Scanner {
	t.Helper()
	scanner := New(Options{History: fake, Clock: clock.Now})
	if !scanner.Start() {
		t.Fatalf("Start refused a valid activation")
	}
	t.Cleanup(scanner.Stop)
	return scanner
}

// cycle runs exactly one cycle and fails the test if the scanner reports a fault, so
// a broken fixture cannot silently pass as a benign one.
func cycle(t *testing.T, scanner *Scanner) {
	t.Helper()
	before := scanner.Status().RuntimeFailures
	scanner.RunOnce()
	after := scanner.Status()
	if after.RuntimeFailures != before {
		t.Fatalf("cycle failed with %q", after.LastErrorCode)
	}
}

func TestScannerActivationPinsTheNextGridBoundaryAndStartsWarming(t *testing.T) {
	fake := newFakeHistory()
	// The inert seed: no floor, no gate.
	fake.state.ActivationFloor = 0
	fake.state.LastEvaluatedEnd = 0
	fake.state.DiscoveryFloor = nil
	clock := &movableClock{now: fixtureBase + 320}

	scanner := New(Options{History: fake, Clock: clock.Now})
	if !scanner.Start() {
		t.Fatalf("Start refused the inert state")
	}
	t.Cleanup(scanner.Stop)

	// The floor is the NEXT whole-minute boundary, not the current instant: analysis
	// may only begin at a bucket the runtime can prove is complete. The clock at
	// fixtureBase+320 is 20 s into a minute, so the next boundary is 40 s away.
	wantFloor := fixtureBase + 360
	activate := fake.lastCall("IncidentActivate")
	if activate == nil {
		t.Fatalf("activation was never attempted")
	}
	if got := activate.args[0].(float64); got != wantFloor {
		t.Errorf("activation floor = %v, want %v", got, wantFloor)
	}
	if fake.state.ActivationFloor != wantFloor || *fake.state.DiscoveryFloor != wantFloor {
		t.Errorf("store floor = %v / gate = %v, want both %v",
			fake.state.ActivationFloor, *fake.state.DiscoveryFloor, wantFloor)
	}
	// No complete bucket exists yet at a floor exactly one boundary away from now, so
	// the phase is warmup by derivation rather than by assertion.
	status := scanner.Status()
	if status.Phase != PhaseWarmup {
		t.Errorf("phase = %q, want %q", status.Phase, PhaseWarmup)
	}
	if !status.Enabled || !status.Running {
		t.Errorf("enabled/running = %v/%v, want true/true", status.Enabled, status.Running)
	}
}

func TestScannerActivationRefusalLeavesTheScannerDark(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(*fakeHistory)
	}{
		{"activation refused", func(fake *fakeHistory) { fake.activateOK = false }},
		{"continuity mark refused", func(fake *fakeHistory) { fake.markOK = false }},
		{"activated state without a discovery floor", func(fake *fakeHistory) {
			// Rearm is false and the gate is gone: a shape the runtime cannot prove,
			// so it must stay dark instead of assuming the activation floor.
			fake.state.DiscoveryFloor = nil
		}},
		{"activation reports success but no floor lands", func(fake *fakeHistory) {
			// A bool cannot express this refusal, so the scanner must not trust it: the
			// state it reads back is the authority, and a state with no floor is dark
			// even when the write claimed to succeed.
			fake.state.ActivationFloor = 0
			fake.state.DiscoveryFloor = nil
			fake.activateNoLand = true
		}},
		{"no floor but a standing rearm demand", func(fake *fakeHistory) {
			// The combination that defeats the OTHER shape wall: a rearm demand makes an
			// absent discovery floor legal, so only the floor check itself can refuse
			// this state. Without it the scanner would go live with a zero floor and
			// classify everything the store has ever held.
			fake.state.ActivationFloor = 0
			fake.state.DiscoveryFloor = nil
			fake.state.RearmRequired = true
			fake.activateNoLand = true
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := armedFake(fixtureBase)
			tc.prepare(fake)
			clock := &movableClock{now: fixtureBase + 320}
			scanner := New(Options{History: fake, Clock: clock.Now})

			if scanner.Start() {
				t.Fatalf("Start accepted a state it cannot activate")
			}
			status := scanner.Status()
			if status.Enabled || status.Running {
				t.Errorf("enabled/running = %v/%v, want false/false", status.Enabled, status.Running)
			}
			if status.CyclesCompleted != 0 || status.RuntimeFailures != 0 {
				t.Errorf("counters = %d/%d, want 0/0",
					status.CyclesCompleted, status.RuntimeFailures)
			}
			if status.Phase != PhaseWarmup {
				t.Errorf("phase = %q, want %q", status.Phase, PhaseWarmup)
			}
			// A refused activation consumes the one-shot lifecycle: the second start
			// must not silently succeed either.
			if scanner.Start() {
				t.Errorf("a second Start succeeded after a refused activation")
			}
			// And Stop must return promptly: it has no goroutine to join.
			scanner.Stop()
			if status := scanner.Status(); status.Running {
				t.Errorf("a dark scanner reported running")
			}
		})
	}
}

func TestScannerRunOnceBeforeStartDoesNothing(t *testing.T) {
	fake := armedFake(fixtureBase)
	scanner := New(Options{History: fake, Clock: func() float64 { return fixtureBase + 320 }})
	scanner.RunOnce()
	if len(fake.calls) != 0 {
		t.Errorf("a scanner that was never started touched the store: %v", fake.calls)
	}
}

func TestScannerQuietCycleReportsIdleAndCarriesThePersistedEnd(t *testing.T) {
	fake := armedFake(fixtureBase)
	// Nothing evaluated yet: the mark must echo the persisted end, never zero.
	fake.state.LastEvaluatedEnd = fixtureBase + 240
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	// An empty bundle is not a quiet verdict -- it is an unprovable one. Either way
	// it opens nothing, and the evaluated end still advances to the complete bucket.
	if fake.countCalls("IncidentOpenWindow") != 0 {
		t.Errorf("an unprovable window opened a row")
	}
	mark := fake.lastCall("IncidentRuntimeMark")
	if mark == nil {
		t.Fatalf("the cycle never marked its advance")
	}
	if got := mark.args[0].(float64); got != fixtureBase+300 {
		t.Errorf("marked end = %v, want %v", got, fixtureBase+300)
	}
	status := scanner.Status()
	if status.Phase != PhaseIdle {
		t.Errorf("phase = %q, want %q", status.Phase, PhaseIdle)
	}
	if status.CyclesCompleted != 1 {
		t.Errorf("cycles completed = %d, want 1", status.CyclesCompleted)
	}
	if got := status.LastEvaluatedEnd; got == nil || *got != fixtureBase+300 {
		t.Errorf("reported evaluated end = %v, want %v", got, fixtureBase+300)
	}
}

func TestScannerDiscoveryOpensExactlyOneRowOnAnIncidentVerdict(t *testing.T) {
	fake := armedFake(fixtureBase)
	// A drop in bucket 3, corroborated by a journal burst in the same bucket.
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentOpenWindow"); got != 1 {
		t.Fatalf("open calls = %d, want 1", got)
	}
	open := fake.lastCall("IncidentOpenWindow")
	analysisStart := open.args[0].(float64)
	firstSignal := open.args[1].(float64)
	tail := open.args[2].(history.IncidentTail)
	// The analysis window keeps MIN_BASELINE_BUCKETS of baseline in front of the
	// first anomalous bucket, so the verdict has something to be anomalous AGAINST.
	if want := at(fixtureBase, 3) - 3*60; analysisStart != want {
		t.Errorf("analysis start = %v, want %v", analysisStart, want)
	}
	if want := at(fixtureBase, 3); firstSignal != want {
		t.Errorf("first signal = %v, want %v", firstSignal, want)
	}
	if tail.Category != "reality_tcp_path" {
		t.Errorf("category = %q, want reality_tcp_path", tail.Category)
	}
	if tail.Buckets != DiscoveryBuckets {
		t.Errorf("buckets = %d, want %d", tail.Buckets, DiscoveryBuckets)
	}
	if tail.ClassifiedEnd != fixtureBase+300 {
		t.Errorf("classified end = %v, want %v", tail.ClassifiedEnd, fixtureBase+300)
	}
	if status := scanner.Status(); status.Phase != PhaseOpen || !status.OpenIncident {
		t.Errorf("phase/open = %q/%v, want open/true", status.Phase, status.OpenIncident)
	}
}

func TestScannerReScanOfTheSameBucketWritesNothing(t *testing.T) {
	fake := armedFake(fixtureBase)
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)
	if fake.countCalls("IncidentOpenWindow") != 1 {
		t.Fatalf("the discovery cycle did not open a row")
	}

	before := len(fake.calls)
	cycle(t, scanner)

	// The clock did not move, so this cycle re-evaluated the SAME complete bucket
	// with a byte-identical verdict: the only permitted writes are the continuity
	// mark and the snapshot read.
	after := fake.calls[before:]
	for _, entry := range after {
		switch entry.name {
		case "IncidentRuntimeSnapshot", "ClassifierBundle", "IncidentRuntimeMark",
			"JournalStatus":
		default:
			t.Errorf("a re-scan of the same bucket wrote through %s", entry.name)
		}
	}
	if fake.countCalls("IncidentUpdateWindow") != 0 {
		t.Errorf("update calls = %d, want 0", fake.countCalls("IncidentUpdateWindow"))
	}
	if fake.lastCall("IncidentRuntimeMark").args[0].(float64) != fixtureBase+300 {
		t.Errorf("the marked end moved without a new bucket")
	}
}

func TestScannerNewerBucketAdvancesEvenOnAnIdenticalVerdict(t *testing.T) {
	// The same single drop and the same corroboration, in a window that grows from
	// five buckets to six. The verdict is byte-identical -- same category, same
	// signal end, same bitsets -- and only the GENERATION differs.
	fake := armedFake(fixtureBase)
	dropped := epochSet(at(fixtureBase, 3))
	journals := epochSet(at(fixtureBase, 3))
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300, dropped, journals)
	fake.bundles[bundleKey(fixtureBase, fixtureBase+360)] = buildFixture(
		fixtureBase, fixtureBase+360, dropped, journals)
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)
	if fake.countCalls("IncidentOpenWindow") != 1 {
		t.Fatalf("the discovery cycle did not open a row")
	}
	row := fake.openRow
	rowLastSignal := row["last_signal_epoch"].(float64)
	rowBits := row["evidence_bits"].(int64)
	rowCategory := row["category"].(string)

	clock.now = fixtureBase + 380
	cycle(t, scanner)

	if got := fake.countCalls("IncidentUpdateWindow"); got != 1 {
		t.Fatalf("update calls = %d, want 1 (a newer bucket must always advance)", got)
	}
	tail := fake.lastCall("IncidentUpdateWindow").args[1].(history.IncidentTail)
	if tail.Buckets != 6 || tail.ClassifiedEnd != fixtureBase+360 {
		t.Errorf("generation = %d buckets ending %v, want 6 ending %v",
			tail.Buckets, tail.ClassifiedEnd, fixtureBase+360)
	}
	// The point of the test: every VERDICT field is unchanged, so only a generation
	// test can tell this write apart from the re-scan that wrote nothing.
	if tail.Category != rowCategory {
		t.Errorf("category = %q, want the unchanged %q", tail.Category, rowCategory)
	}
	if tail.LastSignal != rowLastSignal {
		t.Errorf("last signal = %v, want the unchanged %v", tail.LastSignal, rowLastSignal)
	}
	if tail.EvidenceBits != rowBits {
		t.Errorf("evidence bits = %d, want the unchanged %d", tail.EvidenceBits, rowBits)
	}
}

func TestScannerCleanTailSettlesThisCyclesVerdict(t *testing.T) {
	fake := armedFake(fixtureBase)
	dropped := epochSet(at(fixtureBase, 3))
	journals := epochSet(at(fixtureBase, 3))
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300, dropped, journals)
	// The window grows to seven buckets while the anomaly stays in bucket 3, so the
	// last three buckets are quiet: 3 < 7-3 and the tail is clean.
	fake.bundles[bundleKey(fixtureBase, fixtureBase+420)] = buildFixture(
		fixtureBase, fixtureBase+420, dropped, journals)
	// The row already exists and carries an EARLIER verdict. That is the whole point
	// of the test: a clean close must settle what THIS window says, not what the row
	// happened to say before. A row copied forward would silently retire an incident
	// under an attribution the current evidence no longer supports.
	fake.state.OpenIncidentID = ptrInt(9)
	fake.openRow = map[string]any{
		"incident_id":               int64(9),
		"state":                     "open",
		"category":                  "vps_process_or_api",
		"analysis_start_epoch":      fixtureBase,
		"first_signal_epoch":        at(fixtureBase, 3),
		"last_signal_epoch":         at(fixtureBase, 4),
		"last_classified_end_epoch": fixtureBase + 300,
		"buckets":                   int64(5),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	clock := &movableClock{now: fixtureBase + 440}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentCloseWindow"); got != 1 {
		t.Fatalf("close calls = %d, want 1", got)
	}
	close := fake.lastCall("IncidentCloseWindow")
	tail := close.args[1].(history.IncidentTail)
	if got := close.args[2].(string); got != history.ClosureCleanBuckets {
		t.Errorf("closure reason = %q, want %q", got, history.ClosureCleanBuckets)
	}
	// Settled from THIS cycle's window, not the row's stale one: a close that reused
	// the row's last snapshot would write back 5 buckets ending 300 s earlier and
	// silently discard the three clean buckets that justified the close.
	if tail.Buckets != 7 || tail.ClassifiedEnd != fixtureBase+420 {
		t.Errorf("settled %d buckets ending %v, want 7 ending %v",
			tail.Buckets, tail.ClassifiedEnd, fixtureBase+420)
	}
	if tail.Category != "reality_tcp_path" {
		t.Errorf("category = %q, want this window's reality_tcp_path, not the row's"+
			" vps_process_or_api", tail.Category)
	}
	if tail.EvidenceBits == 1 && tail.UnknownBits == 0 {
		t.Errorf("the closed row carries the row's bitsets, not this cycle's")
	}

	status := scanner.Status()
	if status.OpenIncident {
		t.Errorf("the scanner still reports an open incident after a clean close")
	}
	// The closed row's clean tail is the NEXT segment's baseline, so discovery is
	// held back from THIS cycle: five complete buckets after the signal end.
	if status.Phase != PhaseWarmup {
		t.Errorf("phase = %q, want %q after a clean close", status.Phase, PhaseWarmup)
	}
}

func TestScannerCleanCloseTakesThisCyclesSignalEndAndGate(t *testing.T) {
	// A clean close on a row whose persisted signal end is OLDER than the anomaly this
	// cycle sees. Both halves matter and they are separate facts:
	//
	//   - the closed row records THIS cycle's signal end, because a close that copied
	//     the row's older end would report the incident as ending before the evidence
	//     that justified closing it -- and would park the next segment's baseline on a
	//     bucket the monitor has already judged as anomalous;
	//   - the discovery gate moves to that same signal end, because the clean buckets
	//     between the old end and the new one are the next segment's baseline.
	fake := armedFake(fixtureBase)
	fake.state.OpenIncidentID = ptrInt(15)
	fake.openRow = map[string]any{
		"incident_id":          int64(15),
		"state":                "open",
		"category":             "reality_tcp_path",
		"analysis_start_epoch": fixtureBase,
		"first_signal_epoch":   at(fixtureBase, 1),
		// Persisted signal end: the end of bucket 1, two buckets before the anomaly
		// this window reports.
		"last_signal_epoch":         at(fixtureBase, 2),
		"last_classified_end_epoch": fixtureBase + 180,
		"buckets":                   int64(3),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	// Buckets 3 and 4 dropped and corroborated, then four quiet buckets to the end of
	// bucket 8: the tail is clean (4 < 9-3) and the signal has genuinely advanced.
	fake.bundles[bundleKey(fixtureBase, fixtureBase+540)] = buildFixture(
		fixtureBase, fixtureBase+540,
		epochSet(at(fixtureBase, 3), at(fixtureBase, 4)),
		epochSet(at(fixtureBase, 3), at(fixtureBase, 4)))
	clock := &movableClock{now: fixtureBase + 560}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentCloseWindow"); got != 1 {
		t.Fatalf("close calls = %d, want 1", got)
	}
	tail := fake.lastCall("IncidentCloseWindow").args[1].(history.IncidentTail)
	// The anomaly runs through bucket 4, so its end is the start of bucket 5 -- later
	// than the persisted end of bucket 2. This is the field the patch targets.
	if want := at(fixtureBase, 5); tail.LastSignal != want {
		t.Errorf("last signal = %v, want this cycle's anomaly end %v", tail.LastSignal, want)
	}
	// And the window is this cycle's, not the row's three buckets.
	if tail.Buckets != 9 || tail.ClassifiedEnd != fixtureBase+540 {
		t.Errorf("settled %d buckets ending %v, want 9 ending %v",
			tail.Buckets, tail.ClassifiedEnd, fixtureBase+540)
	}
	// The gate is that same signal end in the FAKE's transaction, mirrored into the
	// scanner: parking it on the row's older end would let the next segment's baseline
	// start inside the incident just closed.
	if got := *fake.state.DiscoveryFloor; got != tail.LastSignal {
		t.Errorf("store gate = %v, want the signal end %v", got, tail.LastSignal)
	}
	// Nine buckets ending at +540 with a gate at +300: 540-300 = 240 = 4 buckets, just
	// short of the five the discovery gate requires, so the next segment is not yet
	// trusted.
	if status := scanner.Status(); status.Phase != PhaseWarmup {
		t.Errorf("phase = %q, want %q immediately after a clean close", status.Phase, PhaseWarmup)
	}
}

func TestScannerCleanCloseGateBoundary(t *testing.T) {
	// The warming predicate is `lastEnd - DISCOVERY_BUCKETS*bucket < gate`, and the
	// two sides of that comparison are a whole operational difference: one bucket short
	// of the boundary discovery stays off, exactly on it discovery resumes. A strict
	// inequality on the wrong side would either delay the next segment forever by
	// re-warming on every cycle, or resume one bucket too early on a window that
	// overlaps the excluded history.
	cases := []struct {
		name      string
		behind    int
		wantPhase string
	}{
		{"four buckets past the gate", 4, PhaseWarmup},
		{"five buckets past the gate", 5, PhaseIdle},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gate := at(fixtureBase, 4)
			fake := armedFake(fixtureBase)
			fake.state.OpenIncidentID = ptrInt(20)
			fake.openRow = map[string]any{
				"incident_id":               int64(20),
				"state":                     "open",
				"category":                  "reality_tcp_path",
				"analysis_start_epoch":      fixtureBase,
				"first_signal_epoch":        gate,
				"last_signal_epoch":         gate,
				"last_classified_end_epoch": fixtureBase + 300,
				"buckets":                   int64(5),
				"evidence_bits":             int64(1),
				"unknown_bits":              int64(0),
			}
			// The window ends `behind` buckets past the signal end, with the anomaly
			// left in bucket 3 so the tail stays clean.
			end := gate + float64(tc.behind)*BucketSeconds
			fake.bundles[bundleKey(fixtureBase, end)] = buildFixture(
				fixtureBase, end,
				epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
			clock := &movableClock{now: end + 20}
			scanner := startedScanner(t, fake, clock)

			cycle(t, scanner)

			if got := fake.countCalls("IncidentCloseWindow"); got != 1 {
				t.Fatalf("close calls = %d, want 1", got)
			}
			if status := scanner.Status(); status.Phase != tc.wantPhase {
				t.Errorf("phase = %q, want %q", status.Phase, tc.wantPhase)
			}
		})
	}
}

func TestScannerSignalEndNeverMovesBackward(t *testing.T) {
	// Two cycles of the SAME open row where the second classification reports an
	// anomaly EARLIER than the row's persisted signal end. That is not a normal
	// sequence -- it is what a clock skew or a re-read of older evidence produces --
	// and the persisted end must keep the later value. Moving it back would make the
	// clean-tail window recede, so a lifecycle that is genuinely ending would be held
	// open by evidence it has already lived past.
	fake := armedFake(fixtureBase)
	// The row is already open, with a signal end in bucket 5.
	fake.state.OpenIncidentID = ptrInt(11)
	fake.openRow = map[string]any{
		"incident_id":               int64(11),
		"state":                     "open",
		"category":                  "reality_tcp_path",
		"analysis_start_epoch":      fixtureBase,
		"first_signal_epoch":        at(fixtureBase, 4),
		"last_signal_epoch":         at(fixtureBase, 6),
		"last_classified_end_epoch": fixtureBase + 300,
		"buckets":                   int64(5),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	// This cycle's window runs to 6 buckets and the anomaly sits in bucket 3, so the
	// detected signal end is bucket 4 -- two buckets EARLIER than persisted.
	fake.bundles[bundleKey(fixtureBase, fixtureBase+360)] = buildFixture(
		fixtureBase, fixtureBase+360,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 380}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	update := fake.lastCall("IncidentUpdateWindow")
	if update == nil {
		t.Fatalf("the open cycle wrote nothing")
	}
	tail := update.args[1].(history.IncidentTail)
	if want := at(fixtureBase, 6); tail.LastSignal != want {
		t.Errorf("last signal = %v, want the persisted %v kept", tail.LastSignal, want)
	}
	// The write still happened -- the generation changed -- so this is a test of the
	// signal end alone, not of the no-write rule.
	if tail.Buckets != 6 || tail.ClassifiedEnd != fixtureBase+360 {
		t.Errorf("generation = %d buckets ending %v, want 6 ending %v",
			tail.Buckets, tail.ClassifiedEnd, fixtureBase+360)
	}
}

func TestScannerQuietTailKeepsThePersistedSignalEnd(t *testing.T) {
	// An open row whose persisted signal end is LATER than the end of this cycle's only
	// new anomaly. The signal end must stay at the persisted value: clamping it down to
	// this cycle would move the end of an incident that has not ended, so the clean-tail
	// window would never be reached.
	fake := armedFake(fixtureBase)
	fake.state.OpenIncidentID = ptrInt(12)
	fake.openRow = map[string]any{
		"incident_id":          int64(12),
		"state":                "open",
		"category":             "reality_tcp_path",
		"analysis_start_epoch": fixtureBase,
		"first_signal_epoch":   at(fixtureBase, 4),
		// The persisted end is the end of bucket 5; this cycle's anomaly sits in bucket
		// 4, whose end is one bucket earlier.
		"last_signal_epoch":         at(fixtureBase, 5) + 60,
		"last_classified_end_epoch": fixtureBase + 240,
		"buckets":                   int64(5),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	// Six buckets with the anomaly in bucket 4: index 4 >= 6-3, so this is NOT a clean
	// tail and the row must be updated in place rather than closed.
	fake.bundles[bundleKey(fixtureBase, fixtureBase+360)] = buildFixture(
		fixtureBase, fixtureBase+360,
		epochSet(at(fixtureBase, 4)), epochSet(at(fixtureBase, 4)))
	clock := &movableClock{now: fixtureBase + 380}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentCloseWindow"); got != 0 {
		t.Fatalf("close calls = %d, want 0 (an anomaly inside the last three buckets is"+
			" not a clean tail)", got)
	}
	update := fake.lastCall("IncidentUpdateWindow")
	if update == nil {
		t.Fatalf("the open cycle wrote nothing")
	}
	tail := update.args[1].(history.IncidentTail)
	if want := at(fixtureBase, 5) + 60; tail.LastSignal != want {
		t.Errorf("last signal = %v, want the persisted %v", tail.LastSignal, want)
	}
	if tail.ClassifiedEnd != fixtureBase+360 {
		t.Errorf("classified end = %v, want %v", tail.ClassifiedEnd, fixtureBase+360)
	}
}

func TestScannerDoesNotClassifyBeforeACompleteBucketExists(t *testing.T) {
	// The clock sits only 20 s past fixtureBase, so the activation floor is the next
	// boundary and no bucket has closed yet -- the grace window has not even elapsed.
	// The cycle must mark the persisted end and read no bundle: classifying a partial
	// bucket would judge a minute that has not happened.
	fake := newFakeHistory()
	fake.state.ActivationFloor = 0
	fake.state.LastEvaluatedEnd = 0
	fake.state.DiscoveryFloor = nil
	clock := &movableClock{now: fixtureBase + 20}
	scanner := New(Options{History: fake, Clock: clock.Now})
	if !scanner.Start() {
		t.Fatalf("Start refused the inert state")
	}
	t.Cleanup(scanner.Stop)

	floor := fake.state.ActivationFloor
	// The clock is 20 s into a bucket, so the next whole-minute boundary is 40 s away.
	if floor != fixtureBase+60 {
		t.Fatalf("activation floor = %v, want the next boundary %v", floor, fixtureBase+60)
	}
	cycle(t, scanner)

	if got := fake.countCalls("ClassifierBundle"); got != 0 {
		t.Errorf("bundles read = %d, want 0 before a complete bucket", got)
	}
	mark := fake.lastCall("IncidentRuntimeMark")
	if mark == nil || mark.args[0].(float64) != 0 {
		t.Errorf("the mark did not echo the persisted end while warming up")
	}
	if status := scanner.Status(); status.Phase != PhaseWarmup {
		t.Errorf("phase = %q, want %q", status.Phase, PhaseWarmup)
	}
	if got := scanner.Status().LastEvaluatedEnd; got != nil {
		t.Errorf("reported evaluated end = %v, want absent while warming up", *got)
	}

	// A clock that has passed the floor but not yet completed one bucket past it: the
	// grid still has nothing to read, and the guard is the FIRST bucket boundary rather
	// than the floor itself. Without it this cycle would read a one-bucket-wide window
	// ending exactly at the floor -- a window whose only contents are the minute the
	// floor excludes.
	before := fake.countCalls("ClassifierBundle")
	clock.now = floor + BucketGraceSeconds
	cycle(t, scanner)
	if got := fake.countCalls("ClassifierBundle") - before; got != 0 {
		t.Errorf("bundles read at floor+grace = %d, want 0", got)
	}

	// The same guard on the OPEN path, which has no warmup check of its own: it trusts
	// lastCompleteEnd absolutely. With a row already open, a "complete bucket" reported
	// at the floor itself would drive count = 0, which the open cycle refuses as
	// corrupt -- so this is the difference between a quiet warming cycle and a spurious
	// failure every 30 s.
	openFake := armedFake(fixtureBase)
	openFake.state.OpenIncidentID = ptrInt(13)
	openFake.openRow = map[string]any{
		"incident_id":               int64(13),
		"state":                     "open",
		"category":                  "reality_tcp_path",
		"analysis_start_epoch":      fixtureBase + 60,
		"first_signal_epoch":        at(fixtureBase, 4),
		"last_signal_epoch":         at(fixtureBase, 5),
		"last_classified_end_epoch": fixtureBase,
		"buckets":                   int64(1),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	openClock := &movableClock{now: fixtureBase + BucketGraceSeconds}
	openScanner := New(Options{History: openFake, Clock: openClock.Now})
	if !openScanner.Start() {
		t.Fatalf("Start refused a valid activation")
	}
	t.Cleanup(openScanner.Stop)

	// The activation floor is fixtureBase+60 and now is fixtureBase+15 -- before the
	// floor -- so there is no complete bucket and the open row must not be touched.
	cycle(t, openScanner)

	if got := openFake.countCalls("ClassifierBundle"); got != 0 {
		t.Errorf("bundles read for an open row = %d, want 0 before the first bucket", got)
	}
	if got := openFake.countCalls("IncidentCloseWindow"); got != 0 {
		t.Errorf("close calls = %d, want 0", got)
	}
	if got := openFake.countCalls("IncidentUpdateWindow"); got != 0 {
		t.Errorf("update calls = %d, want 0", got)
	}
	if status := openScanner.Status(); status.RuntimeFailures != 0 {
		t.Errorf("a warming open row was reported as %q", status.LastErrorCode)
	}

	// Five complete buckets past the gate plus the grace period: now the grid is
	// usable and the cycle reads exactly one five-bucket window ending on the newest
	// complete boundary. Before that it would be reading a window it cannot trust.
	clock.now = floor + 5*BucketSeconds + BucketGraceSeconds
	cycle(t, scanner)

	bundle := fake.lastCall("ClassifierBundle")
	if bundle == nil {
		t.Fatalf("no bundle was read once the window was trustworthy")
	}
	wantEnd := floor + 5*BucketSeconds
	if got := bundle.args[0].(float64); got != wantEnd-DiscoveryBuckets*BucketSeconds {
		t.Errorf("window start = %v, want %v",
			got, wantEnd-DiscoveryBuckets*BucketSeconds)
	}
	if got := bundle.args[1].(float64); got != wantEnd {
		t.Errorf("window end = %v, want %v", got, wantEnd)
	}
}

func TestScannerDiscoveredSignalEndIsClampedMonotonically(t *testing.T) {
	// Discovery has no row to compare against, so the only monotonicity it can be held
	// to is against itself: the signal end it records always comes from the verdict's
	// own last anomalous bucket, never from the window end. This is what keeps a
	// later, quieter window from claiming a signal in a bucket it never judged.
	fake := armedFake(fixtureBase)
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	tail := fake.lastCall("IncidentOpenWindow").args[2].(history.IncidentTail)
	if want := at(fixtureBase, 4); tail.LastSignal != want {
		t.Errorf("last signal = %v, want the anomalous bucket's end %v", tail.LastSignal, want)
	}
	// The window ends a full bucket later than the signal: the two are different facts
	// and a bundle that conflated them would report a signal in a quiet bucket.
	if tail.ClassifiedEnd <= tail.LastSignal {
		t.Errorf("classified end %v does not exceed the signal end %v",
			tail.ClassifiedEnd, tail.LastSignal)
	}
}

func TestScannerNoWriteTestComparesTheBucketCountToo(t *testing.T) {
	// A row whose stored bucket count DISAGREES with the generation this cycle
	// evaluated, while every other snapshot field matches. The count is part of the
	// generation, not decoration: it is what tells the next cycle how wide the frozen
	// window was, so a row that kept a stale count would mis-compute every future
	// window span from the same analysis_start.
	fake := armedFake(fixtureBase)
	fake.state.OpenIncidentID = ptrInt(14)
	fake.openRow = map[string]any{
		"incident_id":          int64(14),
		"state":                "open",
		"category":             "reality_tcp_path",
		"analysis_start_epoch": fixtureBase,
		"first_signal_epoch":   at(fixtureBase, 4),
		"last_signal_epoch":    at(fixtureBase, 4),
		// The end matches this cycle's window, but the count says 4 instead of 6.
		"last_classified_end_epoch": fixtureBase + 360,
		"buckets":                   int64(4),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(0),
	}
	fake.bundles[bundleKey(fixtureBase, fixtureBase+360)] = buildFixture(
		fixtureBase, fixtureBase+360,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 380}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentUpdateWindow"); got != 1 {
		t.Fatalf("update calls = %d, want 1 (a stale count is a changed snapshot)", got)
	}
	tail := fake.lastCall("IncidentUpdateWindow").args[1].(history.IncidentTail)
	if tail.Buckets != 6 {
		t.Errorf("buckets = %d, want the count corrected to 6", tail.Buckets)
	}
}

func TestScannerWindowLimitClosesFromTheRowsOwnSnapshot(t *testing.T) {
	fake := armedFake(fixtureBase)
	// A frozen analysis window that already spans 61 buckets: one past the budget.
	fake.state.OpenIncidentID = ptrInt(7)
	// The column types are the ones the store actually hands back -- int64 for an
	// INTEGER column, float64 for a REAL one. A hand-written `int` here would be
	// refused as corrupt, and rightly so: nothing in the read path can produce one.
	fake.openRow = map[string]any{
		"incident_id":               int64(7),
		"state":                     "open",
		"category":                  "vps_outbound",
		"analysis_start_epoch":      fixtureBase + 300 - 61*60,
		"first_signal_epoch":        fixtureBase - 1200,
		"last_signal_epoch":         fixtureBase - 1200,
		"last_classified_end_epoch": fixtureBase - 900,
		"buckets":                   int64(40),
		"evidence_bits":             int64(1),
		"unknown_bits":              int64(2),
	}
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.countCalls("IncidentCloseWindow"); got != 1 {
		t.Fatalf("close calls = %d, want 1", got)
	}
	if got := fake.countCalls("ClassifierBundle"); got != 0 {
		t.Errorf("the over-long window was classified %d times, want 0", got)
	}
	close := fake.lastCall("IncidentCloseWindow")
	tail := close.args[1].(history.IncidentTail)
	if got := close.args[2].(string); got != history.ClosureWindowLimit {
		t.Errorf("closure reason = %q, want %q", got, history.ClosureWindowLimit)
	}
	// Every field comes from the ROW. This cycle never classified, so inventing a
	// verdict -- even a plausible-looking one from the current bundle -- would
	// fabricate a bucket the runtime never evaluated.
	want := history.IncidentTail{
		Category:      "vps_outbound",
		LastSignal:    fixtureBase - 1200,
		ClassifiedEnd: fixtureBase - 900,
		Buckets:       40,
		EvidenceBits:  1,
		UnknownBits:   2,
	}
	if tail != want {
		t.Errorf("closed snapshot = %+v, want the row's own %+v", tail, want)
	}
	// The evaluated end does NOT advance on a limit close, so the persisted mark keeps
	// the last genuinely evaluated bucket.
	if got := fake.lastCall("IncidentRuntimeMark").args[0].(float64); got != fixtureBase {
		t.Errorf("marked end = %v, want the un-advanced %v", got, fixtureBase)
	}
	if status := scanner.Status(); status.Phase != PhaseRearm {
		t.Errorf("phase = %q, want %q", status.Phase, PhaseRearm)
	}
}

func TestScannerRearmGateClassifiesNothing(t *testing.T) {
	fake := armedFake(fixtureBase)
	fake.state.RearmRequired = true
	// A state carrying BOTH a rearm demand and a stale discovery floor: the store's
	// own close policy clears the floor, so this pairing can only arrive from a
	// corrupt row or a hand-written one. Rearm must WIN, because "an operator has to
	// re-arm" is the stronger claim -- reading the floor here would reopen exactly the
	// history the limit close excluded.
	fake.state.DiscoveryFloor = ptrFloat(fixtureBase - 3600)
	fake.bundles[bundleKey(fixtureBase, fixtureBase+300)] = buildFixture(
		fixtureBase, fixtureBase+300,
		epochSet(at(fixtureBase, 3)), epochSet(at(fixtureBase, 3)))
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	// An outage period that outlived its frozen window must not become a new
	// baseline, so the gate stops analysis entirely rather than widening it.
	if got := fake.countCalls("ClassifierBundle"); got != 0 {
		t.Errorf("bundles read = %d, want 0 behind the rearm gate", got)
	}
	if got := fake.countCalls("IncidentOpenWindow"); got != 0 {
		t.Errorf("open calls = %d, want 0", got)
	}
	// Continuity still advances: the loop is alive and honest, it simply classifies
	// nothing.
	if mark := fake.lastCall("IncidentRuntimeMark"); mark == nil || mark.args[0].(float64) != fixtureBase {
		t.Errorf("the rearm cycle did not keep the persisted end")
	}
	status := scanner.Status()
	if status.Phase != PhaseRearm {
		t.Errorf("phase = %q, want %q", status.Phase, PhaseRearm)
	}
	if status.RuntimeFailures != 0 {
		t.Errorf("a rearm gate was reported as a failure")
	}

	// The gate must STOP discovery rather than merely skip this tick: with the demand
	// still standing, a second cycle must also classify nothing. A gate that degraded
	// into "the persisted floor" would reopen the very history the window-limit close
	// excluded -- an outage period that outlived its window would silently become the
	// new baseline.
	clock.now = fixtureBase + 380
	cycle(t, scanner)
	if got := fake.countCalls("ClassifierBundle"); got != 0 {
		t.Errorf("bundles read after a second gated cycle = %d, want 0", got)
	}
	if got := fake.countCalls("IncidentOpenWindow"); got != 0 {
		t.Errorf("open calls = %d, want 0", got)
	}
	if phase := scanner.Status().Phase; phase != PhaseRearm {
		t.Errorf("phase = %q, want %q on the second gated cycle", phase, PhaseRearm)
	}
}

func TestScannerFailedCycleReportsDegradedAndDoesNotBlockTheNext(t *testing.T) {
	fake := armedFake(fixtureBase)
	fake.bundleOK = false
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	scanner.RunOnce()

	status := scanner.Status()
	if status.Phase != PhaseDegraded {
		t.Fatalf("phase = %q, want %q", status.Phase, PhaseDegraded)
	}
	if status.LastErrorCode != ErrorEvidenceReadFailed {
		t.Errorf("error code = %q, want %q", status.LastErrorCode, ErrorEvidenceReadFailed)
	}
	if status.RuntimeFailures != 1 {
		t.Errorf("runtime failures = %d, want 1", status.RuntimeFailures)
	}

	// Absolute containment: the next cadence tick is a normal cycle. A defect that
	// latched the scanner would turn one unreadable bundle into a dead monitor.
	fake.bundleOK = true
	cycle(t, scanner)
	status = scanner.Status()
	if status.Phase == PhaseDegraded {
		t.Errorf("the scanner stayed degraded after a clean cycle")
	}
	if status.CyclesCompleted != 1 {
		t.Errorf("cycles completed = %d, want 1", status.CyclesCompleted)
	}
	if status.LastErrorCode != "" {
		t.Errorf("error code = %q, want it cleared by the successful cycle", status.LastErrorCode)
	}
}

func TestScannerMissingRuntimeStateIsCorruptNotInert(t *testing.T) {
	fake := armedFake(fixtureBase)
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	// A state row that cannot be read is an unknown shape, not a pre-activation
	// state: the two need different operator responses, so they must not share a
	// code -- nor may this dereference a nil state and panic.
	fake.readFail = true
	scanner.RunOnce()

	status := scanner.Status()
	if status.LastErrorCode != ErrorRuntimeStateCorrupt {
		t.Errorf("error code = %q, want %q", status.LastErrorCode, ErrorRuntimeStateCorrupt)
	}
	if status.RuntimeFailures != 1 {
		t.Errorf("runtime failures = %d, want 1", status.RuntimeFailures)
	}
	if status.CyclesCompleted != 0 {
		t.Errorf("a corrupt read was counted as a completed cycle")
	}
}

func TestScannerInertRowIsNotAFailure(t *testing.T) {
	fake := armedFake(fixtureBase)
	fake.state.ActivationFloor = 0
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if status := scanner.Status(); status.RuntimeFailures != 0 {
		t.Errorf("an inert runtime row was reported as a failure")
	}
}

func TestScannerReaderContinuityControlsTheBundleProjection(t *testing.T) {
	// The bundle says "fresh" only when continuity exists AND begins at or before the
	// window start. Anything else is the conservative "stale" token, so every journal
	// negative the classifier settles on has a positively proven witness window.
	//
	// Every case starts the scanner at the same instant with a fresh heartbeat, so
	// activation stamps continuity at the same floor. Only the CLOCK afterwards and
	// the heartbeat differ -- which is the real variable: continuity is a durable fact,
	// the projection is a comparison between that fact and the window being judged.
	fresh := readerHeartbeatFresh
	stale := "stale"
	cases := []struct {
		name      string
		laterNow  float64
		heartbeat *string
		wantStat  string
	}{
		{
			// Time has advanced past the stamped floor, so continuity (the floor) now
			// predates the window being judged: a proven witness window exists.
			name: "continuity begins before the window", laterNow: fixtureBase + 400,
			heartbeat: &fresh, wantStat: readerHeartbeatFresh,
		},
		{
			// The stamp landed INSIDE the window: the reader only started watching part
			// way through, so the earlier journal negatives have no witness.
			name: "continuity begins inside the window", laterNow: fixtureBase + 320,
			heartbeat: &fresh, wantStat: readerProjectionStale,
		},
		{
			// A non-fresh heartbeat clears continuity outright, so there is no stamp to
			// compare and nothing can be certified.
			name: "heartbeat is not fresh", laterNow: fixtureBase + 400,
			heartbeat: &stale, wantStat: readerProjectionStale,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := armedFake(fixtureBase)
			fake.state.ReaderFreshSince = nil
			heartbeat := *tc.heartbeat
			clock := &movableClock{now: fixtureBase + 20}
			scanner := New(Options{
				History:         fake,
				Clock:           clock.Now,
				ReaderHeartbeat: func() *string { return &heartbeat },
			})
			if !scanner.Start() {
				t.Fatalf("Start refused a valid activation")
			}
			t.Cleanup(scanner.Stop)

			clock.now = tc.laterNow
			cycle(t, scanner)

			bundle := fake.lastCall("ClassifierBundle")
			if bundle == nil {
				t.Fatalf("the cycle never read a bundle")
			}
			if got := bundle.args[2].(string); got != tc.wantStat {
				t.Errorf("projected reader status = %q, want %q", got, tc.wantStat)
			}
		})
	}
}

func TestScannerUnconfiguredReaderIsNeverProjectedFresh(t *testing.T) {
	// No heartbeat reader means "this process cannot see the journal", which is not
	// freshness and not staleness either -- it is unprovable, so the projection must
	// be the conservative token. Borrowing a previous process's stamp here would let
	// a blind scanner certify journal negatives it never witnessed.
	fake := armedFake(fixtureBase)
	fake.state.ReaderFreshSince = ptrFloat(fixtureBase - 600)
	clock := &movableClock{now: fixtureBase + 320}
	scanner := startedScanner(t, fake, clock)

	cycle(t, scanner)

	if got := fake.lastCall("ClassifierBundle").args[2].(string); got != readerProjectionStale {
		t.Errorf("projected reader status = %q, want %q", got, readerProjectionStale)
	}
	// And continuity is cleared rather than preserved, so the next cycle cannot pick
	// the stale stamp back up.
	if got := fake.lastCall("IncidentRuntimeMark").args[1].(*float64); got != nil {
		t.Errorf("continuity = %v, want cleared with no configured reader", *got)
	}
}

func TestScannerRecoveredHeartbeatStampsThisObservationMoment(t *testing.T) {
	fake := armedFake(fixtureBase)
	// Continuity is NULL at activation and the heartbeat is not fresh yet, so the
	// initial mark leaves it NULL.
	fake.state.ReaderFreshSince = nil
	token := "stale"
	clock := &movableClock{now: fixtureBase + 320}
	scanner := New(Options{
		History:         fake,
		Clock:           clock.Now,
		ReaderHeartbeat: func() *string { return &token },
	})
	if !scanner.Start() {
		t.Fatalf("Start refused a valid activation")
	}
	t.Cleanup(scanner.Stop)
	if fresh := fake.state.ReaderFreshSince; fresh != nil {
		t.Fatalf("activation stamped continuity from a non-fresh heartbeat")
	}

	// The reader comes back mid-run. The stamp is THIS observation moment, never
	// earlier: later freshness must not retroactively repair journal negatives that
	// were already settled as unprovable.
	token = readerHeartbeatFresh
	clock.now = fixtureBase + 800
	cycle(t, scanner)

	mark := fake.lastCall("IncidentRuntimeMark")
	if mark == nil {
		t.Fatalf("the cycle never marked its advance")
	}
	fresh := mark.args[1].(*float64)
	if fresh == nil {
		t.Fatalf("continuity was not stamped on recovery")
	}
	if *fresh != clock.now {
		t.Errorf("stamped continuity = %v, want this observation moment %v", *fresh, clock.now)
	}
}

func TestScannerStaleHeartbeatClearsContinuity(t *testing.T) {
	fake := armedFake(fixtureBase)
	fake.state.ReaderFreshSince = ptrFloat(fixtureBase - 600)
	clock := &movableClock{now: fixtureBase + 320}
	scanner := New(Options{
		History:         fake,
		Clock:           clock.Now,
		ReaderHeartbeat: func() *string { token := "stale"; return &token },
	})
	if !scanner.Start() {
		t.Fatalf("Start refused a valid activation")
	}
	t.Cleanup(scanner.Stop)

	cycle(t, scanner)

	if got := fake.lastCall("IncidentRuntimeMark").args[1].(*float64); got != nil {
		t.Errorf("continuity = %v, want cleared by a stale heartbeat", *got)
	}
}

func TestScannerStopIsTerminalAndIdempotent(t *testing.T) {
	fake := armedFake(fixtureBase)
	clock := &movableClock{now: fixtureBase + 320}
	scanner := New(Options{History: fake, Clock: clock.Now})
	if !scanner.Start() {
		t.Fatalf("Start refused a valid activation")
	}

	scanner.Stop()
	if scanner.Start() {
		t.Errorf("a stopped scanner was restarted")
	}
	// Stopping twice must not panic on a closed channel or block on a goroutine that
	// already returned.
	scanner.Stop()

	status := scanner.Status()
	if status.Enabled || status.Running {
		t.Errorf("enabled/running = %v/%v, want false/false", status.Enabled, status.Running)
	}
	// A stopped scanner is inert: RunOnce must not touch the store either.
	before := len(fake.calls)
	scanner.RunOnce()
	if len(fake.calls) != before {
		t.Errorf("a stopped scanner ran a cycle")
	}
}

func TestScannerStatusIsClosedAndNilSafe(t *testing.T) {
	var dark *Scanner
	status := dark.Status()
	if status.Enabled || status.Running || status.Phase != PhaseWarmup {
		t.Errorf("nil scanner status = %+v, want a dark warmup", status)
	}
	// Every lifecycle call is nil-safe, so a caller that never built a scanner cannot
	// panic through it.
	dark.Start()
	dark.RunOnce()
	dark.Stop()

	scanner := New(Options{})
	// A zero Options has no history: Start refuses rather than spawning a loop over a
	// nil sink.
	if scanner.Start() {
		t.Errorf("Start accepted a scanner with no history")
	}
}
