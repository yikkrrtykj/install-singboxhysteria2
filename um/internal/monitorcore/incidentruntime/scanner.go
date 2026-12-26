// Package incidentruntime drives bounded incident scan cycles.
//
// This is the classifier's ONLY runtime consumer: one goroutine turns persisted,
// already-sanitized evidence into a bounded, deduplicated, recoverable incident
// lifecycle. The classifier itself stays pure -- no clock, no I/O -- and this package
// is where the clock lives.
//
// It is a separate package from monitorcore/incident on purpose. The classifier is a
// pure function over a bundle; this is a state machine over a database. Keeping them
// apart is what lets the differential corpus compare verdicts byte for byte without a
// clock or a store anywhere in the comparison, and it is why the classifier's own
// package has no dependency on history at all.
//
// Four properties are enforced here, and each one is a refusal:
//
//   - ABSOLUTE CONTAINMENT. A cycle's defect never travels outward: every failure
//     becomes one closed counter and one closed error code. The broker, the probe
//     scheduler, journal ingest and the web threads are never delayed by this one.
//
//   - ONE WRITE PER CYCLE AT MOST, AND ONLY WHEN SOMETHING MOVED. A re-scan of the
//     same complete bucket with a byte-identical verdict writes nothing. The test is a
//     GENERATION test (did this cycle evaluate a newer bucket?) rather than a verdict
//     test, so a genuinely newer bucket always advances the row even when the verdict
//     repeats.
//
//   - NO STICKY ATTRIBUTION. The open row's category is exactly what the CURRENT
//     classification says. A fail-closed insufficient_evidence genuinely replaces an
//     earlier reality_tcp_path, because the alternative -- preferring the more specific
//     earlier answer -- is how a monitor starts reporting a root cause it can no longer
//     prove.
//
//   - NOTHING IS INVENTED ON A LIMIT. A window that outgrows its budget closes from
//     the row's OWN last successful snapshot and then stops automatic discovery. It
//     does not classify the over-long window, because that would fabricate a bucket
//     the runtime never actually evaluated.
package incidentruntime

import (
	"math"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incident"
)

// The frozen analysis constants. The bucketing facts are REFERENCED from the
// classifier rather than restated, so there is exactly one definition of the grid.
const (
	BucketSeconds       = incident.BucketSeconds
	ScanIntervalSeconds = 30.0
	BucketGraceSeconds  = 15.0
	DiscoveryBuckets    = 5
	CloseCleanBuckets   = 3
	MaxAnalysisBuckets  = incident.MaxBuckets
)

// The closed four-token error vocabulary. No exception text, no paths, no stack: the
// code IS the whole message, because this counter reaches an operator page.
const (
	ErrorEvidenceReadFailed  = "evidence_read_failed"
	ErrorClassifyFailed      = "classify_failed"
	ErrorPersistFailed       = "persist_failed"
	ErrorRuntimeStateCorrupt = "runtime_state_corrupt"
)

// The closed phase vocabulary. A phase is a normal state, not a fault: rearm in
// particular is an operator-visible state with no failure counter.
const (
	PhaseWarmup   = "warmup"
	PhaseIdle     = "idle"
	PhaseOpen     = "open"
	PhaseRearm    = "rearm"
	PhaseDegraded = "degraded"
)

// Reader projection tokens.
const (
	readerProjectionStale = "stale"
	readerHeartbeatFresh  = "fresh"
)

// History is the single sink.
//
// It returns history.IncidentOutcome values rather than errors for the operator-shaped
// calls, which is what lets a precondition answer ("nothing to re-arm") stay distinct
// from a storage fault. The scanner treats both as failures of THIS cycle, but the
// distinction matters for the code it reports.
type History interface {
	IncidentActivate(floorEpoch float64) bool
	IncidentRuntimeMark(lastEvaluatedEnd float64, readerFreshSince *float64) bool
	IncidentRuntimeSnapshot() history.IncidentRuntimeSnapshot
	IncidentOpenWindow(analysisStart, firstSignal float64, tail history.IncidentTail) (int64, bool)
	IncidentUpdateWindow(incidentID int64, tail history.IncidentTail) bool
	IncidentCloseWindow(incidentID int64, tail history.IncidentTail, closureReason string) bool
	ClassifierBundle(windowStart, windowEnd float64, readerStatus string) (map[string]any, bool)
	JournalStatus(exchangeDir string, clock func() float64) history.JournalStatus
}

// cycleAbort is the internal containment token. It carries ONLY a closed code.
type cycleAbort struct{ code string }

func (a cycleAbort) Error() string { return a.code }

func abort(code string) cycleAbort { return cycleAbort{code: code} }

// Scanner is one bounded scan loop.
//
// It holds no storage state of its own and persists nothing directly: the history
// store is the single sink, and this goroutine is the only writer of the runtime state
// row. Restart continuation is therefore a read, never a repair.
type Scanner struct {
	history  History
	clock    func() float64
	reader   func() *string // nil means "no exchange directory configured"
	interval float64

	stop chan struct{}
	done chan struct{}

	mu sync.Mutex
	// started guards the one-shot lifecycle. A stopped scanner cannot be restarted:
	// Stop is terminal, matching the broker's contract, so a caller that reused one
	// would have to notice a silent no-op instead of a refusal.
	started bool
	stopped bool
	// running says the goroutine exists. It is NOT the same as started, because a
	// refused activation consumes the one-shot lifecycle without ever spawning a
	// loop -- and Stop must not then wait for a done channel nothing will close.
	running bool
	enabled bool

	cyclesCompleted int64
	cyclesFailed    int64
	lastErrorCode   string
	lastCycleFailed bool

	lastEvaluatedEnd *float64
	openIncidentID   *int64
	// rearmRequired is a CACHE of the store's durable gate, refreshed from every
	// cycle's snapshot. The store, never this field, is authority.
	rearmRequired bool
	// warmupGated says the newest cycle was held back by the discovery gate. A
	// restart keeps the persisted evaluation state until its own first cycle says
	// otherwise, so a dark scanner and a re-warming one both report warmup.
	warmupGated    bool
	discoveryFloor *float64
}

// Status is the closed read surface: counters, tokens and bools only. No categories,
// no windows, no exception text.
type Status struct {
	Enabled          bool
	Running          bool
	Phase            string
	CyclesCompleted  int64
	RuntimeFailures  int64
	LastErrorCode    string
	LastEvaluatedEnd *float64
	OpenIncident     bool
}

// Options configures a Scanner.
type Options struct {
	History History
	// Clock is the wall clock. It is a function rather than an interface so tests can
	// advance time without sleeping.
	Clock func() float64
	// ReaderHeartbeat returns the current heartbeat token ("fresh", "stale", ...), or
	// nil when the journal reader is not configured. It is a function rather than a
	// directory path because the heartbeat derivation lives in the journal plane, and
	// a second copy of it here would be a second definition of "fresh".
	ReaderHeartbeat func() *string
	ScanInterval    float64
}

// New builds a Scanner. A zero or negative interval falls back to the frozen default
// rather than spinning, and a nil clock falls back to the wall clock.
func New(opts Options) *Scanner {
	interval := opts.ScanInterval
	if !(interval > 0) || math.IsInf(interval, 0) || math.IsNaN(interval) {
		interval = ScanIntervalSeconds
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	return &Scanner{
		history:     opts.History,
		clock:       clock,
		reader:      opts.ReaderHeartbeat,
		interval:    interval,
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		warmupGated: true,
	}
}

// Start activates the one-way floor and spawns the scan goroutine. It is idempotent.
//
// A store that refuses activation or the initial continuity mark leaves the scanner
// DARK -- no goroutine, zero cycles, enabled false. That is deliberate: the
// alternative is a scanner that looks alive and has never evaluated a bucket.
func (s *Scanner) Start() bool {
	if s == nil || s.history == nil {
		return false
	}
	s.mu.Lock()
	if s.started {
		started, enabled := s.started, s.enabled
		s.mu.Unlock()
		return started && enabled
	}
	if s.stopped {
		s.mu.Unlock()
		return false
	}
	s.started = true
	s.mu.Unlock()

	if !s.activate() {
		return false
	}

	s.mu.Lock()
	s.enabled = true
	s.running = true
	s.mu.Unlock()
	go s.loop()
	return true
}

// activate pins the floor, breaks continuity, and reads the durable gates.
//
// It writes the continuity break BEFORE the goroutine exists, so a crash anywhere
// after this leaves a state the next start can honestly re-derive.
func (s *Scanner) activate() bool {
	defer func() {
		// Dark-start containment: activation defects leave the scanner dark rather
		// than half-enabled.
		if recover() != nil {
			s.mu.Lock()
			s.enabled = false
			s.mu.Unlock()
		}
	}()

	now := s.clock()
	floor := math.Ceil(now/BucketSeconds) * BucketSeconds
	if !s.history.IncidentActivate(floor) {
		return false
	}
	snapshot := s.readSnapshot()
	if snapshot.State == nil {
		return false
	}
	// A fresh heartbeat restarts continuity AT the floor; anything else leaves it
	// NULL. The two are different claims and collapsing them would let a scanner that
	// cannot see its reader borrow the previous process's freshness.
	var freshSince *float64
	if s.readerToken() == readerHeartbeatFresh {
		value := floor
		freshSince = &value
	}
	if !s.history.IncidentRuntimeMark(snapshot.State.LastEvaluatedEnd, freshSince) {
		return false
	}
	if snapshot.State.ActivationFloor <= 0 {
		// No floor landed: dark, and never an assumed one.
		return false
	}
	if !snapshot.State.RearmRequired && snapshot.State.DiscoveryFloor == nil {
		// An activated state that carries no discovery floor is CORRUPT. It never
		// falls back to the activation floor: that would re-admit the wider history
		// the lost gate had excluded, which is the opposite of fail-closed.
		return false
	}

	s.mu.Lock()
	s.rearmRequired = snapshot.State.RearmRequired
	s.lastCycleFailed = false
	s.lastErrorCode = ""
	if snapshot.State.LastEvaluatedEnd > 0 {
		value := snapshot.State.LastEvaluatedEnd
		s.lastEvaluatedEnd = &value
	} else {
		s.lastEvaluatedEnd = nil
	}
	s.discoveryFloor = snapshot.State.DiscoveryFloor
	s.openIncidentID = snapshot.State.OpenIncidentID
	// The phase is DERIVED from the durable gate and the grid position, never assumed
	// from what a previous process happened to do.
	s.warmupGated = !s.rearmRequired &&
		s.warming(s.discoveryFloor, s.lastCompleteEnd(snapshot.State.ActivationFloor))
	s.mu.Unlock()
	return true
}

// Stop ends the loop. It is terminal: a stopped scanner cannot be restarted, so a
// caller cannot mistake a refused restart for a running one.
func (s *Scanner) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	already := s.stopped
	s.stopped = true
	s.enabled = false
	// Joining a goroutine that was never spawned would block for the full interval
	// and then return as if the loop had drained. running is the channel's partner.
	join := s.running
	s.running = false
	s.mu.Unlock()
	if already {
		return
	}
	close(s.stop)
	if join {
		// The join bound mirrors the probe scheduler's: one interval plus a courtesy
		// margin, so a slow cycle delays shutdown by a bounded amount and no more.
		select {
		case <-s.done:
		case <-time.After(time.Duration((s.interval + 3.0) * float64(time.Second))):
		}
	}
}

// RunOnce performs exactly one bounded cycle. It never panics and never returns an
// error: a defect becomes one closed counter and one closed code.
func (s *Scanner) RunOnce() {
	if s == nil {
		return
	}
	s.mu.Lock()
	enabled := s.enabled
	s.mu.Unlock()
	if !enabled {
		return
	}
	if err := s.runCycle(); err != nil {
		code := ErrorRuntimeStateCorrupt
		if aborted, ok := err.(cycleAbort); ok {
			code = aborted.code
		}
		s.noteFailure(code)
		return
	}
	s.noteSuccess()
}

func (s *Scanner) loop() {
	defer close(s.done)
	ticker := time.NewTicker(time.Duration(s.interval * float64(time.Second)))
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			// Absolute containment: nothing from a cycle may travel outward on this
			// goroutine toward anything else in the process.
			func() {
				defer func() { _ = recover() }()
				s.RunOnce()
			}()
		}
	}
}

// runCycle is one cycle, returning a closed code on any refusal.
func (s *Scanner) runCycle() error {
	snapshot := s.readSnapshot()
	state := snapshot.State
	if state == nil {
		// The seed guarantees the row; its absence is an unknown shape, not an inert
		// one. Reported as corrupt rather than as "not activated yet" because the two
		// need different operator responses: an inert row is a normal pre-start
		// state, a missing row is a store that cannot be trusted.
		return abort(ErrorRuntimeStateCorrupt)
	}
	floor := state.ActivationFloor
	if floor <= 0 {
		// Inert row: activation has not landed. Not a failure.
		return nil
	}
	gate, err := s.discoveryGate(state)
	if err != nil {
		return err
	}
	readerFresh := s.deriveReaderFresh(state.ReaderFreshSince)
	lastEndPtr := s.lastCompleteEnd(floor)
	if lastEndPtr == nil {
		s.mu.Lock()
		s.warmupGated = true
		s.mu.Unlock()
		return s.mark(nil, readerFresh, state)
	}
	lastEnd := *lastEndPtr

	if snapshot.OpenIncident != nil {
		evaluated, err := s.openCycle(snapshot.OpenIncident, lastEnd, readerFresh)
		if err != nil {
			return err
		}
		s.refreshWarmup(lastEnd)
		return s.mark(evaluated, readerFresh, state)
	}
	if gate == nil {
		// The rearm gate: the goroutine keeps running and continuity stays honest, but
		// NOTHING is classified. An outage period that outlived its frozen window must
		// not become a new baseline.
		s.refreshWarmup(lastEnd)
		return s.mark(nil, readerFresh, state)
	}
	evaluated, err := s.discoveryCycle(*gate, lastEnd, readerFresh)
	if err != nil {
		return err
	}
	s.refreshWarmup(lastEnd)
	return s.mark(evaluated, readerFresh, state)
}

// refreshWarmup derives the phase from the durable gate as it stands AFTER this
// cycle, not from what the cycle happened to write. A clean close moved the floor to
// its own signal end in the store's transaction, so this very cycle already reports
// warmup.
func (s *Scanner) refreshWarmup(lastEnd float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warmupGated = !s.rearmRequired && s.warming(s.discoveryFloor, &lastEnd)
}

// warming is the ONE predicate for the discovery gate: automatic discovery is held
// back until the last DiscoveryBuckets window lies wholly at or after the durable
// gate. A missing gate or a grid with no complete bucket yet warms up fail-closed.
func (s *Scanner) warming(gate, lastEnd *float64) bool {
	if gate == nil || lastEnd == nil {
		return true
	}
	return *lastEnd-DiscoveryBuckets*BucketSeconds < *gate
}

// discoveryGate reads the warmup floor plus the rearm gate from the store every cycle.
func (s *Scanner) discoveryGate(state *history.IncidentRuntimeState) (*float64, error) {
	discovery := state.DiscoveryFloor
	s.mu.Lock()
	s.rearmRequired = state.RearmRequired
	if !state.RearmRequired {
		if discovery == nil {
			s.mu.Unlock()
			// An activated state with no discovery floor is corrupt. It never falls
			// back to the activation floor.
			return nil, abort(ErrorRuntimeStateCorrupt)
		}
		value := *discovery
		s.discoveryFloor = &value
	}
	s.mu.Unlock()
	if state.RearmRequired {
		return nil, nil
	}
	return discovery, nil
}

// discoveryCycle is the IDLE stage: analyze the last DiscoveryBuckets complete buckets
// and open a row only on an incident verdict.
func (s *Scanner) discoveryCycle(gate, lastEnd float64, readerFresh *float64) (*float64, error) {
	windowStart := lastEnd - DiscoveryBuckets*BucketSeconds
	if s.warming(&gate, &lastEnd) {
		return nil, nil
	}
	detection, err := s.detect(windowStart, lastEnd, readerFresh)
	if err != nil {
		return nil, err
	}
	classification := detection.Classification
	if classification.Status != incident.StatusIncident {
		return &lastEnd, nil
	}
	evidenceBits, unknownBits, err := encodeBits(classification)
	if err != nil {
		return nil, err
	}
	analysisStart := detection.FirstSignalEpoch -
		incident.MinBaselineBuckets*BucketSeconds
	incidentID, err := s.openRow(classification.Category, analysisStart,
		detection.FirstSignalEpoch, detection.LastSignalEpoch, lastEnd,
		evidenceBits, unknownBits)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.openIncidentID = &incidentID
	s.mu.Unlock()
	return &lastEnd, nil
}

// openCycle is the OPEN stage: extend the frozen window to the newest complete bucket
// and settle THIS cycle's verdict in place; close on a clean tail or a window limit.
func (s *Scanner) openCycle(row map[string]any, lastEnd float64, readerFresh *float64) (*float64, error) {
	windowStart, ok := columnEpoch(row["analysis_start_epoch"])
	if !ok {
		return nil, abort(ErrorRuntimeStateCorrupt)
	}
	count := int(math.Round((lastEnd - windowStart) / BucketSeconds))
	if count < 1 {
		return nil, abort(ErrorRuntimeStateCorrupt)
	}
	incidentID, ok := columnInt(row["incident_id"])
	if !ok || incidentID < 1 {
		return nil, abort(ErrorRuntimeStateCorrupt)
	}
	if count > MaxAnalysisBuckets {
		if err := s.closeWindowLimit(row, incidentID); err != nil {
			return nil, err
		}
		return nil, nil
	}

	detection, err := s.detect(windowStart, lastEnd, readerFresh)
	if err != nil {
		return nil, err
	}
	classification := detection.Classification
	evidenceBits, unknownBits, err := encodeBits(classification)
	if err != nil {
		return nil, err
	}
	indices := detection.AnomalyBucketIndex
	cleanTail := true
	for _, index := range indices {
		if index >= count-CloseCleanBuckets {
			cleanTail = false
			break
		}
	}
	lastSignal, err := advanceLastSignal(row, detection, indices)
	if err != nil {
		return nil, err
	}
	tail := history.IncidentTail{
		Category:      classification.Category,
		LastSignal:    lastSignal,
		ClassifiedEnd: lastEnd,
		Buckets:       int64(count),
		EvidenceBits:  evidenceBits,
		UnknownBits:   unknownBits,
	}
	if cleanTail {
		if err := s.closeClean(incidentID, tail); err != nil {
			return nil, err
		}
		return &lastEnd, nil
	}
	if unchanged(row, tail) {
		// Same bucket, same verdict: no write.
		return &lastEnd, nil
	}
	if !s.history.IncidentUpdateWindow(incidentID, tail) {
		return nil, abort(ErrorPersistFailed)
	}
	return &lastEnd, nil
}

// closeClean settles THIS cycle's detection as the terminal snapshot.
//
// The closed row is therefore the consistent snapshot of the last real
// classification, never a mix of this cycle's window and the previous row's verdict.
func (s *Scanner) closeClean(incidentID int64, tail history.IncidentTail) error {
	landed := func() (landed bool) {
		defer func() {
			if recover() != nil {
				landed = false
			}
		}()
		return s.history.IncidentCloseWindow(incidentID, tail, history.ClosureCleanBuckets)
	}()
	if !landed {
		return abort(ErrorPersistFailed)
	}
	s.mu.Lock()
	s.openIncidentID = nil
	// Mirror the gate the store moved in the SAME transaction: the closed row's clean
	// tail is the NEXT segment's baseline, so discovery is held back from THIS cycle.
	value := tail.LastSignal
	s.discoveryFloor = &value
	s.mu.Unlock()
	return nil
}

// closeWindowLimit fails CLOSED from the row's own last successful snapshot.
//
// This cycle never classified, so there is no current verdict to settle and inventing
// one would fabricate a bucket. The evaluated end does NOT advance and the gate flips
// to rearm in the same store transaction.
func (s *Scanner) closeWindowLimit(row map[string]any, incidentID int64) error {
	evidenceBits, okEvidence := columnInt(row["evidence_bits"])
	unknownBits, okUnknown := columnInt(row["unknown_bits"])
	category, okCategory := row["category"].(string)
	lastSignal, okSignal := columnEpoch(row["last_signal_epoch"])
	classifiedEnd, okEnd := columnEpoch(row["last_classified_end_epoch"])
	buckets, okBuckets := columnInt(row["buckets"])
	if !okEvidence || !okUnknown || !okCategory || !okSignal || !okEnd || !okBuckets {
		return abort(ErrorRuntimeStateCorrupt)
	}
	tail := history.IncidentTail{
		Category:      category,
		LastSignal:    lastSignal,
		ClassifiedEnd: classifiedEnd,
		Buckets:       buckets,
		EvidenceBits:  evidenceBits,
		UnknownBits:   unknownBits,
	}
	if !s.history.IncidentCloseWindow(incidentID, tail, history.ClosureWindowLimit) {
		return abort(ErrorPersistFailed)
	}
	s.mu.Lock()
	s.openIncidentID = nil
	s.rearmRequired = true
	s.discoveryFloor = nil
	s.mu.Unlock()
	return nil
}

// detect is the conservative reader projection: fresh only when continuity exists AND
// begins at or before the window start, so every journal negative the classifier
// settles on has a positively proven witness window.
func (s *Scanner) detect(windowStart, windowEnd float64, readerFresh *float64) (incident.Detection, error) {
	status := readerProjectionStale
	if readerFresh != nil && *readerFresh <= windowStart {
		status = readerHeartbeatFresh
	}
	bundle, ok := s.history.ClassifierBundle(windowStart, windowEnd, status)
	if !ok {
		return incident.Detection{}, abort(ErrorEvidenceReadFailed)
	}
	return incident.Detect(bundle), nil
}

// openRow opens a window and points the runtime at it, in the store's transaction.
func (s *Scanner) openRow(category string, analysisStart, firstSignal,
	lastSignal, lastEnd float64, evidenceBits, unknownBits int64) (int64, error) {

	tail := history.IncidentTail{
		Category:      category,
		LastSignal:    lastSignal,
		ClassifiedEnd: lastEnd,
		Buckets:       DiscoveryBuckets,
		EvidenceBits:  evidenceBits,
		UnknownBits:   unknownBits,
	}
	incidentID, ok := s.history.IncidentOpenWindow(analysisStart, firstSignal, tail)
	if !ok || incidentID < 1 {
		return 0, abort(ErrorPersistFailed)
	}
	return incidentID, nil
}

// advanceLastSignal keeps the persisted last-anomaly end when there is no new anomaly,
// and otherwise takes the LATER of the two: a clock skew can never move the signal end
// backward.
func advanceLastSignal(row map[string]any, detection incident.Detection, indices []int) (float64, error) {
	persisted, ok := columnEpoch(row["last_signal_epoch"])
	if !ok {
		return 0, abort(ErrorRuntimeStateCorrupt)
	}
	if len(indices) == 0 {
		return persisted, nil
	}
	if !detection.HasSignal() {
		return 0, abort(ErrorClassifyFailed)
	}
	if detection.LastSignalEpoch > persisted {
		return detection.LastSignalEpoch, nil
	}
	return persisted, nil
}

// unchanged is the no-write test.
//
// It is a GENERATION test, not a verdict test: it holds only when this cycle evaluated
// the same complete bucket the row was last classified on AND every snapshot field
// matches. So a 30 s cadence re-scanning one bucket stays quiet, while a genuinely
// newer bucket always advances the row even on a byte-identical verdict.
func unchanged(row map[string]any, tail history.IncidentTail) bool {
	buckets, okBuckets := columnInt(row["buckets"])
	classifiedEnd, okEnd := columnEpoch(row["last_classified_end_epoch"])
	category, okCategory := row["category"].(string)
	lastSignal, okSignal := columnEpoch(row["last_signal_epoch"])
	evidenceBits, okEvidence := columnInt(row["evidence_bits"])
	unknownBits, okUnknown := columnInt(row["unknown_bits"])
	if !okBuckets || !okEnd || !okCategory || !okSignal || !okEvidence || !okUnknown {
		return false
	}
	return buckets == tail.Buckets &&
		classifiedEnd == tail.ClassifiedEnd &&
		category == tail.Category &&
		lastSignal == tail.LastSignal &&
		evidenceBits == tail.EvidenceBits &&
		unknownBits == tail.UnknownBits
}

// mark persists the per-cycle advance.
//
// The open pointer is deliberately NOT a parameter: it only moves inside the store's
// open/close transactions, so a plain mark can never desync it.
func (s *Scanner) mark(evaluatedEnd *float64, readerFresh *float64, state *history.IncidentRuntimeState) error {
	end := state.LastEvaluatedEnd
	if evaluatedEnd != nil {
		end = *evaluatedEnd
	}
	if !s.history.IncidentRuntimeMark(end, readerFresh) {
		return abort(ErrorPersistFailed)
	}
	if evaluatedEnd != nil {
		s.mu.Lock()
		value := *evaluatedEnd
		s.lastEvaluatedEnd = &value
		s.mu.Unlock()
	}
	return nil
}

// readSnapshot reads the runtime gate. A refusal is a corrupt state, not an absent one.
func (s *Scanner) readSnapshot() history.IncidentRuntimeSnapshot {
	snapshot := s.history.IncidentRuntimeSnapshot()
	return snapshot
}

// deriveReaderFresh implements the while-running continuity rule: a non-fresh heartbeat
// clears continuity, and a recovery from NULL stamps THIS observation moment -- never
// earlier, so later freshness can never retroactively repair settled journal negatives.
func (s *Scanner) deriveReaderFresh(persisted *float64) *float64 {
	if s.readerToken() != readerHeartbeatFresh {
		return nil
	}
	if persisted == nil {
		value := s.clock()
		return &value
	}
	value := *persisted
	return &value
}

// readerToken reads the heartbeat token. A missing token is NOT fresh.
func (s *Scanner) readerToken() string {
	if s.reader == nil {
		return ""
	}
	token := s.reader()
	if token == nil {
		return ""
	}
	return *token
}

// lastCompleteEnd is the newest bucket end at or below the grace-adjusted clock,
// aligned on the floor's grid. It returns nil before the first complete bucket.
func (s *Scanner) lastCompleteEnd(floor float64) *float64 {
	if floor <= 0 {
		return nil
	}
	now := s.clock()
	latest := floor + BucketSeconds*math.Floor(
		(now-BucketGraceSeconds-floor)/BucketSeconds)
	if latest < floor+BucketSeconds {
		return nil
	}
	return &latest
}

func (s *Scanner) noteSuccess() {
	s.mu.Lock()
	s.cyclesCompleted++
	s.lastCycleFailed = false
	s.lastErrorCode = ""
	s.mu.Unlock()
}

func (s *Scanner) noteFailure(code string) {
	s.mu.Lock()
	s.cyclesFailed++
	s.lastCycleFailed = true
	s.lastErrorCode = code
	s.mu.Unlock()
}

// Status is the closed read surface.
func (s *Scanner) Status() Status {
	if s == nil {
		return Status{Phase: PhaseWarmup}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// running, not started: a refused activation consumes the lifecycle without
	// spawning a goroutine, and reporting that as "running" is exactly the
	// looks-alive-but-never-evaluated state Start() exists to prevent.
	running := s.running && !s.stopped
	out := Status{
		Enabled:          s.enabled,
		Running:          running,
		CyclesCompleted:  s.cyclesCompleted,
		RuntimeFailures:  s.cyclesFailed,
		LastErrorCode:    s.lastErrorCode,
		LastEvaluatedEnd: s.lastEvaluatedEnd,
		OpenIncident:     s.openIncidentID != nil,
	}
	out.Phase = s.phaseLocked()
	return out
}

// phaseLocked derives the phase. Degraded dominates: the last cycle failed with no
// success since. A dark scanner never activated, so it reports warmup and zero
// counters.
func (s *Scanner) phaseLocked() string {
	if !s.enabled {
		return PhaseWarmup
	}
	if s.lastCycleFailed {
		return PhaseDegraded
	}
	if s.openIncidentID != nil {
		return PhaseOpen
	}
	// rearm dominates idle: it is a NORMAL phase with no failure counter, that only
	// says automatic discovery is durably stopped until an operator re-arms it.
	if s.rearmRequired {
		return PhaseRearm
	}
	if s.warmupGated {
		return PhaseWarmup
	}
	return PhaseIdle
}

// encodeBits converts a verdict's token lists to the persisted bitsets.
//
// A nil conversion means the verdict carried a token outside the closed vocabulary,
// which cannot happen through the classifier's own seal -- so it is reported as a
// classify defect rather than stored.
func encodeBits(classification incident.Classification) (int64, int64, error) {
	evidenceBits := incident.EvidenceToBits(classification.Evidence)
	unknownBits := incident.UnknownToBits(classification.Unknowns)
	if evidenceBits == nil || unknownBits == nil {
		return 0, 0, abort(ErrorClassifyFailed)
	}
	return *evidenceBits, *unknownBits, nil
}

// columnEpoch converts a scanned row column to a validated epoch.
func columnEpoch(value any) (float64, bool) {
	var number float64
	switch typed := value.(type) {
	case float64:
		number = typed
	case int64:
		number = float64(typed)
	default:
		return 0, false
	}
	if math.IsNaN(number) || math.IsInf(number, 0) || number < 0 {
		return 0, false
	}
	return number, true
}

// columnInt converts a scanned row column to an integer.
func columnInt(value any) (int64, bool) {
	switch typed := value.(type) {
	case int64:
		return typed, true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return 0, false
		}
		return int64(typed), true
	default:
		return 0, false
	}
}
