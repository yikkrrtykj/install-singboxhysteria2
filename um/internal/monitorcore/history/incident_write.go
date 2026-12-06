package history

// The incident-plane write path: windows, the runtime gate, and markers.
//
// Until now the incident plane had a schema, a read path and no writer. The
// classifier could produce a verdict and there was nowhere to put it, which means
// a Go monitor's incident timeline would have been permanently empty while
// `incident` reported itself healthy.
//
// Every rule here is transcribed from the oracle's `_incident_*_locked` family, and
// three of them are the reason this cannot be a thin INSERT wrapper:
//
//  1. THE POINTER RIDES THE TRANSACTION. Opening a window inserts the row and
//     points `incident_runtime_state.open_incident_id` at it in ONE transaction;
//     closing clears the pointer in the SAME transaction that closes the row. The
//     partial unique index refuses a second open row, but it cannot refuse a
//     pointer that outlives its row -- only the transaction can. A crash between
//     the two would leave a runtime state naming an incident that does not exist,
//     and the scanner's crash-recovery path reads exactly that pointer.
//
//  2. CLOSING MOVES THE DISCOVERY GATE. A `clean_buckets` close re-arms discovery
//     at the row's last signal, so its three clean buckets become the next
//     segment's baseline. A `window_limit` close drops the floor to NULL and raises
//     `rearm_required`, so automatic discovery stops fail-closed until an operator
//     re-arms it -- outage rows never become a new baseline by themselves. The
//     schema's CHECK enforces the two-sided consistency of that state.
//
//  3. A REFUSAL IS NEVER A SILENT NO-OP. `UPDATE ... WHERE state='open'` that
//     matches zero rows is a refusal: the target row is gone or already closed. A
//     writer that reported success there would tell the scanner it had persisted a
//     window when it had written nothing.
//
// Containment matches the probe plane: this is an independent health subsystem, so
// a refusal or a storage failure flips an incident-specific code and returns a
// value, never an error the scanner has to catch.

import (
	"database/sql"
	"errors"
	"math"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incident"
)

// Incident-plane refusal code, mirroring the oracle's vocabulary.
const (
	CodeIncidentPersistFailed = "history_incident_persist_failed"
)

// Incident classifier and closure vocabularies, frozen.
const (
	IncidentClassifierVersion = 1

	ClosureCleanBuckets = "clean_buckets"
	ClosureWindowLimit  = "window_limit"

	// IncidentBudgetMax is the closed bucket-count ceiling, from the schema.
	IncidentBudgetMax = 60
	// IncidentEvidenceBitsMax and IncidentUnknownBitsMax are the schema's column
	// bounds. A bit set wider than this cannot represent a reviewed token set.
	IncidentEvidenceBitsMax = 35184372088831
	IncidentUnknownBitsMax  = 268435455

	// IncidentBucketSeconds is the classifier's bucket width. The re-arm floor is
	// derived from it, so it must be the SAME grid the activation floor uses --
	// stated here as a constant rather than imported, matching the oracle's own
	// deliberate local statement.
	IncidentBucketSeconds = 60
)

// Marker kinds, frozen. A marker is an operator-declared instant, so the kind
// records WHY it exists; free text would be an unbounded field in a bounded table.
var MarkerKinds = map[string]struct{}{
	"tt_live_studio_login_failed": {},
	"operator_event":              {},
}

// incidentPlane is the incident writer's own health, not the timeline's.
//
// persistedTotal counts successful durable writes (window row, runtime mark, marker
// insert); rejectedTotal counts REFUSED calls -- malformed tails, a missing target
// row, a second open window. A refusal is not a fault, but it must be visible: a
// scanner that keeps calling with a category the schema will not take is broken in
// a way that looks exactly like an idle system from the outside.
type incidentPlane struct {
	degraded       bool
	lastErrorCode  string
	persistedTotal int64
	rejectedTotal  int64
}

// IncidentTail is one window's six mutable columns plus its lifecycle stamps.
//
// It is exported because the scanner composes it: the analysis state machine owns the
// decision and this boundary owns only the durable facts, so the two have to agree on
// one shape. Nothing here is validated on construction -- validateIncidentTail runs on
// every write, which is the only place the check cannot be skipped.
type IncidentTail struct {
	Category      string
	LastSignal    float64
	ClassifiedEnd float64
	Buckets       int64
	EvidenceBits  int64
	UnknownBits   int64
}

// IncidentOutcome is the closed answer an operator surface can carry.
//
// It exists because the web layer must send DIFFERENT status codes for three
// genuinely different events, and a bool cannot: "the gate was re-armed" is 200,
// "the preconditions no longer hold" is 409 (a stale view, not an error), and "the
// store could not answer" is 503. Collapsing the last two would report a full disk
// as an operator conflict and vice versa -- and the operator would then retry a
// request that cannot ever succeed.
//
// The spelling matches the oracle's OUTCOME_* tokens exactly, because these values
// cross the HTTP boundary.
type IncidentOutcome string

const (
	OutcomeOK           IncidentOutcome = "ok"
	OutcomeRecorded     IncidentOutcome = "recorded"
	OutcomeRejected     IncidentOutcome = "rejected"
	OutcomeRearmed      IncidentOutcome = "rearmed"
	OutcomeNotRearmable IncidentOutcome = "not_rearmable"
	OutcomeStoreUnavail IncidentOutcome = "store_unavailable"
	OutcomeMissing      IncidentOutcome = "missing"
)

// IncidentStatus is the closed incident-plane status.
//
// It reports counters and the one code, and NOTHING read back from the database.
// That is deliberate parity with probe_status: a status surface that queried the
// store could fail, and then "the plane is broken" and "the status call broke"
// would be indistinguishable. The durable gate state lives in
// IncidentRuntimeSnapshot, which is a different question with a different caller.
type IncidentStatus struct {
	Enabled        bool
	Degraded       bool
	LastErrorCode  string
	PersistedTotal int64
	RejectedTotal  int64
}

// IncidentStatus reports the incident plane's own health.
func (s *Store) IncidentStatus() IncidentStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return IncidentStatus{
		Enabled:        s.enabled && s.db != nil,
		Degraded:       s.incident.degraded,
		LastErrorCode:  s.incident.lastErrorCode,
		PersistedTotal: s.incident.persistedTotal,
		RejectedTotal:  s.incident.rejectedTotal,
	}
}

// IncidentActivate pins the activation floor.
//
// It is ONE-WAY: the first successful call fixes where runtime analysis may begin,
// and a later call with a different value is a no-op that still reports true.
// Re-activation can therefore never rewind the floor, which is what makes a
// scanner restart idempotent instead of a way to re-analyse old evidence.
//
// The first activation owns three columns in one statement, so a crash cannot
// leave a floor without its discovery gate.
func (s *Store) IncidentActivate(floorEpoch float64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return false
	}
	if !validEpoch(floorEpoch) {
		s.rejectIncident()
		return false
	}
	if err := s.incidentRuntimeRowLocked(); err != nil {
		s.failIncident()
		return false
	}

	var current float64
	if err := s.db.QueryRow(
		`SELECT activation_floor_epoch FROM incident_runtime_state WHERE id = 1`,
	).Scan(&current); err != nil {
		s.failIncident()
		return false
	}
	if current > 0 {
		// One-way: the first activation wins.
		//
		// This early return is an OPTIMISATION, not the guard. The authority is the
		// `activation_floor_epoch = 0.0` predicate on the UPDATE below, which is what
		// makes the rule hold against a concurrent second call and a restart alike.
		// Removing only this branch changes no behaviour (verified by injection);
		// removing the predicate rewinds the floor. Do not "simplify" the predicate
		// on the grounds that the branch above already handled it.
		return true
	}
	if _, err := s.db.Exec(
		`UPDATE incident_runtime_state SET activation_floor_epoch = ?,`+
			` discovery_floor_epoch = ?, rearm_required = 0`+
			` WHERE id = 1 AND activation_floor_epoch = 0.0`,
		floorEpoch, floorEpoch,
	); err != nil {
		s.failIncident()
		return false
	}
	s.clearIncidentFailure()
	return true
}

// IncidentOpenWindow opens ONE window and points the runtime at it, in one
// transaction. It returns the new id, or 0 on any refusal.
func (s *Store) IncidentOpenWindow(analysisStart, firstSignal float64,
	tail IncidentTail) (int64, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return 0, false
	}
	if !validEpoch(analysisStart) || !validEpoch(firstSignal) ||
		firstSignal < analysisStart {
		s.rejectIncident()
		return 0, false
	}
	validated, ok := validateIncidentTail(tail)
	if !ok {
		s.rejectIncident()
		return 0, false
	}
	now := s.clock()
	if !validEpoch(now) {
		s.rejectIncident()
		return 0, false
	}
	if err := s.incidentRuntimeRowLocked(); err != nil {
		s.failIncident()
		return 0, false
	}

	tx, err := s.db.Begin()
	if err != nil {
		s.failIncident()
		return 0, false
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.Exec(
		`INSERT INTO incident_windows (classifier_version, state, category,`+
			` analysis_start_epoch, first_signal_epoch, last_signal_epoch,`+
			` last_classified_end_epoch, closed_epoch, closure_reason, buckets,`+
			` evidence_bits, unknown_bits, created_epoch, updated_epoch)`+
			` VALUES (?, 'open', ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?)`,
		IncidentClassifierVersion, validated.Category, analysisStart,
		firstSignal, validated.LastSignal, validated.ClassifiedEnd,
		validated.Buckets, validated.EvidenceBits, validated.UnknownBits,
		now, now,
	)
	if err != nil {
		// The partial unique index refuses a second open row. That is a refusal,
		// not a storage fault: the scanner already has a window.
		s.rejectIncident()
		return 0, false
	}
	incidentID, err := result.LastInsertId()
	if err != nil || incidentID < 1 {
		s.failIncident()
		return 0, false
	}

	// The pointer rides the SAME transaction: both or neither.
	if _, err := tx.Exec(
		`UPDATE incident_runtime_state SET open_incident_id = ? WHERE id = 1`,
		incidentID,
	); err != nil {
		s.failIncident()
		return 0, false
	}
	if err := tx.Commit(); err != nil {
		s.failIncident()
		return 0, false
	}
	s.clearIncidentFailure()
	return incidentID, true
}

// IncidentUpdateWindow refreshes the open row in place.
//
// The six written columns are ONE snapshot of ONE classification. This boundary does
// not know or care which category is "more specific" -- it enforces only the durable
// facts, so no cross-generation stitching can happen here.
func (s *Store) IncidentUpdateWindow(incidentID int64, tail IncidentTail) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return false
	}
	if incidentID < 1 {
		s.rejectIncident()
		return false
	}
	validated, ok := validateIncidentTail(tail)
	if !ok {
		s.rejectIncident()
		return false
	}
	now := s.clock()
	if !validEpoch(now) {
		s.rejectIncident()
		return false
	}

	result, err := s.db.Exec(
		`UPDATE incident_windows SET category = ?, last_signal_epoch = ?,`+
			` last_classified_end_epoch = ?, buckets = ?, evidence_bits = ?,`+
			` unknown_bits = ?, updated_epoch = ?`+
			` WHERE incident_id = ? AND state = 'open'`,
		validated.Category, validated.LastSignal, validated.ClassifiedEnd,
		validated.Buckets, validated.EvidenceBits, validated.UnknownBits,
		now, incidentID,
	)
	if err != nil {
		s.failIncident()
		return false
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		// A missing or already-closed target is a refusal, never a silent no-op: a
		// writer that reported success here would tell the scanner it had persisted
		// a window it had not.
		s.rejectIncident()
		return false
	}
	s.clearIncidentFailure()
	return true
}

// IncidentCloseWindow closes the open row and moves the runtime gate, in one
// transaction.
func (s *Store) IncidentCloseWindow(incidentID int64, tail IncidentTail,
	closureReason string) bool {

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return false
	}
	if incidentID < 1 {
		s.rejectIncident()
		return false
	}
	switch closureReason {
	case ClosureCleanBuckets, ClosureWindowLimit:
	default:
		s.rejectIncident()
		return false
	}
	validated, ok := validateIncidentTail(tail)
	if !ok {
		s.rejectIncident()
		return false
	}
	now := s.clock()
	// closed_epoch must not precede the signal it closes over.
	if !validEpoch(now) || now < validated.LastSignal {
		s.rejectIncident()
		return false
	}
	if err := s.incidentRuntimeRowLocked(); err != nil {
		s.failIncident()
		return false
	}

	tx, err := s.db.Begin()
	if err != nil {
		s.failIncident()
		return false
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.Exec(
		`UPDATE incident_windows SET state = 'closed', category = ?,`+
			` last_signal_epoch = ?, last_classified_end_epoch = ?,`+
			` buckets = ?, evidence_bits = ?, unknown_bits = ?,`+
			` closed_epoch = ?, closure_reason = ?, updated_epoch = ?`+
			` WHERE incident_id = ? AND state = 'open'`,
		validated.Category, validated.LastSignal, validated.ClassifiedEnd,
		validated.Buckets, validated.EvidenceBits, validated.UnknownBits,
		now, closureReason, now, incidentID,
	)
	if err != nil {
		s.failIncident()
		return false
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		s.rejectIncident()
		return false
	}

	// The pointer clears in the SAME transaction, and so does the discovery gate.
	if closureReason == ClosureCleanBuckets {
		if _, err := tx.Exec(
			`UPDATE incident_runtime_state SET open_incident_id = NULL,`+
				` discovery_floor_epoch = ?, rearm_required = 0 WHERE id = 1`,
			validated.LastSignal,
		); err != nil {
			s.failIncident()
			return false
		}
	} else {
		if _, err := tx.Exec(
			`UPDATE incident_runtime_state SET open_incident_id = NULL,` +
				` discovery_floor_epoch = NULL, rearm_required = 1 WHERE id = 1`,
		); err != nil {
			s.failIncident()
			return false
		}
	}
	if err := tx.Commit(); err != nil {
		s.failIncident()
		return false
	}
	s.clearIncidentFailure()
	return true
}

// IncidentRuntimeMark advances how far the scanner has evaluated.
//
// The open-incident pointer is deliberately NOT a parameter: it only moves inside
// the open/close transactions, so a plain mark can never desync it.
func (s *Store) IncidentRuntimeMark(lastEvaluatedEnd float64,
	readerFreshSince *float64) bool {

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return false
	}
	if !validEpoch(lastEvaluatedEnd) {
		s.rejectIncident()
		return false
	}
	if readerFreshSince != nil && !validEpoch(*readerFreshSince) {
		s.rejectIncident()
		return false
	}
	if err := s.incidentRuntimeRowLocked(); err != nil {
		s.failIncident()
		return false
	}
	var fresh any
	if readerFreshSince != nil {
		fresh = *readerFreshSince
	}
	if _, err := s.db.Exec(
		`UPDATE incident_runtime_state SET last_evaluated_end_epoch = ?,`+
			` reader_fresh_since_epoch = ? WHERE id = 1`,
		lastEvaluatedEnd, fresh,
	); err != nil {
		s.failIncident()
		return false
	}
	s.clearIncidentFailure()
	return true
}

// IncidentRearm re-arms the window-limit gate.
//
// It takes NO floor argument, and that is the contract, not a convenience: the
// floor is the next whole-minute boundary at or after now, computed HERE from the
// store's own clock. A caller-supplied floor would let the web layer pick where
// discovery resumes, which is the one thing the window-limit close deliberately
// reserved for the operator's single "re-arm" action.
//
// It returns three distinct answers because the route needs three status codes:
// OutcomeRearmed (200), OutcomeNotRearmable (409 -- a stale view, the gate already
// moved and this request can never succeed), OutcomeStoreUnavail (503 -- a real
// persistence failure that IS worth retrying). A bool cannot carry that difference.
//
// The preconditions are restated in the WHERE clause rather than in a prior SELECT,
// so a view that went stale between the web layer's check and this call cannot
// re-arm a gate that has already moved.
func (s *Store) IncidentRearm() IncidentOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail
	}
	now := s.clock()
	if !validEpoch(now) {
		s.rejectIncident()
		return OutcomeNotRearmable
	}
	// The SAME bucket grid the activation floor uses: the re-arm floor is the next
	// whole-minute boundary at/after now.
	floor := math.Ceil(now/IncidentBucketSeconds) * IncidentBucketSeconds
	if err := s.incidentRuntimeRowLocked(); err != nil {
		s.failIncident()
		return OutcomeStoreUnavail
	}

	result, err := s.db.Exec(
		`UPDATE incident_runtime_state SET rearm_required = 0,`+
			` discovery_floor_epoch = ?`+
			` WHERE id = 1 AND activation_floor_epoch > 0`+
			` AND open_incident_id IS NULL AND discovery_floor_epoch IS NULL`+
			` AND rearm_required = 1`,
		floor,
	)
	if err != nil {
		s.failIncident()
		return OutcomeStoreUnavail
	}
	affected, err := result.RowsAffected()
	if err != nil {
		s.failIncident()
		return OutcomeStoreUnavail
	}
	if affected != 1 {
		// Nothing matched. That is a precondition answer, NOT a storage fault: the
		// gate is not in the window-limit state, so there is nothing to re-arm.
		// The rejected counter still moves, because an operator action that
		// changed nothing is exactly what the counter is for.
		s.rejectIncident()
		return OutcomeNotRearmable
	}
	s.clearIncidentFailure()
	return OutcomeRearmed
}

// MarkerRow is the exact 4-key projection of a stored marker.
//
// The label an operator sees is presentation (the presenter owns it), never
// storage: a marker row that carried free text would be an unbounded per-operator
// field in a table whose whole design is a closed vocabulary.
type MarkerRow struct {
	MarkerID     int64   `json:"marker_id"`
	Epoch        float64 `json:"epoch"`
	Kind         string  `json:"kind"`
	CreatedEpoch float64 `json:"created_epoch"`
}

// RecordMarker appends ONE closed-enum operator marker.
//
// There is no edit and no delete: a wrong marker is corrected by appending another
// one, so this table is an append-only log rather than mutable state.
//
// epoch is a POINTER because "the operator did not say when" and "the operator said
// epoch zero" are different requests. nil means now; a supplied value must be a
// finite non-negative instant that is neither in the future nor already older than
// the retention horizon -- a marker that retention would prune on its next pass is
// not history, it is a request to write a row that will not be readable.
//
// The three-way outcome matches the oracle: OutcomeRecorded with the stored row,
// OutcomeRejected when the candidate itself is refused (a 400 at the route),
// OutcomeStoreUnavail when the store is closed or the INSERT could not land (a 503).
// A persistence failure must never masquerade as a rejected candidate.
func (s *Store) RecordMarker(kind string, epoch *float64) (IncidentOutcome, *MarkerRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, nil
	}
	if _, known := MarkerKinds[kind]; !known {
		s.rejectIncident()
		return OutcomeRejected, nil
	}
	now := s.clock()
	if !validEpoch(now) {
		s.rejectIncident()
		return OutcomeRejected, nil
	}
	markerEpoch := now
	if epoch != nil {
		if !validEpoch(*epoch) {
			s.rejectIncident()
			return OutcomeRejected, nil
		}
		markerEpoch = *epoch
	}
	if markerEpoch > now || markerEpoch < now-s.opts.RetentionSeconds {
		// future-dated, or already past the horizon: both are shapes this surface
		// never accepts.
		s.rejectIncident()
		return OutcomeRejected, nil
	}
	result, err := s.db.Exec(
		`INSERT INTO operator_markers (epoch, kind, created_epoch)`+
			` VALUES (?, ?, ?)`,
		markerEpoch, kind, now,
	)
	if err != nil {
		s.failIncident()
		return OutcomeStoreUnavail, nil
	}
	id, err := result.LastInsertId()
	if err != nil || id < 1 {
		s.failIncident()
		return OutcomeStoreUnavail, nil
	}
	s.clearIncidentFailure()
	return OutcomeRecorded, &MarkerRow{
		MarkerID:     id,
		Epoch:        markerEpoch,
		Kind:         kind,
		CreatedEpoch: now,
	}
}

// incidentRuntimeRowLocked fails closed when the singleton row is absent.
//
// The open-time seed guarantees it; its absence mid-run is a hostile mutation. It is
// reported as a failure rather than silently recreated, because recreating it would
// reset the activation floor and the discovery gate to their defaults -- which is
// indistinguishable from a legitimate first activation.
func (s *Store) incidentRuntimeRowLocked() error {
	var id int64
	err := s.db.QueryRow(
		`SELECT id FROM incident_runtime_state WHERE id = 1`,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	return err
}

// validateIncidentTail applies the shared closed-shape validation for every window
// write. The raw candidate never reaches SQL.
func validateIncidentTail(tail IncidentTail) (IncidentTail, bool) {
	if !incident.IsWindowCategory(tail.Category) {
		return IncidentTail{}, false
	}
	if !validEpoch(tail.LastSignal) || !validEpoch(tail.ClassifiedEnd) {
		return IncidentTail{}, false
	}
	if tail.ClassifiedEnd < tail.LastSignal {
		return IncidentTail{}, false
	}
	if tail.Buckets < 1 || tail.Buckets > IncidentBudgetMax {
		return IncidentTail{}, false
	}
	if tail.EvidenceBits < 0 || tail.EvidenceBits > IncidentEvidenceBitsMax {
		return IncidentTail{}, false
	}
	if tail.UnknownBits < 0 || tail.UnknownBits > IncidentUnknownBitsMax {
		return IncidentTail{}, false
	}
	return tail, true
}

// validEpoch requires a finite, non-negative instant.
func validEpoch(value float64) bool {
	return isFiniteFloat(value) && value >= 0
}

func (s *Store) failIncident() {
	s.incident.degraded = true
	s.incident.lastErrorCode = CodeIncidentPersistFailed
	// The shared failure COUNT is incremented, the shared degraded FLAG is not.
	// That split is the oracle's, and it is load-bearing: `failure_count` answers
	// "how many writes went wrong in this process", which an incident refusal
	// genuinely is, while `degraded`/`last_error_code` answer "can the timeline be
	// trusted", which an incident refusal says nothing about. Incident
	// degradation is therefore reported ONLY through IncidentStatus.
	s.failureCount++
}

func (s *Store) rejectIncident() {
	s.incident.rejectedTotal++
	s.failIncident()
}

func (s *Store) clearIncidentFailure() {
	s.incident.persistedTotal++
	s.incident.degraded = false
	s.incident.lastErrorCode = ""
	// lastSuccessTS is deliberately NOT advanced here.
	//
	// It is the timeline's "the ordinary sample path last landed a row" stamp, and
	// the whole point of keeping incident health separate is that a refused close
	// must not be able to make a broken timeline look recently healthy. An
	// IncidentStatus() read is the only surface that reflects this write.
}
