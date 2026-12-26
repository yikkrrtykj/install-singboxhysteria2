package history

// The incident-plane READ path: the runtime snapshot, the closed projections the
// operator surface exposes, and the two evidence readers (the classifier's bundle
// and the per-section wire view).
//
// These live in a separate file from the writers because they answer a different
// question with a different failure mode. A refused WRITE is a decision the scanner
// made badly; a failed READ is a question the store could not answer, and the two
// must not share a return convention: every method here returns an
// IncidentOutcome so "the store is unavailable" is never spelled the same way as
// "there is no such row" (a bare nil would conflate them, and the web layer turns
// that difference into 503 versus 404).
//
// Three separate gates are restated here rather than trusted:
//
//   - Every projection is a fixed column list. There is no SELECT *: adding a column
//     to a table must not silently widen what an operator page or the classifier can
//     see.
//   - The evidence readers re-validate their window even though the caller derives
//     it. A caller-supplied window that is unordered, negative or non-finite is
//     refused on shape, not clamped.
//   - The two readers treat a row budget differently ON PURPOSE. The classifier's
//     bundle REFUSES the whole bundle when a section exceeds the budget, because
//     partial evidence classified as complete is a false verdict. The wire view
//     truncates and says so, because presentation may be cut but classification may
//     not.

import (
	"database/sql"
	"errors"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incident"
)

// IncidentWindowColumns is the exact persisted projection of a window.
var IncidentWindowColumns = []string{
	"incident_id", "classifier_version", "state", "category",
	"analysis_start_epoch", "first_signal_epoch", "last_signal_epoch",
	"last_classified_end_epoch", "closed_epoch", "closure_reason",
	"buckets", "evidence_bits", "unknown_bits", "created_epoch",
	"updated_epoch",
}

// MarkerColumns is the exact persisted projection of a marker. The operator-facing
// label is presentation and is added by the presenter, never stored.
var MarkerColumns = []string{"marker_id", "epoch", "kind", "created_epoch"}

// ClassifierBundleRowBudget is the per-section row ceiling for ONE bundle.
//
// It mirrors the classifier's own section bound. A section that exceeds it makes the
// whole bundle unreadable, because a truncated bundle would be classified as if it
// were complete.
const ClassifierBundleRowBudget = 2000

// ClassifierReaderStatuses is the closed pair of reader tokens the bundle accepts.
// The runtime derives "fresh"/"stale" from the heartbeat; every other reader token
// belongs to the journal surface, and the classifier consumes "stale" for any
// non-fresh derivation.
var ClassifierReaderStatuses = map[string]struct{}{
	"fresh": {}, "stale": {},
}

// IncidentRuntimeState is the durable scanner gate, as read back.
//
// The two pointers are the columns SQLite allows to be NULL, and the distinction is
// load-bearing: a nil OpenIncidentID means "no window is open", a nil DiscoveryFloor
// means "automatic discovery has no baseline", and neither is the same as zero.
type IncidentRuntimeState struct {
	RuntimeVersion   int64
	ActivationFloor  float64
	LastEvaluatedEnd float64
	ReaderFreshSince *float64
	OpenIncidentID   *int64
	DiscoveryFloor   *float64
	RearmRequired    bool
}

// IncidentRuntimeSnapshot is the state row plus the open window it names.
//
// The open row is nil both when no window is open AND when the pointer names a row
// that does not exist. Those are different facts, but they cannot be distinguished
// by a read that only sees the result: the pointer and the row are moved in one
// transaction, so a dangling pointer means the database was mutated outside this
// package. Reporting "no open incident" for it is the honest answer available -- the
// scanner's crash-recovery path reads exactly this and must not invent a window.
type IncidentRuntimeSnapshot struct {
	State        *IncidentRuntimeState
	OpenIncident map[string]any
}

// IncidentRuntimeSnapshot reads the scanner gate and the open window.
//
// It never raises: a storage failure records the incident-plane code and returns an
// empty snapshot, which the scanner reads as "nothing to recover".
func (s *Store) IncidentRuntimeSnapshot() IncidentRuntimeSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return IncidentRuntimeSnapshot{}
	}
	var out IncidentRuntimeSnapshot
	var (
		runtimeVersion int64
		activation     float64
		evaluatedEnd   float64
		readerFresh    sql.NullFloat64
		openID         sql.NullInt64
		discovery      sql.NullFloat64
		rearm          int64
	)
	err := s.db.QueryRow(
		`SELECT runtime_version, activation_floor_epoch,`+
			` last_evaluated_end_epoch, reader_fresh_since_epoch,`+
			` open_incident_id, discovery_floor_epoch, rearm_required`+
			` FROM incident_runtime_state WHERE id = 1`,
	).Scan(&runtimeVersion, &activation, &evaluatedEnd,
		&readerFresh, &openID, &discovery, &rearm)
	if errors.Is(err, sql.ErrNoRows) {
		// The seed guarantees the row. Its absence is reported as an absent state
		// rather than recreated here: recreating it would reset the activation floor
		// and the discovery gate, which is indistinguishable from a first activation.
		return IncidentRuntimeSnapshot{}
	}
	if err != nil {
		s.recordIncidentReadFailure()
		return IncidentRuntimeSnapshot{}
	}
	state := &IncidentRuntimeState{
		RuntimeVersion:   runtimeVersion,
		ActivationFloor:  activation,
		LastEvaluatedEnd: evaluatedEnd,
		RearmRequired:    rearm == 1,
	}
	if readerFresh.Valid {
		value := readerFresh.Float64
		state.ReaderFreshSince = &value
	}
	if openID.Valid {
		value := openID.Int64
		state.OpenIncidentID = &value
	}
	if discovery.Valid {
		value := discovery.Float64
		state.DiscoveryFloor = &value
	}
	out.State = state

	if state.OpenIncidentID != nil {
		row, err := s.queryOneLocked(
			`SELECT `+joinComma(IncidentWindowColumns)+
				` FROM incident_windows WHERE incident_id = ?`,
			*state.OpenIncidentID,
		)
		if err != nil {
			s.recordIncidentReadFailure()
			return IncidentRuntimeSnapshot{State: state}
		}
		out.OpenIncident = row
	}
	return out
}

// IncidentList is one bounded incident read.
type IncidentList struct {
	Incidents []map[string]any
	Truncated bool
	Limit     int64
}

// QueryIncidents reads the incident history, newest first.
//
// state is the filter: exactly "open", exactly "closed", or empty for both. Any
// other string is a caller defect, and it returns an EMPTY list rather than a
// refusal -- the oracle's behaviour, kept because the web layer has already
// validated the token and a 500 there would hide a real storage fault.
func (s *Store) QueryIncidents(state string, limit int64) (IncidentOutcome, IncidentList) {
	limit = clampQueryLimit(limit)
	out := IncidentList{Limit: limit}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, out
	}
	var (
		rows []map[string]any
		err  error
	)
	selectSQL := `SELECT ` + joinComma(IncidentWindowColumns) + ` FROM incident_windows`
	switch state {
	case "":
		rows, _, err = s.queryAllLocked(selectSQL+` ORDER BY incident_id DESC LIMIT ?`, limit+1)
	case "open", "closed":
		rows, _, err = s.queryAllLocked(selectSQL+` WHERE state = ? ORDER BY incident_id DESC LIMIT ?`, state, limit+1)
	default:
		return OutcomeOK, out
	}
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, IncidentList{Limit: limit}
	}
	if int64(len(rows)) > limit {
		out.Truncated = true
		rows = rows[:limit]
	}
	out.Incidents = rows
	return OutcomeOK, out
}

// IncidentDetail reads ONE window plus the markers inside its analysis window.
//
// The marker join is analysis_start <= epoch <= last_classified_end, the same rule
// the list row's marker_count uses: a marker outside the window the incident actually
// looked at is not evidence for it.
func (s *Store) IncidentDetail(incidentID int64) (IncidentOutcome, map[string]any) {
	if incidentID < 1 {
		return OutcomeMissing, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, nil
	}
	row, err := s.queryOneLocked(
		`SELECT `+joinComma(IncidentWindowColumns)+
			` FROM incident_windows WHERE incident_id = ?`, incidentID,
	)
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	if row == nil {
		return OutcomeMissing, nil
	}
	start, okStart := columnFloat(row["analysis_start_epoch"])
	end, okEnd := columnFloat(row["last_classified_end_epoch"])
	if !okStart || !okEnd {
		// A stored window whose own window bounds are not numbers is a storage fault,
		// not a missing row: refusing to join markers over garbage is correct, but
		// reporting "not found" would send the operator to the wrong place.
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	markers, _, err := s.queryAllLocked(
		`SELECT `+joinComma(MarkerColumns)+` FROM operator_markers`+
			` WHERE epoch >= ? AND epoch <= ?`+
			` ORDER BY epoch ASC, marker_id ASC`,
		start, end,
	)
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	row["markers"] = markers
	return OutcomeOK, row
}

// MarkerCount counts the markers inside a window.
//
// A zero means "no joined markers", which is a real answer; a read failure returns
// nil, because a fabricated zero would look exactly like a healthy empty join.
func (s *Store) MarkerCount(analysisStart, classifiedEnd float64) (IncidentOutcome, *int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, nil
	}
	var count int64
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM operator_markers WHERE epoch >= ? AND epoch <= ?`,
		analysisStart, classifiedEnd,
	).Scan(&count); err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	return OutcomeOK, &count
}

// MarkerList is one bounded marker read.
type MarkerList struct {
	Markers   []map[string]any
	Truncated bool
	Limit     int64
}

// QueryMarkers reads the marker log, newest epoch first.
func (s *Store) QueryMarkers(limit int64) (IncidentOutcome, MarkerList) {
	limit = clampQueryLimit(limit)
	out := MarkerList{Limit: limit}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, out
	}
	rows, _, err := s.queryAllLocked(
		`SELECT `+joinComma(MarkerColumns)+` FROM operator_markers`+
			` ORDER BY epoch DESC, marker_id DESC LIMIT ?`, limit+1,
	)
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, MarkerList{Limit: limit}
	}
	if int64(len(rows)) > limit {
		out.Truncated = true
		rows = rows[:limit]
	}
	out.Markers = rows
	return OutcomeOK, out
}

// MarkerGet reads ONE marker row.
func (s *Store) MarkerGet(markerID int64) (IncidentOutcome, map[string]any) {
	if markerID < 1 {
		return OutcomeMissing, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, nil
	}
	row, err := s.queryOneLocked(
		`SELECT `+joinComma(MarkerColumns)+
			` FROM operator_markers WHERE marker_id = ?`, markerID,
	)
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	if row == nil {
		return OutcomeMissing, nil
	}
	return OutcomeOK, row
}

// ClassifierBundle is THE evidence read the incident runtime gets.
//
// Every section is projected over its closed column list inside
// window_start <= epoch < window_end. The end is EXCLUSIVE, matching the
// classifier's bucket alignment: including the right edge would double-count the
// first row of the next window.
//
// A section that cannot fit its rows inside ClassifierBundleRowBudget REFUSES THE
// WHOLE BUNDLE. This is the single most important rule in this file: a truncated
// bundle would be classified as if it were complete, which turns "I only saw part of
// the outage" into a confident verdict about the wrong category.
func (s *Store) ClassifierBundle(windowStart, windowEnd float64, readerStatus string) (
	map[string]any, bool) {

	if !validEpoch(windowStart) || !validEpoch(windowEnd) || windowEnd <= windowStart {
		s.rejectIncidentRead()
		return nil, false
	}
	if _, known := ClassifierReaderStatuses[readerStatus]; !known {
		s.rejectIncidentRead()
		return nil, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return nil, false
	}

	degraded, code := s.evidenceHealthLocked()
	bundle := map[string]any{
		"window": map[string]any{
			"start_epoch": windowStart,
			"end_epoch":   windowEnd,
		},
		"health": map[string]any{
			"enabled":         s.enabled,
			"degraded":        degraded,
			"last_error_code": nullableString(code),
		},
		"reader": map[string]any{"status": readerStatus},
	}

	for _, section := range classifierSections {
		rows, _, err := s.queryAllLocked(
			`SELECT `+joinComma(section.Columns)+` FROM `+section.Table+
				` WHERE `+section.EpochColumn+` >= ? AND `+section.EpochColumn+` < ?`+
				` ORDER BY `+section.EpochColumn+` ASC LIMIT ?`,
			windowStart, windowEnd, ClassifierBundleRowBudget+1,
		)
		if err != nil {
			s.recordIncidentReadFailure()
			return nil, false
		}
		if len(rows) > ClassifierBundleRowBudget {
			// Over budget: refuse rather than truncate.
			s.rejectIncidentRead()
			return nil, false
		}
		bundle[section.Name] = rows
	}
	return bundle, true
}

// EvidenceSection is ONE subject-bound evidence section for the wire.
//
// The window is server-derived (the incident's analysis window, or a marker's span),
// and this method re-validates it anyway: exactly a finite, ordered, non-negative
// pair.
//
// Unlike the classifier's bundle, this path TRUNCATES and flags it. The asymmetry is
// the point: presentation may be cut, classification may not. The response carries
// retention_cutoff_epoch so the UI can say "some evidence may have aged out" without
// consulting a health field -- current health must never be read as incident-time
// health.
func (s *Store) EvidenceSection(section string, start, end float64) (
	IncidentOutcome, map[string]any) {

	spec, ok := evidenceSectionByName(section)
	if !ok || !validEpoch(start) || !validEpoch(end) || end <= start {
		s.rejectIncidentRead()
		return OutcomeRejected, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return OutcomeStoreUnavail, nil
	}
	rows, _, err := s.queryAllLocked(
		`SELECT `+joinComma(spec.Columns)+` FROM `+spec.Table+
			` WHERE `+spec.EpochColumn+` >= ? AND `+spec.EpochColumn+` < ?`+
			` ORDER BY `+spec.EpochColumn+` ASC LIMIT ?`,
		start, end, ClassifierBundleRowBudget+1,
	)
	if err != nil {
		s.recordIncidentReadFailure()
		return OutcomeStoreUnavail, nil
	}
	truncated := len(rows) > ClassifierBundleRowBudget
	if truncated {
		rows = rows[:ClassifierBundleRowBudget]
	}
	return OutcomeOK, map[string]any{
		"rows":      rows,
		"truncated": truncated,
		// The UI needs the cutoff to explain a short section honestly.
		"retention_cutoff_epoch": s.clock() - s.opts.RetentionSeconds,
	}
}

// classifierSection is one evidence table plus its window column and projection.
type classifierSection struct {
	Name        string
	Table       string
	EpochColumn string
	Columns     []string
}

// The six sections, in the classifier's own order.
//
// The column lists are the EVIDENCE subsets, which are narrower than the store's
// own: run_id, cycle_id, result_version and the reader fingerprint have no
// presentation meaning and never leave the store. egress_ip IS visible, because
// correlating a public egress address is the whole point of the probe section.
var (
	evidenceSampleColumns = []string{
		"epoch", "iso_utc", "collector_stale", "api_status",
		"total_active_connections", "reality_active_connections",
		"hysteria2_active_connections", "other_active_connections",
		"uplink_rate", "downlink_rate",
		"skipped_events", "duplicate_events", "identity_conflicts",
		"abandoned_on_reset",
	}
	evidenceDeviceColumns = []string{
		"epoch", "iso_utc", "device", "inbound", "active_connections",
		"device_status", "uplink_rate", "downlink_rate",
		"uplink_total", "downlink_total", "reason",
	}
	evidenceProbeColumns = []string{
		"epoch", "iso_utc",
		"dns_status", "dns_latency_ms", "dns_error_code",
		"https_status", "https_latency_ms", "https_error_code",
		"udp_status", "udp_latency_ms", "udp_error_code",
		"egress_status", "egress_latency_ms", "egress_error_code",
		"egress_ip", "egress_change",
	}
	evidenceJournalColumns = []string{"seq", "ts", "cls", "proto", "port", "dcls", "n"}
	evidenceAuditColumns   = []string{"epoch", "kind", "seq", "code"}
)

var classifierSections = []classifierSection{
	{"samples", "timeline_samples", "epoch", evidenceSampleColumns},
	{"device_states", "device_protocol_states", "epoch", evidenceDeviceColumns},
	{"probe_rows", "network_probe_samples", "epoch", evidenceProbeColumns},
	{"journal_events", "journal_events", "ts", evidenceJournalColumns},
	{"audit", "journal_ingest_audit", "epoch", evidenceAuditColumns},
}

// evidenceSectionByName resolves the wire section name to its reader spec.
//
// The map is the SAME table the bundle iterates, filtered to the five list sections:
// "window", "health" and "reader" are dict sections the bundle composes itself, and a
// wire request for one of them is refused rather than answered from a half-built
// bundle.
func evidenceSectionByName(name string) (classifierSection, bool) {
	for _, section := range classifierSections {
		if section.Name == name {
			return section, true
		}
	}
	return classifierSection{}, false
}

// queryAllLocked runs one bounded read and returns the rows in scan order.
//
// It deliberately does NOT normalise ordering or truncate: each caller has its own
// reason for the order it asked for, and truncation here would hide which caller
// wanted which.
func (s *Store) queryAllLocked(statement string, args ...any) ([]map[string]any, bool, error) {
	rows, err := s.db.Query(statement, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	return scanRows(rows)
}

// queryOneLocked reads at most one row. A missing row is (nil, nil), not an error:
// "not found" and "the store broke" are different answers and the callers say so.
func (s *Store) queryOneLocked(statement string, args ...any) (map[string]any, error) {
	collected, _, err := s.queryAllLocked(statement, args...)
	if err != nil {
		return nil, err
	}
	if len(collected) == 0 {
		return nil, nil
	}
	return collected[0], nil
}

// scanRows materialises every row over the columns the driver reports.
func scanRows(rows *sql.Rows) ([]map[string]any, bool, error) {
	names, err := rows.Columns()
	if err != nil {
		return nil, false, err
	}
	var collected []map[string]any
	for rows.Next() {
		values := make([]any, len(names))
		targets := make([]any, len(names))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, false, err
		}
		row := make(map[string]any, len(names))
		for i, name := range names {
			row[name] = normalizeValue(values[i])
		}
		collected = append(collected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return collected, false, nil
}

// recordIncidentReadFailure degrades the incident plane for a READ fault.
func (s *Store) recordIncidentReadFailure() {
	s.failIncident()
}

// rejectIncidentRead counts a shape refusal on a read path.
func (s *Store) rejectIncidentRead() {
	s.incident.rejectedTotal++
	s.failIncident()
}

// clampQueryLimit matches the store-wide query bounds.
func clampQueryLimit(limit int64) int64 {
	if limit < 1 {
		return int64(schema.Query.LimitDefault)
	}
	if limit > int64(schema.Query.LimitMax) {
		return int64(schema.Query.LimitMax)
	}
	return limit
}

// columnFloat converts a scanned driver value to float64 without inventing one.
//
// It is distinct from asFloat, which reads a json.Number from the snapshot
// projection: this one reads what the SQLite driver returned, and a row column that
// is neither a real nor an integer must fail the conversion rather than become zero.
func columnFloat(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case int64:
		return float64(typed), true
	default:
		return 0, false
	}
}

// nullableString renders an empty code as SQL NULL in a JSON projection, so "no
// error" is not spelled as an empty string that a reader might treat as a code.
func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// ComputeWindowEnd is the exclusive upper bound for a window that starts at
// windowStart and covers bucketCount aligned buckets.
//
// Exported because the scanner and the bundle must agree on the arithmetic, and
// because an off-by-one here silently shifts every classification by one bucket.
func ComputeWindowEnd(windowStart float64, bucketCount int64) float64 {
	return windowStart + float64(bucketCount)*incident.BucketSeconds
}
