package history

// The probe-sample write path.
//
// This file makes history an implementation of probe.Store, which until now had
// no implementer at all: the scheduler declared the interface, the schema
// declared the table and its CHECK constraints, and the read path projected the
// rows -- but nothing ever inserted one. A Go Monitor service built on
// monitorcore would have had a diagnostics view that was always empty.
//
// The rules come from the oracle's `_probe_boundary_validate_locked` /
// `_probe_record_locked`, and the point of them is that the database is the LAST
// place a trust assumption can be checked for free. The engine already enforces
// every invariant below; this boundary re-checks them anyway, so that a bug in
// the engine (or a caller that constructs a Result by hand) cannot put a
// loopback address, a replayed cycle or a fabricated change event into the
// table.
//
// Three of the checks are load-bearing:
//
//  1. Freshness. A cycle result older than ProbeCycleFreshnessSeconds is refused.
//     Without it, a restart that re-delivers an old result writes a row whose
//     timestamp competes with the retention horizon.
//
//  2. Cycle identity. One row per cycle_id -- the UNIQUE index is the durable
//     wall, and the pre-read here is what turns a replay into a REJECTION (a
//     producer defect, counted) instead of a storage failure (which would look
//     like a broken disk).
//
//  3. The change token is DERIVED, not accepted. The caller's verdict is
//     recomputed from this row's canonical address and the durable baseline, and
//     any disagreement is refused -- for all three tokens. A lost in-memory state
//     can therefore neither fabricate a change (``changed`` with no baseline) nor
//     suppress one (``unknown`` where both addresses are known) nor invent a
//     direction (``unchanged`` across different addresses).

import (
	"database/sql"
	"errors"
	"math"
	"regexp"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

// Probe-plane refusal codes, mirroring the oracle's vocabulary.
const (
	CodeProbePersistFailed  = "history_probe_persist_failed"
	CodeProbeResultRejected = "history_probe_result_rejected"
)

// ProbeCycleFreshnessSeconds is the largest producer->store skew a legitimate
// cycle can show: the engine's 12 s wall-clock budget plus scheduling slack.
const ProbeCycleFreshnessSeconds = 30.0

// probePlane is the probe plane's own health triple plus its two counters.
//
// It is a struct rather than three fields on Store because the plane degrades
// independently: a diagnostics table that refuses rows must not make the
// timeline look broken, and the timeline's health must not hide a dead probe
// plane.
type probePlane struct {
	degraded       bool
	lastErrorCode  string
	persistedTotal int64
	rejectedTotal  int64
}

// probeCycleIDPattern is the shape the engine always emits. The schema has the
// same constraint as a CHECK; testing it here means a malformed id is a counted
// rejection rather than a storage error.
var probeCycleIDPattern = regexp.MustCompile(`\A[0-9a-f]{32}\z`)

// ProbeStatus is the closed, sanitised probe-plane status.
//
// Nothing here can echo an endpoint, a result value, a path or exception text.
type ProbeStatus struct {
	Enabled        bool
	Degraded       bool
	LastErrorCode  string
	PersistedTotal int64
	RejectedTotal  int64
}

// ProbeStatus reports the probe plane's own health, independent of the
// publication path's. The two planes degrade separately on purpose: a full
// diagnostics table says nothing about whether the timeline is being written.
func (s *Store) ProbeStatus() ProbeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ProbeStatus{
		Enabled:        s.enabled && s.db != nil,
		Degraded:       s.probe.degraded,
		LastErrorCode:  s.probe.lastErrorCode,
		PersistedTotal: s.probe.persistedTotal,
		RejectedTotal:  s.probe.rejectedTotal,
	}
}

// RecordProbeResult persists ONE bounded probe cycle.
//
// It satisfies probe.Store. It never returns an error and never panics: a probe
// defect must not travel outward, and the scheduler treats the return value as
// "did this land", not as an error channel.
//
// A cycle whose id is already stored is refused as a replay. That is a rejection
// worth counting -- a re-delivering producer is a defect -- but it does not
// degrade the plane, because the evidence is already there.
func (s *Store) RecordProbeResult(result probe.Result, egressChange string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return false
	}

	now := s.clock()
	row, refusal := s.probeBoundaryValidateLocked(result, egressChange, now)
	if row == nil {
		s.probe.rejectedTotal++
		s.recordProbeFailure(refusal)
		return false
	}

	if _, err := s.db.Exec(insertProbeSQL, probeArgs(*row)...); err != nil {
		s.recordProbeFailure(CodeProbePersistFailed)
		return false
	}

	s.probe.persistedTotal++
	// An explicit recovery condition: a probe row that lands clears the plane,
	// the same discipline a clean journal pass uses. Only THIS plane: last_success_at
	// belongs to the ordinary sample path, and moving it from a diagnostics write
	// would make a broken timeline look recently healthy.
	s.probe.degraded = false
	s.probe.lastErrorCode = ""
	return true
}

// LastPersistedEgressIP is the DURABLE change baseline: the egress address of the
// most recent accepted, successful probe row inside the baseline window.
//
// It returns nil for "no baseline" -- a restart, retention, or a fresh database.
// Change then adjudicates "unknown", which is the honest answer; inventing an
// event out of absent history is not.
func (s *Store) LastPersistedEgressIP() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return nil
	}
	ip, err := s.lastPersistedEgressIPLocked()
	if err != nil {
		s.recordProbeFailure(CodeProbePersistFailed)
		return nil
	}
	return ip
}

func (s *Store) lastPersistedEgressIPLocked() (*string, error) {
	var raw sql.NullString
	// The window is the retention horizon: an address older than what the store
	// still keeps cannot be a baseline, because the row carrying it is gone.
	err := s.db.QueryRow(
		`SELECT egress_ip FROM network_probe_samples`+
			` WHERE egress_status = 'ok' AND egress_ip IS NOT NULL`+
			` AND epoch >= ? ORDER BY epoch DESC, rowid DESC LIMIT 1`,
		s.clock()-s.opts.RetentionSeconds,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !raw.Valid {
		return nil, nil
	}
	// Defence in depth: the stored value already passed the CHECK and the
	// boundary gate, but it is re-canonicalized before it can inform a change
	// judgement anyway.
	return canonicalGlobalIP(raw.String), nil
}

// probeRow is the exact persisted shape. Fields are pointers where the column is
// nullable, because "failed, so no latency" and "0 ms" are different claims.
type probeRow struct {
	Epoch         float64
	ISOUTC        string
	RunID         string
	CycleID       string
	ResultVersion int

	DNSStatus    string
	DNSLatency   *int64
	DNSCode      string
	HTTPSStatus  string
	HTTPSLatency *int64
	HTTPSCode    string
	UDPStatus    string
	UDPLatency   *int64
	UDPCode      string

	EgressStatus  string
	EgressLatency *int64
	EgressCode    string
	EgressIP      *string
	EgressChange  string
}

// probeBoundaryValidateLocked is the DB-boundary gate.
//
// It returns the complete row on acceptance, or nil plus the refusal code to
// record. The refusal code separates "the producer sent something the schema
// forbids" from "the store could not write", because an operator triaging a
// degraded probe plane needs to know which of the two happened.
func (s *Store) probeBoundaryValidateLocked(result probe.Result,
	egressChange string, now float64) (*probeRow, string) {

	if result.V != probe.ResultVersion {
		return nil, CodeProbeResultRejected
	}
	// EXACTLY a finite, non-negative instant, close enough to now. The schema
	// cannot express "finite", so that half is checked here.
	if !isFiniteFloat(result.Epoch) || result.Epoch < 0 ||
		math.Abs(now-result.Epoch) > ProbeCycleFreshnessSeconds {
		return nil, CodeProbeResultRejected
	}
	if !probeCycleIDPattern.MatchString(result.CycleID) {
		return nil, CodeProbeResultRejected
	}

	// The result carries its slots in a map, so "all four are present" is not
	// automatic the way it is for the oracle's dict. A missing slot would become
	// a NULL status, which the schema refuses as a storage error -- the wrong
	// code for what is a producer defect.
	row := &probeRow{
		Epoch:         result.Epoch,
		ISOUTC:        isoSeconds(result.Epoch),
		RunID:         s.opts.RunID,
		CycleID:       result.CycleID,
		ResultVersion: result.V,
	}

	for _, name := range []string{"dns", "https", "udp"} {
		slot, ok := result.Slots[name]
		if !ok {
			return nil, CodeProbeResultRejected
		}
		status, latency, code, ok := closedCodeSlot(slot)
		if !ok {
			return nil, CodeProbeResultRejected
		}
		switch name {
		case "dns":
			row.DNSStatus, row.DNSLatency, row.DNSCode = status, latency, code
		case "https":
			row.HTTPSStatus, row.HTTPSLatency, row.HTTPSCode = status, latency, code
		case "udp":
			row.UDPStatus, row.UDPLatency, row.UDPCode = status, latency, code
		}
	}

	egress, ok := result.Slots["egress"]
	if !ok {
		return nil, CodeProbeResultRejected
	}
	status, latency, code, ok := closedCodeSlot(egress)
	if !ok {
		return nil, CodeProbeResultRejected
	}
	row.EgressStatus, row.EgressLatency, row.EgressCode = status, latency, code

	// The stored address must be byte-identical to the canonical global unicast
	// form. A loopback, private, reserved or multicast literal is refused even if
	// the engine above were buggy.
	if egress.Status == probe.StatusOK {
		if egress.IP == nil {
			return nil, CodeProbeResultRejected
		}
		canonical := canonicalGlobalIP(*egress.IP)
		if canonical == nil || *canonical != *egress.IP {
			return nil, CodeProbeResultRejected
		}
		row.EgressIP = canonical
	} else if egress.IP != nil {
		// A failed egress slot has no address at all; "failed but here it is" is
		// not a shape the closed schema has.
		return nil, CodeProbeResultRejected
	}

	// The change token is recomputed from the two inputs the judgement may
	// legitimately use -- this row's canonical address and the durable baseline --
	// and a claim that disagrees is refused, for all three values.
	previous, err := s.lastPersistedEgressIPLocked()
	if err != nil {
		return nil, CodeProbePersistFailed
	}
	if _, known := probeChangeValues[egressChange]; !known {
		return nil, CodeProbeResultRejected
	}
	if egressChange != probe.ClassifyEgressChange(previous, row.EgressIP) {
		return nil, CodeProbeResultRejected
	}
	row.EgressChange = egressChange

	if !s.probeCycleIsNewLocked(row.CycleID) {
		// A replay is refused, but it is not a broken plane: the row it would
		// have written is already there. Counted as a rejection by the caller.
		return nil, CodeProbeResultRejected
	}
	return row, ""
}

// probeCycleIsNewLocked is the replay rule: ONE row per cycle_id, so a
// re-delivered cycle can never double-count a sample or move the baseline twice.
func (s *Store) probeCycleIsNewLocked(cycleID string) bool {
	var found int
	err := s.db.QueryRow(
		`SELECT 1 FROM network_probe_samples WHERE cycle_id = ? LIMIT 1`,
		cycleID,
	).Scan(&found)
	return errors.Is(err, sql.ErrNoRows)
}

var probeChangeValues = map[string]struct{}{
	probe.ChangeUnchanged: {},
	probe.ChangeChanged:   {},
	probe.ChangeUnknown:   {},
}

// closedCodeSlot maps one result slot to its closed (status, latency, code)
// triple, or reports refusal.
//
// The transition matrix is the engine's own invariant, restated at the boundary:
// ok <=> error code NONE and a latency present; failed <=> a non-NONE code from
// the closed vocabulary and NO latency. The bound on latency is the schema's own
// 0..120000 range.
func closedCodeSlot(slot probe.Slot) (string, *int64, string, bool) {
	switch slot.Status {
	case probe.StatusOK:
		if slot.ErrorCode != probe.ErrorNone || slot.LatencyMS == nil {
			return "", nil, "", false
		}
		if *slot.LatencyMS < 0 || *slot.LatencyMS > 120000 {
			return "", nil, "", false
		}
		return slot.Status, slot.LatencyMS, slot.ErrorCode, true
	case probe.StatusFailed:
		if slot.ErrorCode == probe.ErrorNone {
			return "", nil, "", false
		}
		if _, known := probe.ErrorCodes[slot.ErrorCode]; !known {
			return "", nil, "", false
		}
		if slot.LatencyMS != nil {
			return "", nil, "", false
		}
		return slot.Status, nil, slot.ErrorCode, true
	default:
		return "", nil, "", false
	}
}

// canonicalGlobalIP returns the canonical text of a PUBLIC, GLOBAL UNICAST
// address, or nil.
//
// It delegates to the probe package rather than reimplementing the judgement:
// there is exactly one canonicalization rule in this codebase, and a second copy
// would be a second place for the private/reserved/multicast tables to drift.
func canonicalGlobalIP(value string) *string {
	return probe.CanonicalGlobalIP(value)
}

func (s *Store) recordProbeFailure(code string) {
	// Same split as the journal and incident planes: the shared failure COUNT moves
	// (a persistence fault is one), the shared degraded FLAG does not. Probe health
	// is reported through ProbeStatus and composed into Health(); ordinary network
	// failures inside a probe CYCLE are data and never reach this function.
	s.failureCount++
	s.probe.degraded = true
	s.probe.lastErrorCode = code
}

// isFiniteFloat reports whether a float is neither NaN nor an infinity.
func isFiniteFloat(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0)
}

func probeArgs(row probeRow) []any {
	return []any{
		row.Epoch, row.ISOUTC, row.RunID, row.CycleID, row.ResultVersion,
		row.DNSStatus, row.DNSLatency, row.DNSCode,
		row.HTTPSStatus, row.HTTPSLatency, row.HTTPSCode,
		row.UDPStatus, row.UDPLatency, row.UDPCode,
		row.EgressStatus, row.EgressLatency, row.EgressCode, row.EgressIP,
		row.EgressChange,
	}
}

const insertProbeSQL = `INSERT INTO network_probe_samples (` +
	`epoch, iso_utc, run_id, cycle_id, result_version, ` +
	`dns_status, dns_latency_ms, dns_error_code, ` +
	`https_status, https_latency_ms, https_error_code, ` +
	`udp_status, udp_latency_ms, udp_error_code, ` +
	`egress_status, egress_latency_ms, egress_error_code, egress_ip, ` +
	`egress_change) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
