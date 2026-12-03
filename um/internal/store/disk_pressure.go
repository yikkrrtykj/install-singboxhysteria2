//go:build linux || windows || darwin

package store

// E2 — DISK PRESSURE MUST ACTUALLY CHANGE WHAT THE CENTER DOES.
//
// The measurement and the ladder existed; the behaviour did not. `DegradeGranularity`,
// `StopClientSummaries` and `EmergencyLatestOnly` were computed, reported on the System page and
// asserted in tests — and read by NOTHING. A percentage that only decorates a dashboard is not
// an enforcement.
//
// This file wires the ladder into the two paths that can actually protect the volume: the
// authenticated ingest paths. The rule it implements is deliberately the SAFE one:
//
//	at the emergency rung, REFUSE the write and let the node keep the report in its spool.
//
// Why refusal and not "latest-only"
// --------------------------------
// The contract's 95 % rung is worded as "only latest-state data is retained". Retaining only the
// latest state means DISCARDING the rest, and a lossy retention semantic for rev-7 is exactly
// what has not been approved. Silently dropping a node's reports is worse than making it hold
// them: the node spools, the operator sees a refusal, and no data is lost to a decision nobody
// took. So the emergency rung is enforced as a bounded, recoverable refusal.
//
// What this file deliberately does NOT do
// ---------------------------------------
//   - it never emits a FALSE ACK: a refused write returns an error, so the node cannot treat the
//     report as accepted;
//   - it never discards data: nothing is deleted, truncated or rewritten under pressure;
//   - it never touches the security ledger: durability is not traded for space;
//   - it never deletes protected history: retention is the only code that prunes, and it is not
//     driven from here;
//   - it never reports "0 %" when the measurement is unavailable: an unknown denominator is
//     `unknown`, which admits writes but is visibly NOT an all-clear.

import (
	"errors"
	"fmt"
)

// PressureClass is the closed vocabulary the store accepts from its gate.
//
// The strings match management.DiskPressureClass EXACTLY, and a test asserts the two sets are
// identical, because a silent drift would mean the gate never fires while every unit test on
// both sides still passes.
type PressureClass string

const (
	PressureUnknown       PressureClass = "unknown"
	PressureNormal        PressureClass = "normal"
	PressureWarning       PressureClass = "warning"
	PressureDegrade       PressureClass = "degrade"
	PressureStopSummaries PressureClass = "stop_summaries"
	PressureEmergency     PressureClass = "emergency"
)

// IngestGate reports the CURRENT disk-pressure decision.
//
// It is a function rather than a stored value so the decision is taken at the moment of the
// write, not at startup: pressure is a property of the volume right now.
type IngestGate func() PressureClass

// IngestRefusedError is returned when the volume is too full to accept more data.
//
// It is a REFUSAL, and it is retryable by the node: the report is still in the spool, nothing was
// written, and the next attempt will be judged on the pressure at that time. Treating it as a
// permanent rejection would make the node drop data that it could safely keep.
type IngestRefusedError struct {
	Class  PressureClass
	Reason string
}

func (e *IngestRefusedError) Error() string {
	return fmt.Sprintf("store: ingest refused under disk pressure (%s): %s; the report was not "+
		"written and remains the node's responsibility to retry", e.Class, e.Reason)
}

// SetIngestGate installs the pressure gate. The Center sets this at startup from its own
// measurement; leaving it nil means no gate, which is correct for tests and for the SQLite
// compatibility path.
func (s *Store) SetIngestGate(gate IngestGate) { s.ingestGate = gate }

// admitIngest refuses only at the emergency rung.
//
// The lower rungs are not refusals, and refusing there would be a behaviour the contract does not
// authorise: at 80 % the contract degrades QUERY granularity, at 90 % it stops producing
// summaries. Neither of those is implemented here, because both are lossy transformations of
// existing data and this round did not receive approval for them — so they are reported as the
// open deviation they are (see docs/um-e/disk-pressure.md) rather than approximated with a
// refusal that would look like enforcement while behaving differently from the contract.
func (s *Store) admitIngest() error {
	if s.ingestGate == nil {
		return nil
	}
	class := s.ingestGate()
	if class != PressureEmergency {
		return nil
	}
	return &IngestRefusedError{
		Class: class,
		Reason: "the volume is at the emergency threshold; accepting more data risks exhausting " +
			"the space PostgreSQL needs to write WAL and finish checkpoints",
	}
}

// IsIngestRefused reports whether an error is the pressure refusal, so a caller can answer the
// node with a retryable status instead of a generic failure.
func IsIngestRefused(err error) bool {
	var refused *IngestRefusedError
	return errors.As(err, &refused)
}

// StressProbe is the exported test hook for the refusal path.
//
// A production deployment never sets this. It exists because forcing a real filesystem to 95 %
// inside a test is not honest either: it would fill the machine running the suite. The refusal
// DECISION is therefore driven through the same function production uses, with the gate returning
// the emergency class, and the assertions are about what the ingest paths DO — no row written, no
// high-water advance, no ACK, no ledger append.
func (s *Store) SetIngestGateForTest(gate IngestGate) { s.ingestGate = gate }
