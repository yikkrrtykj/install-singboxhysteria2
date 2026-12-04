//go:build linux || windows || darwin

package store

// E2 — DISK PRESSURE MUST ACTUALLY CHANGE WHAT THE CENTER DOES, WITHOUT DESTROYING ANYTHING.
//
// The ladder used to be computed, reported and read by NOTHING — a percentage decorating a
// dashboard. It is now consulted at the four points where the Center can either protect the volume
// or spend it:
//
//	ingest      refused at 95 %, retryably, before any transaction opens
//	enrolment   refused at 90 % (a new node is a permanent new data stream)
//	archive     refused at 90 % (archiving duplicates a live event's payload into the archive window)
//	large reads paused from 80 % (a full-table SUM is not worth the disk it competes for)
//
// What this file deliberately does NOT do
// ---------------------------------------
//   - it never emits a FALSE ACK: a refused write returns an error;
//   - it never discards data: nothing is deleted, truncated, coarsened or rewritten under pressure;
//   - it never deletes unexpired history: retention is the only code that prunes, and pressure can
//     only make it run the expiry that is ALREADY DUE, sooner;
//   - it never changes the collection cadence;
//   - it never touches the security ledger: durability is not traded for space, and the refusal is
//     taken before a transaction opens;
//   - it never reports "0 %" when the measurement is unavailable: an unmeasurable volume is
//     `unknown`, which pauses optional work and is visibly NOT an all-clear.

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

// Operations a pressure refusal can name. They are distinct because the operator's response
// differs: an ingest refusal means "the node keeps spooling", an enrolment refusal means "try a
// different event or free space first".
const (
	PressureOpIngest     = "ingest"
	PressureOpEnrolment  = "enrolment"
	PressureOpArchive    = "archive"
	PressureOpLargeQuery = "large_query"
)

// IngestGate reports the CURRENT disk-pressure decision as a rung.
//
// It is a function rather than a stored value so the decision is taken at the moment of the
// write, not at startup: pressure is a property of the volume right now.
type IngestGate func() PressureClass

// PressureRefusedError is returned when the volume is too full for the requested operation.
//
// It is a REFUSAL, and it is retryable by the node: the report is still in the spool, nothing was
// written, and the next attempt will be judged on the pressure at that time. Treating it as a
// permanent rejection would make the node drop data that it could safely keep.
type PressureRefusedError struct {
	Class     PressureClass
	Operation string
	Reason    string
	// Spool, when known, states what the refusal means for the node's durable spool. Reporting a
	// refusal without saying how long the node can keep spooling leaves the operator to discover
	// the answer at the moment the spool runs out.
	Spool SpoolEstimate
}

// IngestRefusedError is the historical name for the ingest case. It is an alias so the refusal
// type and its callers did not have to be renamed when the ladder grew more enforcement points.
type IngestRefusedError = PressureRefusedError

func (e *PressureRefusedError) Error() string {
	operation := e.Operation
	if operation == "" {
		operation = PressureOpIngest
	}
	message := fmt.Sprintf("store: %s refused under disk pressure (%s): %s; nothing was written, "+
		"and it remains the node's responsibility to retry", operation, e.Class, e.Reason)
	// Report the spool outlook even when the duration cannot be projected: the free bytes on the
	// binding volume ARE measured, and an operator who is told only "unknown" cannot size anything.
	if e.Spool.Known {
		message += fmt.Sprintf("; the node's durable spool covers about %d day(s) at the observed "+
			"rate (%d bytes free on the binding volume)",
			e.Spool.DaysUntilExhaust, e.Spool.AvailableBytes)
	} else {
		if e.Spool.AvailableBytes > 0 {
			message += fmt.Sprintf("; %d bytes remain on the binding volume", e.Spool.AvailableBytes)
		}
		if e.Spool.Reason != "" {
			message += "; the spool duration is unknown: " + e.Spool.Reason
		}
	}
	return message
}

// ErrPressurePaused marks an optional read that was not attempted because the volume is under
// pressure. It is deliberately distinct from a refusal of work that must happen: a paused query
// can simply be retried later, and the caller is expected to say so rather than show an empty
// result as if the data did not exist.
var ErrPressurePaused = errors.New("store: query paused under disk pressure")

// SetIngestGate installs a rung-only pressure source.
//
// It is kept because the tests drive the ladder through it, and because a caller that only has a
// rung should still get the full behaviour for that rung: `PolicyForClass` is the single mapping,
// so an ingest gate and a measured monitor cannot disagree about what `degrade` means.
func (s *Store) SetIngestGate(gate IngestGate) {
	if gate == nil {
		s.diskPolicy = nil
		return
	}
	s.diskPolicy = func() DiskPolicy { return PolicyForClass(gate()) }
}

// SetDiskPolicySource installs the measured policy. The Center sets this at startup from its own
// filesystem measurements; leaving it nil means no pressure protection is configured, which is
// correct for the SQLite compatibility path and for tests, and is refused in production by
// `cmd/um-center`.
func (s *Store) SetDiskPolicySource(source func() DiskPolicy) { s.diskPolicy = source }

// DiskPolicy returns the current decision. With no source it is `normal` and nothing is limited,
// which is the documented behaviour of an unconfigured (test / SQLite) deployment.
func (s *Store) DiskPolicy() DiskPolicy {
	if s.diskPolicy == nil {
		return DiskPolicy{Class: PressureNormal}
	}
	return s.diskPolicy()
}

// admitIngest refuses at the emergency rung, before any transaction opens.
//
// Refusing before the transaction matters: a refusal inside one would still have taken locks,
// written WAL, and left the caller unsure whether anything committed.
func (s *Store) admitIngest() error {
	p := s.DiskPolicy()
	if !p.RefuseIngest {
		return nil
	}
	return &PressureRefusedError{
		Class:     p.Class,
		Operation: PressureOpIngest,
		Reason: "the volume is at the emergency threshold; accepting more data risks exhausting " +
			"the space PostgreSQL needs to write WAL and finish checkpoints",
		Spool: p.EstimateSpool(0),
	}
}

// admitNewNode refuses enrolment at the stop rung: a new node is a permanent new data stream, and
// admitting one under pressure spends capacity the existing nodes still need.
func (s *Store) admitNewNode() error {
	p := s.DiskPolicy()
	if !p.LimitNewNodes {
		return nil
	}
	return &PressureRefusedError{
		Class:     p.Class,
		Operation: PressureOpEnrolment,
		Reason: "the volume is at the stop threshold; enrolling a node would add a permanent data " +
			"stream. Free space, or raise the volume, and retry",
	}
}

// admitArchive refuses archiving at the stop rung: the archive window duplicates a live event's
// payload, so archiving is the largest single write the product performs.
func (s *Store) admitArchive() error {
	p := s.DiskPolicy()
	if !p.LimitArchive {
		return nil
	}
	return &PressureRefusedError{
		Class:     p.Class,
		Operation: PressureOpArchive,
		Reason: "the volume is at the stop threshold; archiving duplicates the event's payload " +
			"into the archive window. Free space, or raise the volume, and retry",
	}
}

// admitLargeQuery reports that an optional, expensive read was not attempted.
func (s *Store) admitLargeQuery(operation string) error {
	p := s.DiskPolicy()
	if !p.PauseHistoricalQueries {
		return nil
	}
	if operation == "" {
		operation = "large query"
	}
	return fmt.Errorf("%w: %s not attempted while the volume is at %s (%d%% used)",
		ErrPressurePaused, operation, p.Class, p.UsedPercent)
}

// IsPressureRefused reports whether an error is a pressure refusal, so a caller can answer the
// node with a retryable status instead of a generic failure.
func IsPressureRefused(err error) bool {
	var refused *PressureRefusedError
	return errors.As(err, &refused)
}

// IsIngestRefused reports whether an error is the ingest refusal specifically.
func IsIngestRefused(err error) bool {
	var refused *PressureRefusedError
	if !errors.As(err, &refused) {
		return false
	}
	return refused.Operation == "" || refused.Operation == PressureOpIngest
}

// IsPressurePaused reports whether a read was skipped because of pressure.
func IsPressurePaused(err error) bool { return errors.Is(err, ErrPressurePaused) }

// StressProbe is the exported test hook for the refusal path.
//
// A production deployment never sets this. It exists because forcing a real filesystem to 95 %
// inside a test is not honest either: it would fill the machine running the suite. The refusal
// DECISION is therefore driven through the same function production uses, and the assertions are
// about what the ingest paths DO — no row written, no high-water advance, no ACK, no ledger
// append.
func (s *Store) SetIngestGateForTest(gate IngestGate) { s.SetIngestGate(gate) }
