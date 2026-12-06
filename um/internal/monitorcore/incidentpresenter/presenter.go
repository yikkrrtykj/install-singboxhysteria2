// Package incidentpresenter ports the pure incident presentation layer
// (monitor-v2/web/incident_presenter.py) and the incident-bound remote-probe
// presentation (monitor-v2/web/incident_remote.py).
//
// The read-side twin of the classifier's closed vocabularies turns the PERSISTED
// closed forms (categories, positional bitsets, marker kinds) into
// operator-readable English. Everything here is presentation logic and nothing
// else:
//
//   - Pure. No I/O, no clock, no database, no network. The same row always
//     produces the same document, so the differential corpus can compare it with
//     the Python oracle value for value.
//   - Closed. Every text is a frozen template keyed by a closed enum; the only
//     value ever interpolated into a sentence is the unknown-token COUNT (an
//     integer). No free generation, no percent/score, no "most likely" wording:
//     root_cause_not_established never becomes a cause claim.
//   - Windows. The summary window is the SIGNAL window
//     (first_signal -> last_signal). The analysis window
//     (analysis_start -> last_classified_end) is evidence bookkeeping and is
//     never presented as incident duration.
//
// The vocabularies here are literals, exactly like the oracle's: the Python
// presenter deliberately does not import the classifier (the P4B single-consumer
// wall), and its lane equality-gates these mirrors against the live classifier.
// The Go package keeps the same shape -- the production files do not import
// ../incident; the lane test does, and asserts the mirrors token by token.
//
// The remote half is the P6C evidence read. It defines a small plane interface
// (registry fence + current status + bounded retained samples) instead of
// importing an HTTP layer or the monitor service, and applies the oracle's
// pruning, bounds, device scoping and null/unavailable semantics to it. Missing
// or unavailable evidence is reported as null/degraded, never as a zero-filled
// healthy row.
//
// Nothing here is wired into a route or a scheduler: the web layer owns dispatch
// and the store owns retention; this package only decides what may be said.
package incidentpresenter

// -- closed marker vocabulary (#63 R2 §3) -------------------------------------

// MarkerKinds is the closed marker-kind vocabulary, in the oracle's order.
var MarkerKinds = []string{"tt_live_studio_login_failed", "operator_event"}

// MarkerLabels is the closed server label for every marker kind. The label is
// presentation, never storage: a marker row carries only the kind.
var MarkerLabels = map[string]string{
	"tt_live_studio_login_failed": "TT Live Studio login failed",
	"operator_event":              "Operator-observed event",
}

// MarkerLabel returns the closed label for a marker kind, or nil outside the
// vocabulary.
//
// The argument is `any` on purpose: the oracle's marker_label first refuses
// anything whose exact type is not str, then looks the string up. A row's kind
// arrives as an untyped value from the history projection, so taking `any` here
// keeps the refusal exactly where the oracle has it (a bool, an int, a null or a
// list is not a label) instead of coercing one at the call site.
func MarkerLabel(kind any) *string {
	text, ok := kind.(string)
	if !ok {
		return nil
	}
	label, ok := MarkerLabels[text]
	if !ok {
		return nil
	}
	return &label
}
