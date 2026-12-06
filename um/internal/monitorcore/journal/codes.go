// Package journal is the Go port of the sbox journal plane: the reader that
// turns journald lines into the reviewed exchange format, and the Monitor-side
// ingest that settles those files into durable history.
//
// The two halves are deliberately separate types with separate vocabularies.
// The reader is a producer that owns a privileged journald subscription; the
// ingest is a consumer that owns a SQLite transaction. In G2-A neither is wired
// to the production service -- the HTTP and lifecycle cutover is G2-B -- so
// every side effect here is reachable only from a test or from an explicit
// caller.
//
// Three properties are load-bearing and are repeated at their implementations:
//
//  1. NO FREE TEXT CROSSES THE BOUNDARY. The exchange record schema has no
//     field that can hold a log line, an address, a path or a cursor. A raw
//     message is an INPUT to classification and is dropped by construction.
//  2. "I COULD NOT LOOK" IS NOT "I FOUND NOTHING". An exchange directory that
//     cannot be enumerated is a storage failure, never a clean pass; collapsing
//     the two freezes ingest while looking healthy.
//  3. FAILURE MOVES NOTHING. Every failure path leaves the durable cursor and
//     the terminal sequence exactly where they were. Lag is acceptable; silent
//     loss is not.
//
// Porting note on character classes: Python's `\d` and `\s` in str patterns are
// Unicode-aware, Go's are not. Where the oracle uses `\d` this port uses
// `\p{Nd}`, and where it uses `\s` it uses pySpace below. The one place this
// cannot follow is `str.isdigit()`/`int()` on non-ASCII decimal digits in
// extractPort and priorityInt, which are restricted to ASCII; no supported
// baseline emits a non-ASCII port or priority, and the restriction can only
// make a match LESS likely, never invent one.
package journal

// Reader-visible failure codes (journal_reader/codes.py). Every failure that
// escapes the reader is exactly one of these -- never exception text, never a
// path, never journal content.
const (
	// CodeWriterFailed: exchange or state write failed. The child is killed,
	// the process exits, and the durable cursor never advances past
	// uncommitted evidence.
	CodeWriterFailed = "journal_writer_failed"

	// CodeSourceUnavailable: the journalctl child exited non-zero, or could
	// not start. Committed state does not move; a restart re-polls the
	// unchanged range. Lag, never silent loss.
	CodeSourceUnavailable = "journal_source_unavailable"

	// CodeCursorInvalid: a decoded entry had a missing or malformed
	// __CURSOR. The whole batch is non-committable.
	CodeCursorInvalid = "journal_cursor_invalid"

	// CodeStateCorruption: startup recovery hit an unresolvable row, or the
	// loaded state violates the grammar. Fail closed, zero writes, human
	// action required.
	CodeStateCorruption = "journal_state_corruption"

	// CodeResetRefused: an operator reset was refused because state is not
	// settled and consistent.
	CodeResetRefused = "journal_reset_refused"

	// CodeUnitInvalid: SBOX_JR_UNIT was present but did not match the
	// grammar. Fail closed -- it is never sanitised into something usable.
	CodeUnitInvalid = "journal_unit_config_invalid"

	// CodeTimeUnusable: timestamp normalisation failed. The reader never
	// proceeds on a wrong window.
	CodeTimeUnusable = "journal_time_unusable"
)

// Monitor-side storage codes (web/incident_history.py). These are the storage
// plane's own vocabulary and are disjoint from the reader's on purpose: a
// storage refusal is not a reader failure, and the health surface must be able
// to say which side broke.
const (
	// CodeExchangeUnreadable is the B7-B distinction: the exchange directory
	// could not be enumerated at all. It is NOT an empty directory.
	CodeExchangeUnreadable = "history_journal_exchange_unreadable"

	// CodeIngestApplyFailed: the settlement transaction failed. Nothing
	// settled and higher sequences do not leapfrog the blocked one.
	CodeIngestApplyFailed = "history_ingest_apply_failed"
)

// Exchange format identity. These are frozen: a file carrying anything else is
// rejected whole (schema.go), so bumping either number is a wire change.
const (
	FormatVersion     = 1
	ClassifierVersion = 1
)

// Boundaries is the closed set of sequence-boundary markers. NONE is the
// settled state; COLD_START is first activation; SOURCE_GAP is the operator
// reset that admits a discontinuity in the journal source.
var Boundaries = []string{"NONE", "COLD_START", "SOURCE_GAP"}

// Classes is the ordered failure taxonomy. The ORDER is part of the contract
// (classifier.go matches in this order); the exchange schema only requires
// membership.
var Classes = []string{
	"dns", "dial_timeout", "reset", "net_unreachable",
	"tls_handshake", "quic_error", "eof_cancel", "other",
}

// Protos is the closed protocol attribution vocabulary. Attribution is
// orthogonal to the failure class: the 2026-09-22 anchor must keep both
// cls=dial_timeout and proto=Reality.
var Protos = []string{"Reality", "Hysteria2", "OTHER"}

// Dcls is the closed destination-class vocabulary on the wire. The database
// maps a wire null to its own 'NONE' sentinel; the exchange keeps null.
var Dcls = []string{"https443", "http80", "quic", "dns53", "dot853", "smtpish", "other"}

// AuditKinds is the closed set of ingest audit row kinds.
var AuditKinds = []string{"gap", "rejected"}

// AuditCodes is the closed vocabulary for journal_ingest_audit.code: the
// sanitised disposition codes the contract can ever return, plus the
// Monitor-derived gap marker. The database CHECK constraint enforces this set,
// so an unknown code fails the settlement fail-closed instead of being
// truncated into a lie.
var AuditCodes = []string{
	"sequence_gap",
	"exchange_bad_json", "exchange_bad_name", "exchange_bad_shape",
	"exchange_empty", "exchange_event_invalid", "exchange_header_invalid",
	"exchange_header_position", "exchange_no_header", "exchange_not_regular",
	"exchange_seq_mismatch", "exchange_too_large", "exchange_unreadable",
}

// contains reports membership in a closed vocabulary.
func contains(set []string, value string) bool {
	for _, item := range set {
		if item == value {
			return true
		}
	}
	return false
}

// pySpace is Python's `\s` for str patterns, as a Go character class. Python's
// set is [ \t\n\r\f\v] plus \x1c-\x1f, \x85 and every Zs code point.
const pySpace = `[\t\n\v\f\r\x1c-\x1f \x{85}\p{Zs}]`

// pyNotSpace is the complement, i.e. Python's `\S`.
const pyNotSpace = `[^\t\n\v\f\r\x1c-\x1f \x{85}\p{Zs}]`
