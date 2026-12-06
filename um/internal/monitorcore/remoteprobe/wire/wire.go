// Package wire is the Go port of the frozen P6 remote-probe machine wire
// contract (monitor-v2/remote_probe/__init__.py, payload.py and the closed
// vocabularies of direct_probe.py).
//
// This package owns exactly three things: the identity grammars, the closed
// sample schema with its canonical byte encoding, and the HMAC-SHA256
// signature over the frozen canonical input. It has no storage, no network
// and no HTTP surface.
//
// Canonical encoding parity is load-bearing: the Python server re-encodes a
// received body and refuses it unless the re-encoding equals the received
// bytes, and the Go store re-validates every evidence row the same way. The
// encoder here therefore reproduces Python's json.dumps(sort_keys=True,
// separators=(",", ":"), allow_nan=False, ensure_ascii=True) byte for byte,
// including its float repr.
package wire

import (
	"crypto/sha256"
	"errors"
	"math"
	"regexp"
)

// Protocol constants frozen by issue #67 §6.
const (
	Protocol     = "p6-v1"
	IngestMethod = "POST"
	IngestPath   = "/api/v1/remote-probes/ingest"

	// BodyVersion is the frozen agent-side body schema version.
	BodyVersion = 1

	// MaxBodyBytes is the wire body bound enforced before any parse.
	MaxBodyBytes = 16 * 1024

	// SeqMin and SeqMax bound a per-run sequence number.
	SeqMin int64 = 1
	SeqMax int64 = math.MaxInt64
)

// Identity grammars (issue #67 §3/§5/§6/§13).
const (
	ProbeIDPattern = `[a-z0-9-]{1,64}`
	RunPattern     = `[0-9a-f]{32}`
)

// dummyKeySeed materialises the fixed non-secret dummy HMAC key. Unknown and
// disabled identities perform the SAME HMAC work with this key, so identity
// enumeration has no timing oracle.
const dummyKeySeed = "p6-v1 remote-probe dummy identity key"

// DummyKey is the fixed 32-byte material for unknown-identity HMAC work.
var DummyKey = sha256.Sum256([]byte(dummyKeySeed))

var (
	probeIDRE = regexp.MustCompile(`^` + ProbeIDPattern + `$`)
	runRE     = regexp.MustCompile(`^` + RunPattern + `$`)
)

// Closed sample-schema vocabularies.
var (
	Statuses          = []string{"ok", "failed"}
	StatusOK          = "ok"
	ErrorCodes        = []string{"NONE", "timeout", "dns_failed", "connect_failed", "tls_failed", "bad_response", "protocol_failed", "parse_failed", "unavailable"}
	ErrorCodeNone     = "NONE"
	ChangeValues      = []string{"unchanged", "changed", "unknown"}
	MihomoAPIStatuses = []string{"ok", "unavailable", "invalid"}
	Roles             = []string{"reality", "hy2"}
	ActiveOutcomes    = []string{"ok", "timeout", "unavailable", "invalid"}
	EvidenceSources   = []string{"active_delay", "passive_cache"}
	SourceTokens      = []string{"active_delay", "direct", "egress", "mihomo_api", "passive_cache"}
)

const (
	// MaxActiveEntries is len(ROLES) * 2.
	MaxActiveEntries = 4
	// MaxSourceTokens is len(SOURCE_TOKENS).
	MaxSourceTokens = 5
	MaxTestIDLen    = 64
	MaxNodeLen      = 128
	MaxIPLen        = 64
)

// ErrBodyTooLarge reports a body outside the frozen 16 KiB route bound.
var ErrBodyTooLarge = errors.New("wire: body exceeds 16384 bytes")

// ValidProbeID reports whether value is the closed probe-id grammar.
func ValidProbeID(value string) bool { return probeIDRE.MatchString(value) }

// ValidRun reports whether value is the closed 32-lowercase-hex run grammar.
func ValidRun(value string) bool { return runRE.MatchString(value) }

// ValidSeq reports whether value is a legal sequence number.
func ValidSeq(value int64) bool { return value >= SeqMin && value <= SeqMax }

// ValidSampleEpoch reports whether value is a finite non-negative epoch.
func ValidSampleEpoch(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

// containsString is a closed-vocabulary membership test.
func containsString(vocabulary []string, value string) bool {
	for _, item := range vocabulary {
		if item == value {
			return true
		}
	}
	return false
}
