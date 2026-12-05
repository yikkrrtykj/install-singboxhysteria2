// Package export publishes the restricted traffic export (UM-LT).
//
// The document is deliberately small and closed. It is NOT a serialization of
// monitor state: it carries aggregate per-operator-configured-inbound counters
// only, with an explicit key allow-list for the document and for every row.
// Adding a field requires editing this contract and the tests that pin the key
// sets -- that is the point, not an inconvenience.
//
// Byte counters are exact integers. They are published only while they are
// exactly representable as IEEE-754 safe integers (0..2^53-1); anything outside
// that range is reported as null ("unavailable"), never rounded and never
// clamped.
//
// The file path is operator-supplied and MUST be absolute. Relative paths,
// symlinked final paths or directories, and existing non-regular files are
// refused fail-closed -- there is no fallback to /tmp or the working directory.
package export

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// Frozen schema identity (schema_version 1).
const (
	Schema        = "singbox-monitor-traffic-export"
	SchemaVersion = 1
	Source        = "monitor-v2"
	CounterScope  = "observation_epoch"
	Exactness     = "lower_bound"
)

// Inbound kinds. A kind outside this set is a configuration error, not a value
// to pass through: the consumer maps kinds to behaviour.
const (
	KindReality   = "reality"
	KindHysteria2 = "hysteria2"
	KindOther     = "other"
)

// Row qualities.
const (
	QualityLowerBound  = "lower_bound"
	QualityPartial     = "partial"
	QualityUnavailable = "unavailable"
)

// SafeIntMax is 2^53-1, the largest exactly representable IEEE-754 integer.
const SafeIntMax int64 = 9007199254740991

const (
	// MaxRateBPS bounds an observed rate.
	MaxRateBPS = 1e12
	// MaxRateWindowSeconds bounds the rate window.
	MaxRateWindowSeconds = 3600.0
	// MaxInbounds bounds the operator allow-list.
	MaxInbounds = 8
	// MaxExportBytes bounds the serialized document.
	MaxExportBytes = 64 * 1024
	// SourceEpochHexBytes is 16 random bytes rendered as 32 lowercase hex chars.
	SourceEpochHexBytes = 16
)

// sourceEpochRe pins the epoch grammar: exactly 32 lowercase hex characters.
var sourceEpochRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// tagRe is the normal sing-box tag alphabet, deliberately narrow: no
// whitespace, no colon, no control characters, no unbounded input.
var tagRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ExportKeys is the COMPLETE document key set.
var ExportKeys = []string{
	"active_connections", "counter_scope", "exactness", "generated_at",
	"inbounds", "monitor_last_success_at", "monitor_stale", "observed_at",
	"rate_window_seconds", "schema", "schema_version", "sequence", "source",
	"source_epoch",
}

// InboundKeys is the COMPLETE row key set.
var InboundKeys = []string{
	"active_connections", "downlink_observed_rate_bps",
	"observed_downlink_bytes", "observed_at", "observed_uplink_bytes",
	"inbound_tag", "kind", "quality", "uplink_observed_rate_bps",
}

// ConfigError is an invalid operator configuration or an unsafe destination
// path. It is fail-closed: the caller must not serve with a stale export.
type ConfigError struct{ Reason string }

func (e *ConfigError) Error() string { return "traffic export configuration: " + e.Reason }

// DocumentError means the projection cannot be published as a valid document.
type DocumentError struct{ Reason string }

func (e *DocumentError) Error() string { return "traffic export document: " + e.Reason }

func docErr(format string, args ...any) error {
	return &DocumentError{Reason: fmt.Sprintf(format, args...)}
}

func cfgErr(format string, args ...any) error {
	return &ConfigError{Reason: fmt.Sprintf(format, args...)}
}

// ParseInboundSpecs parses repeated TAG:KIND operator arguments.
//
// Fail-closed: at least 1 and at most MaxInbounds, strict tag grammar, kind from
// the frozen enum, duplicate tags refused (one inbound may not be declared twice
// with different kinds).
func ParseInboundSpecs(values []string) ([]tracker.InboundSpec, error) {
	if len(values) == 0 {
		return nil, cfgErr("at least 1 TAG:KIND pair is required")
	}
	if len(values) > MaxInbounds {
		return nil, cfgErr("at most %d TAG:KIND pairs are allowed", MaxInbounds)
	}
	specs := make([]tracker.InboundSpec, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		if strings.Count(value, ":") != 1 {
			return nil, cfgErr("%q must be exactly TAG:KIND (one colon separator)", value)
		}
		tag, kind, _ := strings.Cut(value, ":")
		if !tagRe.MatchString(tag) {
			return nil, cfgErr("inbound tag %q violates the strict tag grammar ([A-Za-z0-9][A-Za-z0-9._-]{0,63})", tag)
		}
		if !validKind(kind) {
			return nil, cfgErr("inbound kind %q is not one of hysteria2/other/reality", kind)
		}
		if _, dup := seen[tag]; dup {
			return nil, cfgErr("duplicate inbound tag %q in the allow-list", tag)
		}
		seen[tag] = struct{}{}
		specs = append(specs, tracker.InboundSpec{Tag: tag, Kind: kind})
	}
	return specs, nil
}

func validKind(kind string) bool {
	switch kind {
	case KindReality, KindHysteria2, KindOther:
		return true
	}
	return false
}

func validQuality(quality string) bool {
	switch quality {
	case QualityLowerBound, QualityPartial, QualityUnavailable:
		return true
	}
	return false
}

// ValidateExportPath validates the operator-supplied absolute export path and
// returns its normalized form.
//
// It never creates the directory and never falls back to /tmp or the working
// directory. On POSIX it additionally requires the parent to be writable and
// executable by this process.
func ValidateExportPath(path string) (string, error) {
	if path == "" {
		return "", cfgErr("the export file must be an absolute file path")
	}
	if !filepath.IsAbs(path) {
		return "", cfgErr("the export file must be an ABSOLUTE path (no relative paths, no /tmp or cwd fallback)")
	}
	normalized := filepath.Clean(path)
	switch filepath.Base(normalized) {
	case "", ".", "..", string(filepath.Separator):
		return "", cfgErr("the export file must name a file, not a directory")
	}
	parent := filepath.Dir(normalized)
	if parent == "" || parent == normalized {
		return "", cfgErr("the export file must name a file inside a directory")
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return "", cfgErr("the export file parent directory does not exist or is not accessible (it is never created by the monitor)")
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 {
		return "", cfgErr("the export file parent directory is a symlink (refused: fixed real path required)")
	}
	if !parentInfo.IsDir() {
		return "", cfgErr("the export file parent is not a directory")
	}

	finalInfo, err := os.Lstat(normalized)
	switch {
	case err == nil:
		if finalInfo.Mode()&os.ModeSymlink != 0 {
			return "", cfgErr("the existing export file is a symlink (refused)")
		}
		if !finalInfo.Mode().IsRegular() {
			return "", cfgErr("the existing export file is not a regular file (refused)")
		}
	case os.IsNotExist(err):
		finalInfo = nil
	default:
		return "", cfgErr("the existing export file cannot be inspected")
	}

	if err := checkAccess(parent, true); err != nil {
		return "", err
	}
	if finalInfo != nil {
		if err := checkAccess(normalized, false); err != nil {
			return "", err
		}
	}
	return normalized, nil
}

// NewSourceEpoch returns a fresh 32-lowercase-hex epoch.
//
// Every normal monitor start gets a NEW epoch, and the consumer must never
// concatenate cumulative counters across two epochs: the counters are only
// comparable within one observation epoch.
func NewSourceEpoch() (string, error) {
	buf := make([]byte, SourceEpochHexBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("traffic export: read random source epoch: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// BuildDocument builds AND strictly validates one schema_version 1 document.
//
// The result contains exactly ExportKeys, in a fixed order (the encoder sorts,
// so the order here is for readability only).
func BuildDocument(projection tracker.ExportProjection, sourceEpoch string, sequence, generatedAt int64) (*pyval.Value, error) {
	if !sourceEpochRe.MatchString(sourceEpoch) {
		return nil, docErr("source_epoch: expected exactly 32 lowercase hex characters")
	}
	if sequence < 0 {
		return nil, docErr("sequence: expected a non-negative exact integer")
	}
	if err := exactInt(generatedAt, "generated_at", false); err != nil {
		return nil, err
	}

	observedAt := projection.Facts.ObservedAt
	if err := exactInt(observedAt, "observed_at", false); err != nil {
		return nil, err
	}
	if observedAt > generatedAt {
		// The document invariant is observed_at <= generated_at. A synthetic
		// clock can invert them, so clamp on the way out instead of publishing an
		// impossible timestamp.
		observedAt = generatedAt
	}

	lastSuccess := projection.Facts.LastSuccessAt
	if lastSuccess != nil {
		if err := exactInt(*lastSuccess, "monitor_last_success_at", false); err != nil {
			return nil, err
		}
		if *lastSuccess > generatedAt {
			clamped := generatedAt
			lastSuccess = &clamped
		}
	}
	if !projection.Facts.MonitorStale && lastSuccess == nil {
		// The consumer refuses a "fresh" export without a last successful
		// observation: a monitor that never succeeded cannot claim freshness.
		return nil, docErr("monitor_last_success_at: a non-stale document requires the last successful observation timestamp")
	}

	activeConnections := projection.Facts.ActiveConnections
	if err := exactInt(activeConnections, "active_connections", false); err != nil {
		return nil, err
	}
	rateWindow := projection.Facts.RateWindowSeconds
	if rateWindow != nil {
		if !finite(*rateWindow) || *rateWindow <= 0 || *rateWindow > MaxRateWindowSeconds {
			return nil, docErr("rate_window_seconds: expected a finite number in (0, %g]", MaxRateWindowSeconds)
		}
	}

	if len(projection.Rows) > MaxInbounds {
		return nil, docErr("inbounds: more than %d inbounds", MaxInbounds)
	}

	rows := make([]*pyval.Value, 0, len(projection.Rows))
	seenTags := map[string]struct{}{}
	var activeSum int64
	anyRate := false

	for index, row := range projection.Rows {
		label := fmt.Sprintf("inbounds[%d]", index)
		if !tagRe.MatchString(row.Tag) {
			return nil, docErr("%s: invalid inbound_tag", label)
		}
		if _, dup := seenTags[row.Tag]; dup {
			return nil, docErr("%s: duplicate inbound_tag %q", label, row.Tag)
		}
		seenTags[row.Tag] = struct{}{}
		if !validKind(row.Kind) {
			return nil, docErr("%s: invalid kind", label)
		}
		if row.UplinkBytes != nil {
			if err := exactInt(*row.UplinkBytes, label+".observed_uplink_bytes", true); err != nil {
				return nil, err
			}
		}
		if row.DownlinkBytes != nil {
			if err := exactInt(*row.DownlinkBytes, label+".observed_downlink_bytes", true); err != nil {
				return nil, err
			}
		}
		if err := checkRate(row.UplinkRateBPS, label+".uplink_observed_rate_bps"); err != nil {
			return nil, err
		}
		if err := checkRate(row.DownlinkRateBPS, label+".downlink_observed_rate_bps"); err != nil {
			return nil, err
		}
		if err := exactInt(row.Active, label+".active_connections", false); err != nil {
			return nil, err
		}
		rowObserved := row.ObservedAt
		if err := exactInt(rowObserved, label+".observed_at", false); err != nil {
			return nil, err
		}
		if rowObserved > generatedAt {
			rowObserved = generatedAt
		}
		if !validQuality(row.Quality) {
			return nil, docErr("%s: invalid quality", label)
		}
		switch row.Quality {
		case QualityLowerBound:
			if projection.Facts.MonitorStale || row.UplinkBytes == nil || row.DownlinkBytes == nil {
				return nil, docErr("%s: lower_bound requires fresh exact counters", label)
			}
		case QualityUnavailable:
			if row.UplinkBytes != nil || row.DownlinkBytes != nil {
				return nil, docErr("%s: unavailable requires null counters", label)
			}
		case QualityPartial:
			if row.UplinkBytes == nil && row.DownlinkBytes == nil &&
				row.UplinkRateBPS == nil && row.DownlinkRateBPS == nil {
				return nil, docErr("%s: partial requires at least one observed counter or rate", label)
			}
		}
		if projection.Facts.MonitorStale {
			if row.UplinkRateBPS != nil || row.DownlinkRateBPS != nil {
				return nil, docErr("%s: stale monitor requires null rates", label)
			}
			if row.Quality != QualityPartial {
				// The consumer refuses a stale export that also claims a
				// lower_bound or unavailable reading; unobserved tags must be
				// omitted by the producer while stale.
				return nil, docErr("%s: stale monitor only allows partial rows", label)
			}
		}
		if row.UplinkRateBPS != nil || row.DownlinkRateBPS != nil {
			anyRate = true
		}
		activeSum += row.Active

		rows = append(rows, pyval.VObject(
			"inbound_tag", pyval.VString(row.Tag),
			"kind", pyval.VString(row.Kind),
			"observed_uplink_bytes", nullableInt(row.UplinkBytes),
			"observed_downlink_bytes", nullableInt(row.DownlinkBytes),
			"uplink_observed_rate_bps", nullableFloat(row.UplinkRateBPS),
			"downlink_observed_rate_bps", nullableFloat(row.DownlinkRateBPS),
			"active_connections", pyval.VInt(row.Active),
			"observed_at", pyval.VInt(rowObserved),
			"quality", pyval.VString(row.Quality),
		))
	}

	if rateWindow == nil && anyRate {
		// The consumer refuses observed rates without their window.
		return nil, docErr("rate_window_seconds: observed rates require a rate window")
	}
	if activeConnections < activeSum {
		// The consumer refuses a total that does not cover its rows.
		return nil, docErr("active_connections: total must cover the per-inbound active sum")
	}

	return pyval.VObject(
		"schema", pyval.VString(Schema),
		"schema_version", pyval.VInt(SchemaVersion),
		"source", pyval.VString(Source),
		"source_epoch", pyval.VString(sourceEpoch),
		"sequence", pyval.VInt(sequence),
		"generated_at", pyval.VInt(generatedAt),
		"observed_at", pyval.VInt(observedAt),
		"monitor_stale", pyval.VBool(projection.Facts.MonitorStale),
		"monitor_last_success_at", nullableInt(lastSuccess),
		"counter_scope", pyval.VString(CounterScope),
		"exactness", pyval.VString(Exactness),
		"active_connections", pyval.VInt(activeConnections),
		"rate_window_seconds", nullableFloat(rateWindow),
		"inbounds", pyval.VArray(rows...),
	), nil
}

// EncodeDocument serializes one document to bounded UTF-8 JSON bytes with a
// trailing newline.
func EncodeDocument(document *pyval.Value) ([]byte, error) {
	payload, err := pyval.Encode(document, pyval.Compact)
	if err != nil {
		return nil, docErr("serialize: %v", err)
	}
	payload = append(payload, '\n')
	if len(payload) > MaxExportBytes {
		return nil, docErr("serialized export document exceeds the %d-byte bound", MaxExportBytes)
	}
	return payload, nil
}

// EmptyProjection is the minimal valid projection used only to validate a
// caller-supplied source epoch.
func EmptyProjection(now int64) tracker.ExportProjection {
	stale := true
	return tracker.ExportProjection{
		Facts: tracker.ExportFacts{
			ObservedAt:   now,
			MonitorStale: stale,
		},
	}
}

func exactInt(value int64, label string, allowNone bool) error {
	if value < 0 || value > SafeIntMax {
		return docErr("%s: integer outside the safe range 0..%d", label, SafeIntMax)
	}
	return nil
}

func checkRate(value *float64, label string) error {
	if value == nil {
		return nil
	}
	if !finite(*value) {
		return docErr("%s: expected a finite number", label)
	}
	if *value < 0 || *value > MaxRateBPS {
		return docErr("%s: expected a non-negative bounded number (<= %g bps)", label, MaxRateBPS)
	}
	return nil
}

func finite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func nullableInt(v *int64) *pyval.Value {
	if v == nil {
		return pyval.VNull()
	}
	return pyval.VInt(*v)
}

func nullableFloat(v *float64) *pyval.Value {
	if v == nil {
		return pyval.VNull()
	}
	return pyval.VFloat(*v)
}
