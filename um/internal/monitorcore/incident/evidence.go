package incident

import (
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

// This file is the entry boundary: it decides whether a bundle is admissible at
// all, then converts it to typed rows. Everything downstream sees only the typed
// form, so the analysis cannot accidentally read a column the contract does not
// admit.
//
// The loose document is accepted because the oracle accepts one -- the refusal
// vocabulary (evidence_shape_rejected, evidence_outside_window,
// evidence_rejected_<section>) only exists because a caller can hand over a bundle
// that is wrong in exactly those ways. A typed-only boundary would delete the
// fail-closed path instead of porting it.

// Window is the ruler every section is measured with.
type Window struct {
	Start float64
	End   float64
}

// Health is the diagnostics plane's own state.
type Health struct {
	Enabled       bool
	Degraded      bool
	LastErrorCode *string
}

// Reader is the journal reader's availability token.
type Reader struct {
	Status string
}

// SampleRow is one timeline_samples row, reduced to the consumed columns.
type SampleRow struct {
	Epoch          float64
	CollectorStale int64
	APIStatus      *string
	Total          int64
	Reality        int64
	Hy2            int64
	Other          int64
}

// DeviceRow is one device_protocol_states row: a (device, inbound) pair.
type DeviceRow struct {
	Epoch   float64
	Device  string
	Inbound string
	Active  int64
	Reason  string
}

// ProbeRow is one network_probe_samples row.
type ProbeRow struct {
	Epoch  float64
	Status [4]string
	Code   [4]string
	Change string
}

// JournalRow is one journal_events row.
type JournalRow struct {
	TS    float64
	Cls   string
	Proto string
	Dcls  string
	Port  int64
	N     int64
}

// AuditRow is one journal_ingest_audit row.
type AuditRow struct {
	Epoch float64
	Kind  string
	Code  string
}

// Evidence is a validated, typed bundle.
type Evidence struct {
	Window  Window
	Health  Health
	Reader  Reader
	Samples []SampleRow
	Devices []DeviceRow
	Probes  []ProbeRow
	Journal []JournalRow
	Audit   []AuditRow
}

// Refusal markers. They never leave the package: the vocabulary only carries the
// derived tokens.
const (
	rejectedShape   = "shape"
	rejectedOutside = "outside"
)

// Refusals returns the closed refusal tokens for a bundle, or nil when it is
// admissible.
//
// The window is checked FIRST and alone: it is the ruler every other section is
// measured with, so when it is unusable the rows are not thereby malformed -- they
// are unmeasurable -- and the refusal names the window and nothing else.
func Refusals(document any) []string {
	doc, ok := document.(map[string]any)
	if !ok {
		return []string{"evidence_shape_rejected"}
	}
	for key := range doc {
		if !containsText(EvidenceSectns, key) {
			return []string{"evidence_shape_rejected"}
		}
	}
	window, ok := validWindow(doc["window"])
	if !ok {
		return []string{"evidence_rejected_window"}
	}
	reasons := map[string]struct{}{}
	for _, section := range DictSections[1:] {
		if !validDictSection(section, doc[section]) {
			reasons["evidence_rejected_"+section] = struct{}{}
		}
	}
	for _, section := range ListSections {
		rows, ok := doc[section].([]any)
		if !ok || len(rows) > MaxRecordsPerSection {
			reasons["evidence_rejected_"+section] = struct{}{}
			continue
		}
		outside := false
		for _, row := range rows {
			reason := rowReason(section, row, window)
			if reason == rejectedOutside {
				outside = true
				break
			}
			if reason != "" {
				reasons["evidence_rejected_"+section] = struct{}{}
				break
			}
		}
		if outside {
			reasons["evidence_outside_window"] = struct{}{}
			reasons["evidence_rejected_"+section] = struct{}{}
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	out := make([]string, 0, len(reasons))
	for reason := range reasons {
		out = append(out, reason)
	}
	sort.Strings(out)
	return out
}

func validWindow(value any) (Window, bool) {
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != len(WindowFields) {
		return Window{}, false
	}
	for key := range obj {
		if !containsText(WindowFields, key) {
			return Window{}, false
		}
	}
	start, ok := realValue(obj["start_epoch"])
	if !ok {
		return Window{}, false
	}
	end, ok := realValue(obj["end_epoch"])
	if !ok {
		return Window{}, false
	}
	if start < 0 || end <= start {
		return Window{}, false
	}
	if unaligned(start) || unaligned(end) {
		return Window{}, false
	}
	span := end - start
	if span < BucketSeconds || span > MaxBuckets*BucketSeconds {
		return Window{}, false
	}
	return Window{Start: start, End: end}, true
}

func validDictSection(section string, value any) bool {
	fields := HealthFields
	if section == "reader" {
		fields = ReaderFields
	}
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != len(fields) {
		return false
	}
	for key := range obj {
		if !containsText(fields, key) {
			return false
		}
	}
	if section == "reader" {
		status, ok := obj["status"].(string)
		return ok && containsText(ReaderStatuses, status)
	}
	if _, ok := obj["enabled"].(bool); !ok {
		return false
	}
	if _, ok := obj["degraded"].(bool); !ok {
		return false
	}
	code := obj["last_error_code"]
	if code == nil {
		return true
	}
	text, ok := code.(string)
	return ok && containsText(HistoryErrorCodes, text)
}

// rowReason returns "" when the row is usable, rejectedOutside when it is usable
// but outside the window, and rejectedShape otherwise.
func rowReason(section string, value any, window Window) string {
	row, ok := value.(map[string]any)
	if !ok {
		return rejectedShape
	}
	switch section {
	case "samples":
		return firstNonEmpty(
			rowKeys(row, SampleRowColumns, SampleFields),
			rowTime(row, "epoch", window),
			rowFlags(row, []string{"collector_stale"}),
			rowCounts(row, SampleCountFields),
			rowAPI(row),
		)
	case "device_states":
		return firstNonEmpty(
			rowKeys(row, DeviceRowColumns, DeviceFields),
			rowTime(row, "epoch", window),
			rowCounts(row, []string{"active_connections"}),
			rowOneOf(row, "reason", DeviceReasons),
			rowText(row, "device", "inbound"),
		)
	case "probe_rows":
		return firstNonEmpty(
			rowKeys(row, ProbeRowColumns, ProbeFields),
			rowTime(row, "epoch", window),
			rowProbes(row),
		)
	case "journal_events":
		return firstNonEmpty(
			rowKeys(row, JournalEventRowColumns, JournalFields),
			rowTime(row, "ts", window),
			rowJournal(row),
		)
	case "audit":
		return firstNonEmpty(
			rowKeys(row, AuditRowColumns, AuditFields),
			rowTime(row, "epoch", window),
			rowOneOf(row, "kind", JournalAuditKinds),
			rowOneOf(row, "code", JournalAuditCodes),
		)
	}
	return rejectedShape
}

func firstNonEmpty(reasons ...string) string {
	for _, reason := range reasons {
		if reason != "" {
			return reason
		}
	}
	return ""
}

func rowKeys(row map[string]any, columns, needed []string) string {
	for key := range row {
		if !containsText(columns, key) {
			return rejectedShape
		}
	}
	for _, key := range needed {
		if _, ok := row[key]; !ok {
			return rejectedShape
		}
	}
	return ""
}

func rowTime(row map[string]any, key string, window Window) string {
	stamp, ok := realValue(row[key])
	if !ok {
		return rejectedShape
	}
	if stamp < window.Start || stamp >= window.End {
		return rejectedOutside
	}
	return ""
}

func rowFlags(row map[string]any, keys []string) string {
	for _, key := range keys {
		value, ok := intValue(row[key])
		if !ok || (value != 0 && value != 1) {
			return rejectedShape
		}
	}
	return ""
}

func rowCounts(row map[string]any, keys []string) string {
	for _, key := range keys {
		value, ok := intValue(row[key])
		if !ok || value < 0 {
			return rejectedShape
		}
	}
	return ""
}

// rowText requires the naming columns to be STRINGS.
//
// This is stricter than the oracle, which never type-checks `device`/`inbound`
// because Python happily uses an int as a dict key. The stored columns are TEXT, so
// no real bundle contains anything else, and the two behaviours differ only for a
// caller that hand-builds one: the oracle would count 1 and "1" as two machines, a
// typed port has to pick one meaning. Refusing the shape is the honest choice --
// silently folding them into one key would make a quiet claim out of a typo.
func rowText(row map[string]any, keys ...string) string {
	for _, key := range keys {
		if _, ok := row[key].(string); !ok {
			return rejectedShape
		}
	}
	return ""
}

func rowOneOf(row map[string]any, key string, vocabulary []string) string {
	text, ok := row[key].(string)
	if !ok || !containsText(vocabulary, text) {
		return rejectedShape
	}
	return ""
}

func rowAPI(row map[string]any) string {
	value := row["api_status"]
	if value == nil {
		return ""
	}
	text, ok := value.(string)
	if ok && containsText(APIStatuses, text) {
		return ""
	}
	return rejectedShape
}

func rowProbes(row map[string]any) string {
	for _, slot := range ProbeSlots {
		status, ok := row[slot+"_status"].(string)
		if !ok || !containsText(ProbeStatuses, status) {
			return rejectedShape
		}
		code, ok := row[slot+"_error_code"].(string)
		if !ok || !containsText(ProbeErrorCodes, code) {
			return rejectedShape
		}
		// The stored row's own invariant, re-proved here: an ok slot carries no
		// error code, and a failed slot carries something other than NONE.
		if (status == "ok") != (code == "NONE") {
			return rejectedShape
		}
	}
	change, ok := row["egress_change"].(string)
	if !ok || !containsText(ProbeChangeValues, change) {
		return rejectedShape
	}
	return ""
}

func rowJournal(row map[string]any) string {
	port, ok := intValue(row["port"])
	if !ok || port < 0 || port > 65535 {
		return rejectedShape
	}
	if rowOneOf(row, "cls", JournalClasses) != "" ||
		rowOneOf(row, "proto", JournalProtos) != "" ||
		rowOneOf(row, "dcls", JournalDcls) != "" {
		return rejectedShape
	}
	// The sentinel pairing the schema CHECK enforces: NONE is a wire null, so it
	// may not carry a port, and a destination class may not be named without one.
	dcls, _ := row["dcls"].(string)
	if dcls == "NONE" {
		if port != 0 {
			return rejectedShape
		}
	} else if port < 1 {
		return rejectedShape
	}
	n, ok := intValue(row["n"])
	if !ok || n < 1 {
		return rejectedShape
	}
	return ""
}

// ---------------------------------------------------------------------------
// value predicates
// ---------------------------------------------------------------------------

// realValue reads a JSON number as a float, rejecting booleans exactly as the
// oracle's isinstance(value, bool) guard does.
//
// json.Number is the carrier because the corpus and the store both speak JSON text:
// "443" is an int and "443.0" is a float, and a port that arrives as a float is a
// different shape, not a different spelling of the same number.
func realValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case json.Number:
		number, err := strconv.ParseFloat(typed.String(), 64)
		if err != nil || math.IsNaN(number) || math.IsInf(number, 0) {
			return 0, false
		}
		return number, true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return 0, false
		}
		return typed, true
	}
	return 0, false
}

// intValue reads a JSON number that must be an INTEGER literal. A float that
// happens to be integral is rejected: the oracle's isinstance(value, int) says so,
// and a count that arrives as 3.0 is a shape the schema cannot produce.
func intValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		text := typed.String()
		if strings.ContainsAny(text, ".eE") {
			return 0, false
		}
		number, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return 0, false
		}
		return number, true
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	}
	return 0, false
}

func unaligned(value float64) bool {
	return math.Mod(value, BucketSeconds) != 0
}

func containsText(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
