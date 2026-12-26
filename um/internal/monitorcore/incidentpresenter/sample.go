package incidentpresenter

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
)

// This file is the presentation-time admission gate for retained remote samples.
//
// The store is supposed to hold only canonical bodies that passed the remote
// admission schema, and the oracle re-validates every retained sample at
// presentation time anyway ("Slot and flags shapes reuse the accepted closed payload
// schema, revalidated at presentation to reject malformed or extra nested fields",
// docs/p6c-incident-remote-evidence.md). A pass-through projection would let an
// extended nested object leak fields the wire contract never promised, so the same
// gate is applied here before any slot is exposed.
//
// The validator below is a faithful port of remote_probe.payload.validate_sample:
// the same exact key sets, the same closed enums, the same invariants, the same
// bounds. Numbers are classified the way Python's json decoder classifies them
// (an integer literal is an int; a literal with a fraction or exponent is a float),
// because several rules -- seq, latency, delay, v -- depend on that distinction.

// Closed vocabularies and bounds of the remote sample schema.
const (
	sampleBodyVersion = 1
	maxActiveEntries  = 4 // len(ROLES) * 2: one active and one passive per role
	maxSourceTokens   = 5
	maxTestIDLength   = 64
	maxEgressIPLength = 64
)

var (
	remoteSlotKeys   = []string{"status", "latency_ms", "error_code"}
	remoteEgressKeys = []string{"status", "latency_ms", "error_code", "ip", "change"}
	remoteMihomoKeys = []string{"status"}
	remoteActiveKeys = []string{
		"role", "source", "outcome", "delay_ms", "test_id", "independent",
	}
	remoteFlagsKeys  = []string{"truncated", "source_unavailable"}
	remoteSampleKeys = []string{
		"v", "probe_id", "run", "seq", "sample_epoch", "dns", "https",
		"vps_tcp", "egress", "mihomo_api", "active", "flags",
	}

	remoteSlotStatuses    = []string{"ok", "failed"}
	remoteErrorCodes      = []string{"NONE", "timeout", "dns_failed", "connect_failed", "tls_failed", "bad_response", "protocol_failed", "parse_failed", "unavailable"}
	remoteChangeValues    = []string{"unchanged", "changed", "unknown"}
	remoteActiveOutcomes  = []string{"ok", "timeout", "unavailable", "invalid"}
	remoteRoles           = []string{"reality", "hy2"}
	remoteEvidenceSources = []string{"active_delay", "passive_cache"}
	remoteSourceTokens    = []string{"active_delay", "direct", "egress", "mihomo_api", "passive_cache"}
	remoteMihomoStatuses  = []string{"ok", "unavailable", "invalid"}

	// remoteRowKeys is the oracle's exact ROW_KEYS projection: run/seq/v and
	// test_id are presentation-internal and never leave the store.
	remoteRowKeys = []string{
		"sample_epoch", "probe_id", "dns", "https", "vps_tcp", "egress",
		"mihomo_api", "flags",
	}
	// remoteProjectedActiveKeys is the oracle's exact ACTIVE_KEYS projection.
	remoteProjectedActiveKeys = []string{
		"role", "source", "outcome", "delay_ms", "independent",
	}
)

// decodeRetainedSample decodes one retained body exactly as Python's json.loads
// would: a single JSON value, integers and floats kept distinguishable.
func decodeRetainedSample(raw []byte) (any, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	// json.loads rejects trailing data; a second decode must be EOF.
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}

// presentSample admits and projects ONE retained entry.
//
// It returns false when the body is not valid JSON, is not an object, violates the
// closed admission schema, or cannot be projected. There is no partial row: the
// caller degrades the whole history read, because a malformed retained sample is a
// store fault, not an opportunity to guess.
func presentSample(entry RemoteSampleEntry) (map[string]any, bool) {
	decoded, ok := decodeRetainedSample(entry.SampleJSON)
	if !ok {
		return nil, false
	}
	if violations := sampleViolations(decoded); len(violations) > 0 {
		return nil, false
	}
	sample, ok := decoded.(map[string]any)
	if !ok {
		return nil, false
	}
	row := make(map[string]any, len(remoteRowKeys)+4)
	for _, key := range remoteRowKeys {
		value, present := sample[key]
		if !present {
			return nil, false
		}
		row[key] = value
	}
	row["mapping_retired"] = entry.MappingRetired
	row["site_label"] = optionalString(entry.SiteLabel)
	row["path_label"] = optionalString(entry.PathLabel)
	active, ok := sample["active"].([]any)
	if !ok {
		return nil, false
	}
	projected := make([]any, 0, len(active))
	for _, item := range active {
		values, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		out := make(map[string]any, len(remoteProjectedActiveKeys))
		for _, key := range remoteProjectedActiveKeys {
			value, present := values[key]
			if !present {
				return nil, false
			}
			out[key] = value
		}
		projected = append(projected, out)
	}
	row["active"] = projected
	return row, true
}

// sampleViolations returns the closed schema violations for one decoded sample.
// The list is empty exactly when the sample is admissible, which is the only fact
// the caller consumes; the tokens keep the oracle's names so a failure is
// diagnosable without ever reaching the wire.
func sampleViolations(sample any) []string {
	object, ok := sample.(map[string]any)
	if !ok {
		return []string{"root: shape"}
	}
	if !hasExactKeys(object, remoteSampleKeys) {
		return []string{"root: key-set"}
	}
	problems := make([]string, 0, 8)
	if _, isBool := object["v"].(bool); isBool {
		problems = append(problems, "v")
	} else if number, ok := jsonPythonNumber(object["v"]); !ok || number != sampleBodyVersion {
		problems = append(problems, "v")
	}
	if text, ok := object["probe_id"].(string); !ok || !validProbeID(text) {
		problems = append(problems, "probe_id")
	}
	if text, ok := object["run"].(string); !ok || !validRun(text) {
		problems = append(problems, "run")
	}
	if number, ok := jsonPythonInt(object["seq"]); !ok || number < 1 || number > math.MaxInt64 {
		problems = append(problems, "seq")
	}
	if number, ok := jsonPythonNumber(object["sample_epoch"]); !ok || !finiteNumber(number) || number < 0 {
		problems = append(problems, "sample_epoch")
	}
	problems = append(problems, slotViolations("dns", object["dns"])...)
	problems = append(problems, slotViolations("https", object["https"])...)
	problems = append(problems, slotViolations("vps_tcp", object["vps_tcp"])...)
	problems = append(problems, egressViolations(object["egress"])...)
	if !mihomoValid(object["mihomo_api"]) {
		problems = append(problems, "mihomo_api")
	}
	problems = append(problems, activeViolations(object["active"])...)
	problems = append(problems, flagsViolations(object["flags"])...)
	return problems
}

// slotViolations validates one {status, latency_ms, error_code} slot.
//
// The invariants are the schema's whole point: a successful slot carries NONE and
// a latency; a failed slot carries a real code and NO latency. Reading 0 as a
// latency would turn "the probe failed instantly" into "the path was fast".
func slotViolations(name string, slot any) []string {
	values, ok := slot.(map[string]any)
	if !ok || !hasExactKeys(values, remoteSlotKeys) {
		return []string{name + ": shape"}
	}
	problems := make([]string, 0, 4)
	status, statusIsString := values["status"].(string)
	code, codeIsString := values["error_code"].(string)
	if !statusIsString || !containsText(remoteSlotStatuses, status) {
		problems = append(problems, name+": status")
	}
	if !codeIsString || !containsText(remoteErrorCodes, code) {
		problems = append(problems, name+": error_code")
	}
	latency := values["latency_ms"]
	if latency != nil {
		if number, ok := jsonPythonInt(latency); !ok || number < 0 {
			problems = append(problems, name+": latency_ms")
		}
	}
	if status == "ok" {
		if code != "NONE" || latency == nil {
			problems = append(problems, name+": ok-invariant")
		}
	} else if code == "NONE" || latency != nil {
		problems = append(problems, name+": failed-invariant")
	}
	return problems
}

// egressViolations validates the egress slot: the slot rules plus an optional IP
// and the closed change token. An IP is only admissible on a successful slot; a
// failed egress probe has no observed address.
func egressViolations(value any) []string {
	egress, ok := value.(map[string]any)
	if !ok || !hasExactKeys(egress, remoteEgressKeys) {
		return []string{"egress: shape"}
	}
	slot := make(map[string]any, len(remoteSlotKeys))
	for _, key := range remoteSlotKeys {
		slot[key] = egress[key]
	}
	problems := slotViolations("egress", slot)
	if change, ok := egress["change"].(string); !ok || !containsText(remoteChangeValues, change) {
		problems = append(problems, "egress: change")
	}
	ip := egress["ip"]
	if ip != nil {
		text, ok := ip.(string)
		if !ok || len(text) > maxEgressIPLength || !isAddressText(text) {
			problems = append(problems, "egress: ip")
		}
	}
	if status, _ := egress["status"].(string); status != "ok" && ip != nil {
		problems = append(problems, "egress: ip-on-failure")
	}
	return problems
}

// mihomoValid validates the closed {status} mihomo_api slot.
func mihomoValid(value any) bool {
	mihomo, ok := value.(map[string]any)
	if !ok || !hasExactKeys(mihomo, remoteMihomoKeys) {
		return false
	}
	status, ok := mihomo["status"].(string)
	return ok && containsText(remoteMihomoStatuses, status)
}

// activeViolations validates the bounded active-measurement list.
func activeViolations(value any) []string {
	active, ok := value.([]any)
	if !ok || len(active) > maxActiveEntries {
		return []string{"active: shape"}
	}
	problems := make([]string, 0, len(active))
	seen := make(map[string]struct{}, len(active))
	for _, item := range active {
		entry, ok := item.(map[string]any)
		if !ok || !hasExactKeys(entry, remoteActiveKeys) {
			problems = append(problems, "active: entry-shape")
			continue
		}
		role, roleIsString := entry["role"].(string)
		source, sourceIsString := entry["source"].(string)
		duplicate := false
		if roleIsString && sourceIsString {
			pair := role + "\x00" + source
			if _, seenBefore := seen[pair]; seenBefore {
				duplicate = true
			}
			seen[pair] = struct{}{}
		}
		if !roleIsString || !containsText(remoteRoles, role) || duplicate {
			problems = append(problems, "active: role")
		}
		if !sourceIsString || !containsText(remoteEvidenceSources, source) {
			problems = append(problems, "active: source")
		} else if source == "active_delay" && !pythonTrue(entry["independent"]) {
			// Our own active measurement is always a real source; a cached echo is
			// not.
			problems = append(problems, "active: active-not-independent")
		}
		outcome, outcomeIsString := entry["outcome"].(string)
		if !outcomeIsString || !containsText(remoteActiveOutcomes, outcome) {
			problems = append(problems, "active: outcome")
		}
		delay := entry["delay_ms"]
		if delay != nil {
			// A positive delay only; 0 is a FAILED test, never a latency.
			if number, ok := jsonPythonInt(delay); !ok || number <= 0 {
				problems = append(problems, "active: delay_ms")
			}
		}
		if outcome == "ok" && delay == nil {
			problems = append(problems, "active: ok-without-delay")
		}
		if outcome != "ok" && delay != nil {
			problems = append(problems, "active: delay-without-ok")
		}
		if testID, ok := entry["test_id"].(string); !ok || testID == "" || len(testID) > maxTestIDLength {
			problems = append(problems, "active: test_id")
		}
		if _, ok := entry["independent"].(bool); !ok {
			problems = append(problems, "active: independent")
		}
	}
	return problems
}

// flagsViolations validates the closed flags slot: one bool plus a bounded list of
// known-unavailable source tokens.
func flagsViolations(value any) []string {
	flags, ok := value.(map[string]any)
	if !ok || !hasExactKeys(flags, remoteFlagsKeys) {
		return []string{"flags: shape"}
	}
	problems := make([]string, 0, 2)
	if _, ok := flags["truncated"].(bool); !ok {
		problems = append(problems, "flags: truncated")
	}
	sources, ok := flags["source_unavailable"].([]any)
	if !ok || len(sources) > maxSourceTokens {
		problems = append(problems, "flags: source_unavailable")
		return problems
	}
	for _, token := range sources {
		text, ok := token.(string)
		if !ok || !containsText(remoteSourceTokens, text) {
			problems = append(problems, "flags: source_unavailable")
			break
		}
	}
	return problems
}

// -- value helpers -------------------------------------------------------------

// jsonPythonInt reports an integer literal (no fraction, no exponent) as its
// integer value. Python's json.loads produces int for exactly those literals and
// float for every other numeric literal, and the schema distinguishes them.
func jsonPythonInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok || isFractionalLiteral(number.String()) {
		return 0, false
	}
	parsed, err := number.Int64()
	if err != nil {
		return 0, false
	}
	return parsed, true
}

// jsonPythonNumber reports an int or float literal as a float, the way Python's
// json.loads would type it before a numeric comparison.
func jsonPythonNumber(value any) (float64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := number.Float64()
	if err != nil {
		return 0, false
	}
	return parsed, true
}

// isFractionalLiteral reports whether a JSON number's text makes Python's decoder
// produce a float rather than an int.
func isFractionalLiteral(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '.', 'e', 'E':
			return true
		}
	}
	return false
}

// pythonTrue reports the exact Python `is True` check used for `independent`.
func pythonTrue(value any) bool {
	flag, ok := value.(bool)
	return ok && flag
}

// hasExactKeys is the schema's key-set EQUALITY gate: a missing key and an extra
// key are both a shape violation, never a subset match.
func hasExactKeys(object map[string]any, keys []string) bool {
	if len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

// containsText is the closed-vocabulary membership test.
func containsText(vocabulary []string, value string) bool {
	for _, candidate := range vocabulary {
		if candidate == value {
			return true
		}
	}
	return false
}

// validProbeID mirrors PROBE_ID_PATTERN = [a-z0-9-]{1,64}.
func validProbeID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		char := value[i]
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

// validRun mirrors RUN_PATTERN = [0-9a-f]{32}.
func validRun(value string) bool {
	if len(value) != 32 {
		return false
	}
	for i := 0; i < len(value); i++ {
		char := value[i]
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

// isAddressText mirrors the schema's character check for a retained egress IP:
// hexadecimal digits, dots and colons only. It is a grammar gate, not an address
// parser -- the schema refuses text that cannot be an address rather than
// normalising one.
func isAddressText(value string) bool {
	for i := 0; i < len(value); i++ {
		char := value[i]
		switch {
		case char >= '0' && char <= '9':
		case char >= 'a' && char <= 'f':
		case char >= 'A' && char <= 'F':
		case char == '.' || char == ':':
		default:
			return false
		}
	}
	return true
}
