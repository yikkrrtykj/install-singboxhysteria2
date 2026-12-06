package wire

// The closed v1 sample schema and its validator, ported from
// monitor-v2/remote_probe/payload.py. The validator is pure and total: it
// returns the list of violations and never panics on hostile JSON. This is the
// single gate every ingested body must pass, and the same gate the store uses
// when re-validating durable evidence.
//
// Type distinctions are preserved deliberately: Python's schema accepts a JSON
// token as int only when json.loads produced an int, so "5.0" is a violation
// where "5" is legal. Decode hands back json.Number for every number, keeping
// that distinction available.

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Schema key sets.
var (
	SlotKeys   = []string{"status", "latency_ms", "error_code"}
	EgressKeys = []string{"status", "latency_ms", "error_code", "ip", "change"}
	ActiveKeys = []string{"role", "source", "outcome", "delay_ms", "test_id", "independent"}
	MihomoKeys = []string{"status"}
	FlagsKeys  = []string{"truncated", "source_unavailable"}
	SampleKeys = []string{"v", "probe_id", "run", "seq", "sample_epoch", "dns", "https", "vps_tcp", "egress", "mihomo_api", "active", "flags"}
)

var (
	slotKeySet   = keySet(SlotKeys)
	egressKeySet = keySet(EgressKeys)
	activeKeySet = keySet(ActiveKeys)
	mihomoKeySet = keySet(MihomoKeys)
	flagsKeySet  = keySet(FlagsKeys)
	sampleKeySet = keySet(SampleKeys)
)

func keySet(keys []string) map[string]struct{} {
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}

// Sample is one validated v1 sample. Only the fields the server plane needs
// are materialised; Value() exposes the full decoded document for canonical
// re-encoding.
type Sample struct {
	V           json.Number
	ProbeID     string
	Run         string
	Seq         int64
	SampleEpoch float64
	value       any
}

// Value returns the full decoded JSON document.
func (s Sample) Value() any { return s.value }

// SampleError reports the closed list of schema violations for one body.
type SampleError struct {
	Problems []string
}

func (e *SampleError) Error() string {
	return "wire: invalid sample: " + strings.Join(e.Problems, ",")
}

// DecodeSample parses and validates one canonical v1 body. It enforces the
// 16 KiB wire bound before parsing, exactly as the route cap does.
func DecodeSample(raw []byte) (Sample, error) {
	if len(raw) == 0 {
		return Sample{}, fmt.Errorf("wire: empty body")
	}
	if len(raw) > MaxBodyBytes {
		return Sample{}, ErrBodyTooLarge
	}
	value, err := Decode(raw)
	if err != nil {
		return Sample{}, err
	}
	if problems := ValidateSample(value); len(problems) > 0 {
		return Sample{}, &SampleError{Problems: problems}
	}
	object := value.(map[string]any)
	seq, _ := integerInt64(object["seq"].(json.Number))
	return Sample{
		V:           object["v"].(json.Number),
		ProbeID:     object["probe_id"].(string),
		Run:         object["run"].(string),
		Seq:         seq,
		SampleEpoch: numberFloat(object["sample_epoch"].(json.Number)),
		value:       value,
	}, nil
}

// ValidateSample returns every schema violation (empty means valid). It is the
// Go expression of payload.validate_sample.
func ValidateSample(sample any) []string {
	object, ok := sample.(map[string]any)
	if !ok {
		return []string{"root: shape"}
	}
	if !sameKeySet(object, sampleKeySet) {
		return []string{"root: key-set"}
	}
	problems := make([]string, 0, 4)
	if !numberEqualsOne(object["v"]) {
		problems = append(problems, "v")
	}
	probeID, probeOK := object["probe_id"].(string)
	if !probeOK || !ValidProbeID(probeID) {
		problems = append(problems, "probe_id")
	}
	run, runOK := object["run"].(string)
	if !runOK || !ValidRun(run) {
		problems = append(problems, "run")
	}
	seqNumber, seqOK := object["seq"].(json.Number)
	if !seqOK {
		problems = append(problems, "seq")
	} else if seq, ok := integerInt64(seqNumber); !ok || !ValidSeq(seq) {
		problems = append(problems, "seq")
	}
	if !validSampleEpoch(object["sample_epoch"]) {
		problems = append(problems, "sample_epoch")
	}
	for _, name := range []string{"dns", "https", "vps_tcp"} {
		problems = append(problems, slotViolations(name, object[name])...)
	}
	problems = append(problems, egressViolations(object["egress"])...)
	problems = append(problems, mihomoViolations(object["mihomo_api"])...)
	problems = append(problems, activeViolations(object["active"])...)
	problems = append(problems, flagsViolations(object["flags"])...)
	return problems
}

func slotViolations(name string, value any) []string {
	slot, ok := value.(map[string]any)
	if !ok || !sameKeySet(slot, slotKeySet) {
		return []string{name + ": shape"}
	}
	problems := make([]string, 0, 2)
	status, statusOK := slot["status"].(string)
	if !statusOK || !containsString(Statuses, status) {
		problems = append(problems, name+": status")
	}
	code, codeOK := slot["error_code"].(string)
	if !codeOK || !containsString(ErrorCodes, code) {
		problems = append(problems, name+": error_code")
	}
	latency := slot["latency_ms"]
	latencyPresent := latency != nil
	if latencyPresent {
		if number, ok := latency.(json.Number); !ok || !nonNegativeInteger(number) {
			problems = append(problems, name+": latency_ms")
		}
	}
	if status == StatusOK {
		if code != ErrorCodeNone || !latencyPresent {
			problems = append(problems, name+": ok-invariant")
		}
	} else {
		if code == ErrorCodeNone || latencyPresent {
			problems = append(problems, name+": failed-invariant")
		}
	}
	return problems
}

func egressViolations(value any) []string {
	egress, ok := value.(map[string]any)
	if !ok || !sameKeySet(egress, egressKeySet) {
		return []string{"egress: shape"}
	}
	problems := slotViolations("egress", map[string]any{
		"status":     egress["status"],
		"latency_ms": egress["latency_ms"],
		"error_code": egress["error_code"],
	})
	change, _ := egress["change"].(string)
	if !containsString(ChangeValues, change) {
		problems = append(problems, "egress: change")
	}
	ipValue := egress["ip"]
	if ipValue != nil {
		ip, ok := ipValue.(string)
		if !ok || len(ip) > MaxIPLen || !onlyHexOrAddressPunctuation(ip) {
			problems = append(problems, "egress: ip")
		}
	}
	status, _ := egress["status"].(string)
	if status != StatusOK && ipValue != nil {
		problems = append(problems, "egress: ip-on-failure")
	}
	return problems
}

func mihomoViolations(value any) []string {
	mihomo, ok := value.(map[string]any)
	if !ok || !sameKeySet(mihomo, mihomoKeySet) {
		return []string{"mihomo_api"}
	}
	status, ok := mihomo["status"].(string)
	if !ok || !containsString(MihomoAPIStatuses, status) {
		return []string{"mihomo_api"}
	}
	return nil
}

func activeViolations(value any) []string {
	active, ok := value.([]any)
	if !ok || len(active) > MaxActiveEntries {
		return []string{"active: shape"}
	}
	problems := make([]string, 0, 2)
	seen := make(map[string]struct{}, len(active))
	for _, rawEntry := range active {
		entry, ok := rawEntry.(map[string]any)
		if !ok || !sameKeySet(entry, activeKeySet) {
			problems = append(problems, "active: entry-shape")
			continue
		}
		role, roleOK := entry["role"].(string)
		source, sourceOK := entry["source"].(string)
		pair := role + "\x00" + source
		if !roleOK || !containsString(Roles, role) {
			problems = append(problems, "active: role")
		}
		if _, duplicate := seen[pair]; duplicate {
			problems = append(problems, "active: role")
		}
		seen[pair] = struct{}{}
		if !sourceOK || !containsString(EvidenceSources, source) {
			problems = append(problems, "active: source")
		} else if source == "active_delay" && entry["independent"] != true {
			problems = append(problems, "active: active-not-independent")
		}
		outcome, outcomeOK := entry["outcome"].(string)
		if !outcomeOK || !containsString(ActiveOutcomes, outcome) {
			problems = append(problems, "active: outcome")
		}
		delay := entry["delay_ms"]
		delayPresent := delay != nil
		if delayPresent {
			if number, ok := delay.(json.Number); !ok || !positiveInteger(number) {
				problems = append(problems, "active: delay_ms")
			}
		}
		if outcome == "ok" && !delayPresent {
			problems = append(problems, "active: ok-without-delay")
		}
		if outcome != "ok" && delayPresent {
			problems = append(problems, "active: delay-without-ok")
		}
		testID, testOK := entry["test_id"].(string)
		if !testOK || testID == "" || len(testID) > MaxTestIDLen {
			problems = append(problems, "active: test_id")
		}
		if _, ok := entry["independent"].(bool); !ok {
			problems = append(problems, "active: independent")
		}
	}
	return problems
}

func flagsViolations(value any) []string {
	flags, ok := value.(map[string]any)
	if !ok || !sameKeySet(flags, flagsKeySet) {
		return []string{"flags: shape"}
	}
	problems := make([]string, 0, 2)
	if _, ok := flags["truncated"].(bool); !ok {
		problems = append(problems, "flags: truncated")
	}
	tokens, ok := flags["source_unavailable"].([]any)
	if !ok || len(tokens) > MaxSourceTokens {
		problems = append(problems, "flags: source_unavailable")
	} else {
		for _, rawToken := range tokens {
			token, ok := rawToken.(string)
			if !ok || !containsString(SourceTokens, token) {
				problems = append(problems, "flags: source_unavailable")
				break
			}
		}
	}
	return problems
}

// -- typed helpers -----------------------------------------------------------

func sameKeySet(object map[string]any, expected map[string]struct{}) bool {
	if len(object) != len(expected) {
		return false
	}
	for key := range object {
		if _, ok := expected[key]; !ok {
			return false
		}
	}
	return true
}

func onlyHexOrAddressPunctuation(value string) bool {
	const allowed = "0123456789abcdefABCDEF:."
	for _, r := range value {
		if r > 0x7f {
			return false
		}
		if !strings.ContainsRune(allowed, r) {
			return false
		}
	}
	return true
}

// integerInt64 reports whether a JSON number token is an integer within the
// closed int64 range (used for seq, where the oracle type-checks `int`).
func integerInt64(number json.Number) (int64, bool) {
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

// isIntegerToken reports whether the token is an integer for Python's
// type(value) is int test (unbounded).
func isIntegerToken(number json.Number) bool {
	return !strings.ContainsAny(number.String(), ".eE")
}

// nonNegativeInteger mirrors `type(x) is int and not bool and x >= 0`.
func nonNegativeInteger(number json.Number) bool {
	if !isIntegerToken(number) {
		return false
	}
	return !strings.HasPrefix(number.String(), "-") || number.String() == "-0"
}

// positiveInteger mirrors `type(x) is int and not bool and x > 0`.
func positiveInteger(number json.Number) bool {
	if !isIntegerToken(number) {
		return false
	}
	text := strings.TrimPrefix(number.String(), "-")
	return text != "0" && !strings.HasPrefix(number.String(), "-")
}

// numberEqualsOne mirrors `x != 1 or isinstance(x, bool)`.
func numberEqualsOne(value any) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	parsed, err := strconv.ParseFloat(number.String(), 64)
	if err != nil && math.IsInf(parsed, 0) {
		return false
	}
	return parsed == 1
}

// validSampleEpoch mirrors valid_sample_epoch: JSON int or float, finite, >= 0.
func validSampleEpoch(value any) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	return ValidSampleEpoch(numberFloat(number))
}

// numberFloat converts a JSON number token to float64. Values outside the
// float64 range become +/-Inf, which the finite-epoch gate refuses.
func numberFloat(number json.Number) float64 {
	parsed, _ := strconv.ParseFloat(number.String(), 64)
	return parsed
}
