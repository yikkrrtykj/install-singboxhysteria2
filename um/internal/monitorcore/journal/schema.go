package journal

import (
	"regexp"
	"strings"
)

// RunRe is the run-id grammar: 32 lowercase hex, i.e. uuid4().hex.
var RunRe = regexp.MustCompile(`\A[0-9a-f]{32}\z`)

// FPRe is the fingerprint grammar.
var FPRe = regexp.MustCompile(`\A[0-9a-f]{16}\z`)

// FilenameRe is the exchange filename grammar. The bound on digits keeps a
// hostile name from overflowing a sequence number.
var FilenameRe = regexp.MustCompile(`\Aev-([0-9]{1,20})\.jsonl\z`)

var headerKeys = map[string]struct{}{
	"t": {}, "v": {}, "cv": {}, "seq": {}, "run": {}, "epoch": {},
	"boundary": {}, "lines": {}, "eligible": {}, "info_dropped": {},
	"nomatch_dropped": {}, "priority_unusable": {}, "pfail": {}, "limited": {},
}

var eventKeys = map[string]struct{}{
	"t": {}, "ts": {}, "cls": {}, "proto": {}, "port": {}, "dcls": {}, "fp": {}, "n": {},
}

// headerIntFields are the non-negative integer counters. seq and epoch are
// checked separately because their lower bound is 1, not 0.
var headerIntFields = []string{
	"lines", "eligible", "info_dropped", "nomatch_dropped",
	"priority_unusable", "pfail", "limited",
}

// ValidateHeader reports whether obj is an exact, in-range header record.
//
// The key set is compared for EQUALITY: an extra key is as invalid as a missing
// one. That is what makes the format deny-by-default -- there is no field a
// future producer could stuff with free text.
func ValidateHeader(obj map[string]any) bool {
	if len(obj) != len(headerKeys) {
		return false
	}
	for key := range obj {
		if _, ok := headerKeys[key]; !ok {
			return false
		}
	}
	if s, _ := obj["t"].(string); s != "h" {
		return false
	}
	if v, ok := asInt(obj["v"]); !ok || v != FormatVersion {
		return false
	}
	if cv, ok := asInt(obj["cv"]); !ok || cv != ClassifierVersion {
		return false
	}
	if seq, ok := asInt(obj["seq"]); !ok || seq < 1 {
		return false
	}
	if run, ok := obj["run"].(string); !ok || !RunRe.MatchString(run) {
		return false
	}
	if epoch, ok := asInt(obj["epoch"]); !ok || epoch < 1 {
		return false
	}
	if boundary, ok := obj["boundary"].(string); !ok || !contains(Boundaries, boundary) {
		return false
	}
	for _, field := range headerIntFields {
		if n, ok := asInt(obj[field]); !ok || n < 0 {
			return false
		}
	}
	return true
}

// ValidateEvent reports whether obj is an exact, in-range event record.
func ValidateEvent(obj map[string]any) bool {
	if len(obj) != len(eventKeys) {
		return false
	}
	for key := range obj {
		if _, ok := eventKeys[key]; !ok {
			return false
		}
	}
	if s, _ := obj["t"].(string); s != "e" {
		return false
	}
	ts, ok := asFloat(obj["ts"])
	if !ok {
		return false
	}
	// NaN is impossible to express in the JSON this port accepts, but the
	// bound is kept because it is the contract's: an epoch-plausible guard,
	// not a formatting rule.
	if ts != ts || ts < 0 || ts > 1e11 {
		return false
	}
	if cls, ok := obj["cls"].(string); !ok || !contains(Classes, cls) {
		return false
	}
	if proto, ok := obj["proto"].(string); !ok || !contains(Protos, proto) {
		return false
	}
	havePort := false
	if raw := obj["port"]; raw != nil {
		n, isInt := asInt(raw)
		if !isInt || n < 1 || n > 65535 {
			return false
		}
		havePort = true
	}
	dcls := ""
	if raw := obj["dcls"]; raw != nil {
		s, isStr := raw.(string)
		if !isStr || !contains(Dcls, s) {
			return false
		}
		dcls = s
	}
	if raw := obj["fp"]; raw != nil {
		s, isStr := raw.(string)
		if !isStr || !FPRe.MatchString(s) {
			return false
		}
	}
	if n, ok := asInt(obj["n"]); !ok || n < 1 {
		return false
	}
	// Cross-field determinism, mirroring the database sentinel validation:
	// fp only ever accompanies the `other` class, and dcls only with a port.
	if cls, _ := obj["cls"].(string); cls != "other" && obj["fp"] != nil {
		return false
	}
	if dcls != "" && !havePort {
		return false
	}
	return true
}

// ParseExchangeText validates a whole exchange file body. It returns "" when
// valid, else one of the sanitised reason codes.
//
// Rules: the FIRST line must be exactly one header, no header may appear again,
// every line must validate, and header.seq must equal the filename sequence. No
// content is ever echoed in the reason.
func ParseExchangeText(text string, filenameSeq int64) string {
	if text == "" {
		return "exchange_empty"
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		// A single trailing newline is part of the format. Two are not: the
		// second is an empty line, which fails to parse as JSON, exactly as
		// the oracle's json.loads("") does.
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "exchange_empty"
	}
	headerSeen := false
	for index, line := range lines {
		obj, ok := DecodeJSONObject(line)
		if !ok {
			// Distinguish "not JSON" from "JSON that is not an object" only
			// when the decode produced a value at all.
			if _, isJSON := decodeAny(line); isJSON {
				return "exchange_bad_shape"
			}
			return "exchange_bad_json"
		}
		if kind, _ := obj["t"].(string); kind == "h" {
			if index != 0 || headerSeen {
				return "exchange_header_position"
			}
			if !ValidateHeader(obj) {
				return "exchange_header_invalid"
			}
			if seq, _ := asInt(obj["seq"]); seq != filenameSeq {
				return "exchange_seq_mismatch"
			}
			headerSeen = true
			continue
		}
		if !ValidateEvent(obj) {
			return "exchange_event_invalid"
		}
	}
	if !headerSeen {
		return "exchange_no_header"
	}
	return ""
}
