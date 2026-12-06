package journal

import (
	"encoding/json"
	"strconv"
	"strings"
)

// DecodeJSONObject parses one line of JSON into a map, keeping numbers as their
// source literal.
//
// UseNumber is not a convenience here, it is the whole point: the oracle's
// `_is_int` rejects 443.0 while accepting 443, and a float64 round-trip erases
// exactly that distinction. Without it, every integer field in the exchange
// schema would silently accept a float.
func DecodeJSONObject(text string) (map[string]any, bool) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	// A trailing token after the value means the line was not a single JSON
	// document; the oracle's json.loads rejects that too.
	if decoder.More() {
		return nil, false
	}
	object, ok := value.(map[string]any)
	return object, ok
}

// decodeAny parses one JSON document and reports whether it parsed at all. It
// exists so the exchange validator can tell `exchange_bad_json` (the line is not
// JSON) apart from `exchange_bad_shape` (it is JSON but not an object) -- the
// oracle distinguishes them with `except ValueError` versus `isinstance` and the
// distinction is visible in the audit table.
func decodeAny(text string) (any, bool) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if decoder.More() {
		return nil, false
	}
	return value, true
}

// asInt reports whether value is an integer literal and returns it. Python's
// bool is not an int here either, but a decoded JSON bool never arrives as a
// number, so the type switch already excludes it.
func asInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// asFloat accepts both integer and float literals, which is what the oracle's
// `isinstance(ts, (int, float))` does for the event timestamp.
func asFloat(value any) (float64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(number.String(), 64)
	if err != nil {
		return 0, false
	}
	return f, true
}
