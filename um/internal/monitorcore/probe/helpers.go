package probe

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// errFileAbsent distinguishes "the operator has not opted in yet" from "the
// document is broken". The two must never collapse: absence is the ordinary dark
// state, invalidity is a defect an operator has to fix.
var errFileAbsent = errors.New("target file absent")

// readTargetFile loads the opt-in document. It refuses anything that is not a
// regular file, so a directory or a device at the frozen path fails closed instead
// of being read as empty.
func readTargetFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errFileAbsent
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return os.ReadFile(path)
}

// decodeTargetDocument parses the document with numbers kept as literals.
func decodeTargetDocument(raw []byte) (map[string]any, bool) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	doc, ok := value.(map[string]any)
	return doc, ok
}

// asIntValue reads an integer literal.
func asIntValue(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := number.Int64()
	if err != nil {
		return 0, false
	}
	return n, true
}

// intOr reads an optional integer field with a default. A present-but-wrong value
// is a failure, never a silent default: a document that says `"port": "443"` is
// broken, and guessing would hide that.
func intOr(value any, fallback int) (int, bool) {
	if value == nil {
		return fallback, true
	}
	n, ok := asIntValue(value)
	if !ok {
		return 0, false
	}
	return int(n), true
}

// stringOr reads an optional string field with a default.
func stringOr(value any, fallback string) (string, bool) {
	if value == nil {
		return fallback, true
	}
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	return text, true
}

// readCertFile loads a PEM bundle. It is only ever used to REPLACE the trust
// store a probe consults, never to disable verification.
func readCertFile(path string) ([]byte, error) { return os.ReadFile(path) }

// roundToInt applies Python's round() -- decimal half-to-even -- at zero places.
func roundToInt(value float64) float64 {
	return pyval.Round(value, 0)
}
