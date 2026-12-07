package wire

// Canonical JSON parity with monitor-v2/remote_probe/payload.py.
//
// Python's encoding is json.dumps(obj, sort_keys=True, separators=(",", ":"),
// allow_nan=False).encode("utf-8") -- compact, keys sorted, ASCII-escaped.
// The two properties that matter byte-for-byte are:
//
//   * string escaping (ensure_ascii=True), and
//   * float formatting, which uses Python's repr algorithm (shortest
//     round-trip digits, fixed notation for decimal exponents -4..15,
//     otherwise scientific with a two-digit minimum exponent).
//
// Integers keep their JSON token text (Python unbounded ints dump as str(int);
// valid JSON integral tokens are already in that form, except "-0", which
// normalises to "0").

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Decode parses exactly one JSON value using json.Number for every number, so
// the canonical encoder can distinguish integer tokens from float tokens the
// way Python's json module does.
func Decode(raw []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	// Reject trailing data, as json.loads does.
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("wire: trailing JSON value")
		}
		return nil, err
	}
	return value, nil
}

// CanonicalJSON re-encodes a decoded JSON value (or Go values built from the
// native types) the way Python's canonical encoder would.
func CanonicalJSON(value any) ([]byte, error) {
	buffer := make([]byte, 0, 256)
	return appendCanonical(buffer, value)
}

func appendCanonical(dst []byte, value any) ([]byte, error) {
	switch typed := value.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		if typed {
			return append(dst, "true"...), nil
		}
		return append(dst, "false"...), nil
	case string:
		return appendPythonString(dst, typed), nil
	case json.Number:
		text, err := canonicalNumber(typed)
		if err != nil {
			return nil, err
		}
		return append(dst, text...), nil
	case float64:
		return append(dst, pythonFloatRepr(typed)...), nil
	case float32:
		return append(dst, pythonFloatRepr(float64(typed))...), nil
	case int:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int64:
		return strconv.AppendInt(dst, typed, 10), nil
	case int32:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case uint64:
		return strconv.AppendUint(dst, typed, 10), nil
	case uint32:
		return strconv.AppendUint(dst, uint64(typed), 10), nil
	case []any:
		if typed == nil {
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		for index, item := range typed {
			if index > 0 {
				dst = append(dst, ',')
			}
			var err error
			dst, err = appendCanonical(dst, item)
			if err != nil {
				return nil, err
			}
		}
		return append(dst, ']'), nil
	case map[string]any:
		if typed == nil {
			return append(dst, "null"...), nil
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		dst = append(dst, '{')
		for index, key := range keys {
			if index > 0 {
				dst = append(dst, ',')
			}
			dst = appendPythonString(dst, key)
			dst = append(dst, ':')
			var err error
			dst, err = appendCanonical(dst, typed[key])
			if err != nil {
				return nil, err
			}
		}
		return append(dst, '}'), nil
	default:
		return nil, fmt.Errorf("wire: unsupported canonical value %T", value)
	}
}

// appendPythonString writes one JSON string exactly as CPython's
// ensure_ascii=True encoder does: named escapes for \b \t \n \f \r, \uXXXX
// (lowercase hex) for every other character below 0x20 or above 0x7e, and
// surrogate pairs for non-BMP code points.
func appendPythonString(dst []byte, value string) []byte {
	dst = append(dst, '"')
	for _, r := range value {
		switch r {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		default:
			if r < 0x20 || r > 0x7e {
				if r > 0xffff {
					high := 0xd800 + ((r - 0x10000) >> 10)
					low := 0xdc00 + ((r - 0x10000) & 0x3ff)
					dst = appendUnicodeEscape(dst, high)
					dst = appendUnicodeEscape(dst, low)
				} else {
					dst = appendUnicodeEscape(dst, r)
				}
			} else {
				dst = append(dst, byte(r))
			}
		}
	}
	return append(dst, '"')
}

func appendUnicodeEscape(dst []byte, r rune) []byte {
	const hexDigits = "0123456789abcdef"
	return append(dst, '\\', 'u',
		hexDigits[(r>>12)&0xf], hexDigits[(r>>8)&0xf],
		hexDigits[(r>>4)&0xf], hexDigits[r&0xf])
}

// canonicalNumber renders one JSON number token the way Python's json module
// would after parsing it: integers are unbounded ints, everything with a
// fraction or exponent is a float64.
func canonicalNumber(number json.Number) (string, error) {
	text := number.String()
	if !strings.ContainsAny(text, ".eE") {
		if text == "-0" {
			return "0", nil
		}
		return text, nil
	}
	parsed, err := strconv.ParseFloat(text, 64)
	if err != nil && !math.IsInf(parsed, 0) && !math.IsNaN(parsed) {
		return "", fmt.Errorf("wire: invalid number token %q", text)
	}
	// Python json.dumps(..., allow_nan=False) would raise for inf/nan; emit a
	// non-JSON token so the byte comparison fails closed instead of matching.
	return pythonFloatRepr(parsed), nil
}

// pythonFloatRepr reproduces CPython's float repr (and therefore json.dumps
// output) for a float64: shortest round-trip digits, fixed notation when the
// decimal exponent is in [-4, 15], otherwise scientific with at least two
// exponent digits.
func pythonFloatRepr(value float64) string {
	switch {
	case math.IsInf(value, 1):
		return "Infinity"
	case math.IsInf(value, -1):
		return "-Infinity"
	case math.IsNaN(value):
		return "NaN"
	}
	// FormatFloat with 'e' yields shortest round-trip digits, e.g.
	// "-1.2345e+09"; split it into sign, digit string and decimal exponent.
	scientific := strconv.FormatFloat(value, 'e', -1, 64)
	negative := strings.HasPrefix(scientific, "-")
	scientific = strings.TrimPrefix(scientific, "-")
	marker := strings.IndexByte(scientific, 'e')
	mantissa := scientific[:marker]
	exponent, err := strconv.Atoi(scientific[marker+1:])
	if err != nil {
		return scientific
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	var out string
	if exponent >= -4 && exponent < 16 {
		if exponent >= 0 {
			if len(digits) <= exponent+1 {
				out = digits + strings.Repeat("0", exponent+1-len(digits)) + ".0"
			} else {
				out = digits[:exponent+1] + "." + digits[exponent+1:]
			}
		} else {
			out = "0." + strings.Repeat("0", -exponent-1) + digits
		}
	} else {
		if len(digits) == 1 {
			out = digits
		} else {
			out = digits[:1] + "." + digits[1:]
		}
		if exponent < 0 {
			out += "e-" + padTwo(-exponent)
		} else {
			out += "e+" + padTwo(exponent)
		}
	}
	if negative {
		return "-" + out
	}
	return out
}

func padTwo(value int) string {
	if value < 10 {
		return "0" + strconv.Itoa(value)
	}
	return strconv.Itoa(value)
}
