package p6

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// The JSON layer. The documents here are compared literally against the Python
// oracle: release.json's digest is SHA-256 over json.dumps(meta, sort_keys=True,
// separators=(",", ":"), allow_nan=False), and the bundle/quality payloads embed
// the same canonical form. The decoder is strict in the oracle's way
// (object_pairs_hook refuses duplicate keys) and keeps Python's int/float
// distinction (pyval.KindInt vs pyval.KindFloat) so an `int` type check is not
// satisfied by 1.0.

// decodeStrictJSON decodes exactly one JSON value, refusing duplicate object
// keys and trailing input. An empty document and a bare invalid token are
// errors, matching json.loads.
func decodeStrictJSON(raw []byte) (*pyval.Value, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, errTrailingJSON
		}
		return nil, err
	}
	return value, nil
}

func decodeJSONValue(decoder *json.Decoder) (*pyval.Value, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch typed := token.(type) {
	case json.Delim:
		switch typed {
		case '{':
			object := pyval.NewObject()
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errJSONType
				}
				if _, duplicate := seen[key]; duplicate {
					return nil, errDuplicateJSONKey
				}
				seen[key] = struct{}{}
				member, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				object.Set(key, member)
			}
			end, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, errJSONType
			}
			return &pyval.Value{Kind: pyval.KindObject, O: object}, nil
		case '[':
			items := make([]*pyval.Value, 0)
			for decoder.More() {
				item, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			end, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, errJSONType
			}
			return pyval.VArray(items...), nil
		default:
			return nil, errJSONType
		}
	case json.Number:
		return jsonNumberValue(typed.String())
	case string:
		return pyval.VString(typed), nil
	case bool:
		return pyval.VBool(typed), nil
	case nil:
		return pyval.VNull(), nil
	default:
		return nil, errJSONType
	}
}

// jsonNumberValue keeps Python's type split: an integer literal is an exact int
// (the oracle's `type(x) is int` checks depend on it), anything else is a float.
func jsonNumberValue(literal string) (*pyval.Value, error) {
	if !strings.ContainsAny(literal, ".eE") {
		number, err := strconv.ParseInt(literal, 10, 64)
		if err != nil {
			// Python integers are unbounded, but every field this package reads
			// is a small size/counter. Refusing is the closed answer.
			return nil, errJSONNumber
		}
		return pyval.VInt(number), nil
	}
	number, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		return nil, errJSONNumber
	}
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return nil, errJSONNumber
	}
	return pyval.VFloat(number), nil
}

// valueFromAny converts a value that was decoded by the Go RPC transport
// (encoding/json into `any`, so every number arrives as float64) into the strict
// model. An integral float is accepted as an int because that transport already
// erased the literal distinction between 1 and 1.0; a fractional float is kept
// as a float and will fail every `type is int` check, as in the oracle.
func valueFromAny(input any) (*pyval.Value, error) {
	switch typed := input.(type) {
	case *pyval.Value:
		if typed == nil {
			return pyval.VNull(), nil
		}
		return typed, nil
	case nil:
		return pyval.VNull(), nil
	case bool:
		return pyval.VBool(typed), nil
	case string:
		return pyval.VString(typed), nil
	case json.Number:
		return jsonNumberValue(typed.String())
	case int:
		return pyval.VInt(int64(typed)), nil
	case int8:
		return pyval.VInt(int64(typed)), nil
	case int16:
		return pyval.VInt(int64(typed)), nil
	case int32:
		return pyval.VInt(int64(typed)), nil
	case int64:
		return pyval.VInt(typed), nil
	case uint:
		if uint64(typed) > math.MaxInt64 {
			return nil, errJSONNumber
		}
		return pyval.VInt(int64(typed)), nil
	case uint8:
		return pyval.VInt(int64(typed)), nil
	case uint16:
		return pyval.VInt(int64(typed)), nil
	case uint32:
		return pyval.VInt(int64(typed)), nil
	case uint64:
		if typed > math.MaxInt64 {
			return nil, errJSONNumber
		}
		return pyval.VInt(int64(typed)), nil
	case float32:
		return floatValue(float64(typed))
	case float64:
		return floatValue(typed)
	case []any:
		items := make([]*pyval.Value, 0, len(typed))
		for _, item := range typed {
			value, err := valueFromAny(item)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return pyval.VArray(items...), nil
	case map[string]any:
		return objectFromMap(typed)
	default:
		return nil, fmt.Errorf("%w: %T", errJSONType, input)
	}
}

// floatValue accepts an integral transport float as an int (see valueFromAny).
func floatValue(number float64) (*pyval.Value, error) {
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return nil, errJSONNumber
	}
	const int64Limit = 9223372036854775808.0 // 2**63, exactly representable
	if number == math.Trunc(number) && number >= -int64Limit && number < int64Limit {
		return pyval.VInt(int64(number)), nil
	}
	return pyval.VFloat(number), nil
}

func objectFromMap(members map[string]any) (*pyval.Value, error) {
	keys := make([]string, 0, len(members))
	for key := range members {
		keys = append(keys, key)
	}
	// Map order is random; sort so a conversion is deterministic. Objects that
	// feed a canonical encoding are sorted again at encode time anyway.
	sort.Strings(keys)
	object := pyval.NewObject()
	for _, key := range keys {
		value, err := valueFromAny(members[key])
		if err != nil {
			return nil, err
		}
		object.Set(key, value)
	}
	return &pyval.Value{Kind: pyval.KindObject, O: object}, nil
}

// CanonicalJSON reproduces the oracle's canonical form:
// json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).
func CanonicalJSON(value any) ([]byte, error) {
	converted, err := valueFromAny(value)
	if err != nil {
		return nil, err
	}
	return encodeCanonical(converted)
}

// encodeCanonical is CanonicalJSON for an already-converted value.
func encodeCanonical(value *pyval.Value) ([]byte, error) {
	return pyval.Encode(value, pyval.Compact)
}

// encodePythonDefault reproduces json.dumps with its DEFAULT arguments:
// separators (", ", ": "), insertion-order keys and ensure_ascii=True. The
// quality publication embeds two such documents (the receiver-info and the
// package descriptor), so their bytes must keep the Python layout.
func encodePythonDefault(value *pyval.Value) ([]byte, error) {
	var buffer bytes.Buffer
	if err := writePythonDefault(&buffer, value); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func writePythonDefault(buffer *bytes.Buffer, value *pyval.Value) error {
	if value == nil {
		buffer.WriteString("null")
		return nil
	}
	switch value.Kind {
	case pyval.KindNull:
		buffer.WriteString("null")
	case pyval.KindBool:
		if value.B {
			buffer.WriteString("true")
		} else {
			buffer.WriteString("false")
		}
	case pyval.KindInt:
		buffer.WriteString(strconv.FormatInt(value.I, 10))
	case pyval.KindFloat:
		rendered, err := pyval.FloatRepr(value.F)
		if err != nil {
			return err
		}
		buffer.WriteString(rendered)
	case pyval.KindString:
		writeJSONString(buffer, value.S)
	case pyval.KindArray:
		buffer.WriteByte('[')
		for index, item := range value.A {
			if index > 0 {
				buffer.WriteString(", ")
			}
			if err := writePythonDefault(buffer, item); err != nil {
				return err
			}
		}
		buffer.WriteByte(']')
	case pyval.KindObject:
		buffer.WriteByte('{')
		for index, key := range value.O.Keys() {
			if index > 0 {
				buffer.WriteString(", ")
			}
			writeJSONString(buffer, key)
			buffer.WriteString(": ")
			if err := writePythonDefault(buffer, value.O.Get(key)); err != nil {
				return err
			}
		}
		buffer.WriteByte('}')
	default:
		return errJSONType
	}
	return nil
}

// writeJSONString reproduces json.dumps(ensure_ascii=True): printable ASCII is
// literal, the short escapes are used where Python uses them, and every other
// rune (including DEL and astral code points) becomes a \uXXXX escape.
func writeJSONString(buffer *bytes.Buffer, text string) {
	buffer.WriteByte('"')
	for _, r := range text {
		switch r {
		case '"':
			buffer.WriteString(`\"`)
		case '\\':
			buffer.WriteString(`\\`)
		case '\b':
			buffer.WriteString(`\b`)
		case '\f':
			buffer.WriteString(`\f`)
		case '\n':
			buffer.WriteString(`\n`)
		case '\r':
			buffer.WriteString(`\r`)
		case '\t':
			buffer.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(buffer, `\u%04x`, r)
				continue
			}
			if r < 0x7f {
				buffer.WriteRune(r)
				continue
			}
			if r > 0xffff {
				high, low := utf16.EncodeRune(r)
				fmt.Fprintf(buffer, `\u%04x\u%04x`, high, low)
				continue
			}
			fmt.Fprintf(buffer, `\u%04x`, r)
		}
	}
	buffer.WriteByte('"')
}

// -- typed accessors ---------------------------------------------------------------
//
// Every validator uses these instead of type assertions so that "the document
// said 1.0 where an int is required" is a refusal, never a coercion.

func jsonObject(value *pyval.Value) (*pyval.Object, bool) {
	if value == nil || value.Kind != pyval.KindObject || value.O == nil {
		return nil, false
	}
	return value.O, true
}

func jsonArray(value *pyval.Value) ([]*pyval.Value, bool) {
	if value == nil || value.Kind != pyval.KindArray {
		return nil, false
	}
	return value.A, true
}

func jsonString(value *pyval.Value) (string, bool) {
	if value == nil || value.Kind != pyval.KindString {
		return "", false
	}
	return value.S, true
}

func jsonInt(value *pyval.Value) (int64, bool) {
	if value == nil || value.Kind != pyval.KindInt {
		return 0, false
	}
	return value.I, true
}

func jsonBool(value *pyval.Value) (bool, bool) {
	if value == nil || value.Kind != pyval.KindBool {
		return false, false
	}
	return value.B, true
}

func objectGet(object *pyval.Object, key string) (*pyval.Value, bool) {
	if object == nil {
		return nil, false
	}
	member := object.Get(key)
	return member, member != nil
}

// hasExactKeys reports whether object's key SET is exactly keys, which is the
// oracle's `set(value) != {...}` shape check.
func hasExactKeys(object *pyval.Object, keys ...string) bool {
	if object == nil || object.Len() != len(keys) {
		return false
	}
	for _, key := range keys {
		if object.Get(key) == nil {
			return false
		}
	}
	return true
}

// valueOf builds an object from alternating key/value pairs.
func valueOf(pairs ...any) *pyval.Value { return pyval.VObject(pairs...) }

func valuesEqual(left, right *pyval.Value) bool {
	leftBytes, err := encodeCanonical(left)
	if err != nil {
		return false
	}
	rightBytes, err := encodeCanonical(right)
	if err != nil {
		return false
	}
	return bytes.Equal(leftBytes, rightBytes)
}
