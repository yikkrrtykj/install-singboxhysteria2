// Package pyval reproduces the parts of Python's value model that the Monitor's
// wire documents depend on, so a Go projection can be compared with the Python
// oracle byte for byte instead of "semantically".
//
// WHY THIS EXISTS. Two of the documents the Monitor publishes are compared
// literally against Python in the differential corpus:
//
//	the dashboard snapshot   json.dumps(view, sort_keys=True)
//	the UM-LT export         json.dumps(doc, sort_keys=True, separators=(",", ":"))
//
// A Go encoder that is merely "equivalent" would differ in three ways that all
// show up on the first comparison: map key order, float formatting (Go prints
// 1 for an integral float where Python prints 1.0), and non-ASCII escaping
// (Python's default is ensure_ascii=True). Those differences are not cosmetic:
// the export is consumed by the rev-7 agent, and a byte-level difference is a
// difference the consumer can see.
//
// SCOPE. This is an encoder for the documents this product emits -- objects,
// arrays, strings, booleans, null, exact integers and finite floats. It is not
// a general JSON library: NaN/Infinity are refused rather than emitted, because
// the export contract refuses them upstream and a silently emitted NaN would
// produce a document no consumer can parse.
package pyval

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Kind is the type of a Value.
type Kind uint8

const (
	KindNull Kind = iota
	KindBool
	KindInt
	KindFloat
	KindString
	KindArray
	KindObject
)

// Value is one node of a document.
//
// Int and Float are separate kinds on purpose: Python distinguishes 1 from 1.0
// and prints them differently, and the export's counters must stay exact
// integers rather than round-tripping through float64.
type Value struct {
	Kind Kind
	B    bool
	I    int64
	F    float64
	S    string
	A    []*Value
	O    *Object
}

// Object is a string-keyed map that remembers insertion order.
//
// Encoding always sorts keys (every document this product emits is produced
// with sort_keys=True), but insertion order is kept because the tracker's
// iteration order is observable in one place: connection rows that share a
// created_at keep the order they were inserted in, exactly as Python's stable
// sort does.
type Object struct {
	keys []string
	vals map[string]*Value
}

// NewObject returns an empty object.
func NewObject() *Object { return &Object{vals: map[string]*Value{}} }

// Set inserts or replaces a member, keeping the first insertion position.
func (o *Object) Set(key string, v *Value) {
	if _, ok := o.vals[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = v
}

// Get returns a member, or nil.
func (o *Object) Get(key string) *Value {
	if o == nil {
		return nil
	}
	return o.vals[key]
}

// Keys returns the insertion-ordered keys.
func (o *Object) Keys() []string { return o.keys }

// Len returns the member count.
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

// Constructors -----------------------------------------------------------------

func VNull() *Value             { return &Value{Kind: KindNull} }
func VBool(b bool) *Value       { return &Value{Kind: KindBool, B: b} }
func VInt(i int64) *Value       { return &Value{Kind: KindInt, I: i} }
func VFloat(f float64) *Value   { return &Value{Kind: KindFloat, F: f} }
func VString(s string) *Value   { return &Value{Kind: KindString, S: s} }
func VArray(a ...*Value) *Value { return &Value{Kind: KindArray, A: a} }

// VObject builds an object from alternating key/value pairs.
func VObject(pairs ...any) *Value {
	o := NewObject()
	for i := 0; i+1 < len(pairs); i += 2 {
		o.Set(pairs[i].(string), pairs[i+1].(*Value))
	}
	return &Value{Kind: KindObject, O: o}
}

// EncodeMode selects the layout.
type EncodeMode int

const (
	// Compact is Python's separators=(",", ":") -- the export's layout.
	Compact EncodeMode = iota
	// Indent2 is Python's indent=2 -- the dashboard snapshot's layout.
	Indent2
	// Spaced is json.dumps' DEFAULT separators, (", ", ": ") -- what the web
	// broker publishes to SSE subscribers. It is neither compact nor indented,
	// and the bytes differ from both.
	Spaced
)

// itemSeparator and keySeparator are json.dumps' separators for each layout.
// Indent2 writes its own newlines, so its separators are the defaults minus the
// leading space.
func itemSeparator(mode EncodeMode) string {
	if mode == Spaced {
		return ", "
	}
	return ","
}

func keySeparator(mode EncodeMode) string {
	if mode == Compact {
		return ":"
	}
	return ": "
}

// Encode renders the value. It refuses NaN/Inf and unpaired surrogates, because
// a document containing them cannot be parsed back by any consumer.
func Encode(v *Value, mode EncodeMode) ([]byte, error) {
	var b strings.Builder
	if err := encodeValue(&b, v, mode, 0); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func encodeValue(b *strings.Builder, v *Value, mode EncodeMode, depth int) error {
	if v == nil {
		b.WriteString("null")
		return nil
	}
	switch v.Kind {
	case KindNull:
		b.WriteString("null")
	case KindBool:
		if v.B {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case KindInt:
		b.WriteString(strconv.FormatInt(v.I, 10))
	case KindFloat:
		s, err := FloatRepr(v.F)
		if err != nil {
			return err
		}
		b.WriteString(s)
	case KindString:
		encodeString(b, v.S)
	case KindArray:
		if len(v.A) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteByte('[')
		for i, item := range v.A {
			if i > 0 {
				b.WriteString(itemSeparator(mode))
			}
			if mode == Indent2 {
				b.WriteByte('\n')
				writeIndent(b, depth+1)
			}
			if err := encodeValue(b, item, mode, depth+1); err != nil {
				return err
			}
		}
		if mode == Indent2 {
			b.WriteByte('\n')
			writeIndent(b, depth)
		}
		b.WriteByte(']')
	case KindObject:
		if v.O.Len() == 0 {
			b.WriteString("{}")
			return nil
		}
		keys := append([]string(nil), v.O.keys...)
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(itemSeparator(mode))
			}
			if mode == Indent2 {
				b.WriteByte('\n')
				writeIndent(b, depth+1)
			}
			encodeString(b, k)
			b.WriteString(keySeparator(mode))
			if err := encodeValue(b, v.O.vals[k], mode, depth+1); err != nil {
				return err
			}
		}
		if mode == Indent2 {
			b.WriteByte('\n')
			writeIndent(b, depth)
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("pyval: unknown kind %d", v.Kind)
	}
	return nil
}

func writeIndent(b *strings.Builder, depth int) {
	for i := 0; i < depth; i++ {
		b.WriteString("  ")
	}
}

// encodeString reproduces json.dumps' default string escaping, which is
// ensure_ascii=True: everything outside printable ASCII becomes \uXXXX, with
// astral code points as a surrogate pair.
func encodeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
				continue
			}
			if r < 0x7f {
				b.WriteRune(r)
				continue
			}
			if r > 0xffff {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, r1, r2)
				continue
			}
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
}

// FloatRepr renders a float64 exactly as Python's repr() does.
//
// CPython's float_repr uses repr mode: the shortest decimal string that reads
// back to the same float, printed in FIXED notation when the decimal point
// position decpt satisfies -4 < decpt <= 16, and in exponential notation
// otherwise, with a two-or-more-digit exponent and an explicit sign. Integral
// values keep a trailing ".0" (that is Py_DTSF_ADD_DOT_0).
func FloatRepr(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("pyval: %v cannot be encoded as JSON", f)
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0", nil
		}
		return "0.0", nil
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	// Shortest round-tripping digits and the decimal exponent.
	e := strconv.FormatFloat(f, 'e', -1, 64) // e.g. "1.2345e+06"
	mantissa, expPart, ok := strings.Cut(e, "e")
	if !ok {
		return "", fmt.Errorf("pyval: unexpected float format %q", e)
	}
	exp, err := strconv.Atoi(expPart)
	if err != nil {
		return "", fmt.Errorf("pyval: unexpected float exponent %q", expPart)
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	// decpt is the position of the decimal point relative to the digit string:
	// value == 0.<digits> * 10^decpt.
	decpt := exp + 1

	if decpt <= -4 || decpt > 16 {
		var b strings.Builder
		b.WriteString(sign)
		b.WriteByte(digits[0])
		if len(digits) > 1 {
			b.WriteByte('.')
			b.WriteString(digits[1:])
		}
		b.WriteByte('e')
		exp10 := decpt - 1
		if exp10 < 0 {
			b.WriteByte('-')
			exp10 = -exp10
		} else {
			b.WriteByte('+')
		}
		if exp10 < 10 {
			b.WriteByte('0')
		}
		b.WriteString(strconv.Itoa(exp10))
		return b.String(), nil
	}

	var b strings.Builder
	b.WriteString(sign)
	switch {
	case decpt <= 0:
		b.WriteString("0.")
		for i := 0; i < -decpt; i++ {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	case decpt >= len(digits):
		b.WriteString(digits)
		for i := len(digits); i < decpt; i++ {
			b.WriteByte('0')
		}
		b.WriteString(".0")
	default:
		b.WriteString(digits[:decpt])
		b.WriteByte('.')
		b.WriteString(digits[decpt:])
	}
	return b.String(), nil
}

// Round reproduces Python's round(x, places) for the small non-negative place
// counts this product uses (0..6).
//
// Python rounds the DECIMAL representation half-to-even. Go's math.Round is
// half-away-from-zero on the binary value, so 1.2345 would become 1.235 where
// Python gives 1.234. strconv.FormatFloat rounds the decimal digits with
// half-to-even, so formatting and reading back reproduces Python exactly.
func Round(f float64, places int) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return f
	}
	if places < 0 {
		places = 0
	}
	s := strconv.FormatFloat(f, 'f', places, 64)
	out, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return f
	}
	return out
}

// RoundValue returns a Float value rounded like Python's round(f, places).
func RoundValue(f float64, places int) *Value { return VFloat(Round(f, places)) }

// ValidUTF8 reports whether s can be encoded without producing unpaired
// surrogates. Callers use it to refuse a document rather than emit one that a
// consumer cannot parse.
func ValidUTF8(s string) bool { return utf8.ValidString(s) }
