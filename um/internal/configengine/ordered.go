// Package configengine is the read-only Go candidate for the sing-box server
// configuration engine.
//
// SCOPE (UM-G1-A): Stage 0–3 only. This package VALIDATES, GENERATES a candidate
// into a caller-supplied path, and COMPARES against the Shell implementation. It
// never writes the live configuration, never takes config.lock, never journals,
// never reloads or restarts sing-box, and never replaces a production entry point.
// Cutover is a later stage and is not authorized here.
//
// WHY AN ORDERED MODEL, AND NOT encoding/json
//
// The Shell engine does not render the server configuration from a template. It
// writes the file once at fresh install with a heredoc, and every later change is
// a `jq` transform of the existing file (`cm_add_candidate_planned`,
// `cm_delete_candidate`). Two consequences follow, and both were measured rather
// than assumed:
//
//  1. jq re-serialises the WHOLE document. The candidate's bytes are therefore a
//     property of jq's pretty-printer, not of any template in the repository.
//  2. jq preserves key INSERTION order. It does not sort. `encoding/json` on a Go
//     map cannot represent that: it sorts map keys, which would reorder every
//     object in the file and destroy byte parity for a reason unrelated to the
//     change being made.
//
// So this package parses into an ordered document that keeps every key in the
// position it was read, keeps every number as its source lexeme, and prints with a
// printer that reproduces jq's output format. Anything this package does not model
// survives as a member it never inspects, in place — which is what lets the
// candidate differ from the live file in exactly the bytes the operation changed.
package configengine

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Kind is the closed set of JSON value kinds an ordered document can hold.
type Kind uint8

const (
	// KindNull is the JSON literal null.
	KindNull Kind = iota
	// KindBool is a JSON boolean.
	KindBool
	// KindNumber is a number. The source lexeme is preserved verbatim in Number,
	// because jq prints the literal it read (see the note on number lexemes in
	// jqprint.go) and re-formatting it here would be a byte difference the caller
	// never asked for.
	KindNumber
	// KindString is a string. Value holds the DECODED UTF-8 text; escaping is the
	// printer's job, and it is applied identically on output.
	KindString
	// KindArray is an ordered list of values.
	KindArray
	// KindObject is an ordered list of members.
	KindObject
)

// String renders the kind as the JSON name an error message would use.
func (k Kind) String() string {
	switch k {
	case KindNull:
		return "null"
	case KindBool:
		return "boolean"
	case KindNumber:
		return "number"
	case KindString:
		return "string"
	case KindArray:
		return "array"
	case KindObject:
		return "object"
	default:
		return "invalid"
	}
}

// Member is one key/value pair of an object, in source order.
type Member struct {
	Key   string
	Value *Value
}

// Value is one JSON value.
//
// Exactly the fields implied by Kind are populated. A value is never mutated in
// place by a read: every write in this package produces a new document, so a
// caller comparing two documents cannot find that one changed underneath it.
type Value struct {
	Kind Kind

	// Bool is the value when Kind is KindBool.
	Bool bool
	// Number is the source lexeme when Kind is KindNumber. It is never
	// re-formatted; see the note on numeric forms in jqprint.go.
	Number string
	// String is the decoded text when Kind is KindString.
	String string
	// Items is the ordered elements when Kind is KindArray.
	Items []*Value
	// Members is the ordered pairs when Kind is KindObject.
	Members []Member
}

// Error values for parsing. They are sentinel-shaped so a caller can classify a
// failure without matching on message text.
var (
	// ErrEmptyDocument means there was no value at all.
	ErrEmptyDocument = errors.New("configengine: empty document")
	// ErrTrailingData means parsing stopped before the input ended, which almost
	// always means two documents were concatenated.
	ErrTrailingData = errors.New("configengine: trailing data after the top-level value")
	// ErrDepthExceeded means the document nests deeper than MaxDepth.
	ErrDepthExceeded = errors.New("configengine: document nests too deeply")
)

// ParseError reports a malformed document with the position that made it
// malformed. The Shell oracle's failure mode for the same input is a non-zero exit
// from `jq` with a compiler or parse message; this type is the typed equivalent so
// a differential test can compare CLASSES of failure rather than prose.
type ParseError struct {
	Offset int
	Reason string
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("configengine: malformed JSON at byte %d: %s", e.Offset, e.Reason)
}

// MaxDepth bounds nesting. A bound is required rather than incidental: the parse is
// recursive, and the real configuration nests about six levels, so a hundred is
// generous by more than an order of magnitude while keeping a hostile input from
// exhausting the stack. The Shell path has no such bound (jq's own limit applies),
// so a document between this bound and jq's is a documented divergence, not a bug.
const MaxDepth = 100

// MaxInputBytes bounds the document size. The real file is a few kilobytes; 8 MiB
// is three orders of magnitude above it and still prevents an accidental read of
// something that is not a configuration.
const MaxInputBytes = 8 << 20

// Parse reads a JSON document into an ordered representation.
//
// It is strict about syntax and permissive about content: it rejects anything that
// is not valid JSON, and it does not reject members it does not recognise, because
// the real document carries sections this engine has no business modelling and
// dropping them would be data loss.
func Parse(data []byte) (*Value, error) {
	if len(data) == 0 {
		return nil, ErrEmptyDocument
	}
	if len(data) > MaxInputBytes {
		return nil, fmt.Errorf("configengine: document is %d bytes, over the %d byte bound",
			len(data), MaxInputBytes)
	}
	p := &parser{src: data}
	p.skipSpace()
	v, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.src) {
		return nil, &ParseError{Offset: p.pos, Reason: "trailing data after the top-level value"}
	}
	return v, nil
}

type parser struct {
	src []byte
	pos int
}

func (p *parser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue(depth int) (*Value, error) {
	if depth > MaxDepth {
		return nil, ErrDepthExceeded
	}
	if p.pos >= len(p.src) {
		return nil, &ParseError{Offset: p.pos, Reason: "unexpected end of input"}
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.parseObject(depth)
	case c == '[':
		return p.parseArray(depth)
	case c == '"':
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		return &Value{Kind: KindString, String: s}, nil
	case c == 't':
		if err := p.expect("true"); err != nil {
			return nil, err
		}
		return &Value{Kind: KindBool, Bool: true}, nil
	case c == 'f':
		if err := p.expect("false"); err != nil {
			return nil, err
		}
		return &Value{Kind: KindBool, Bool: false}, nil
	case c == 'n':
		if err := p.expect("null"); err != nil {
			return nil, err
		}
		return &Value{Kind: KindNull}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		return nil, &ParseError{Offset: p.pos, Reason: fmt.Sprintf("unexpected %q", c)}
	}
}

func (p *parser) expect(lit string) error {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return &ParseError{Offset: p.pos, Reason: fmt.Sprintf("expected %s", lit)}
	}
	p.pos += len(lit)
	return nil
}

func (p *parser) parseObject(depth int) (*Value, error) {
	p.pos++ // '{'
	v := &Value{Kind: KindObject}
	p.skipSpace()
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, &ParseError{Offset: p.pos, Reason: "expected an object key"}
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, &ParseError{Offset: p.pos, Reason: "expected ':' after an object key"}
		}
		p.pos++
		p.skipSpace()
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		// Collapse a duplicate key the way jq does: overwrite the value, keep the first
		// position. Without this, Marshal would print TWO members named "a", which jq
		// never emits -- so the candidate would differ from the Shell's in a way the
		// operation never asked for.
		replaced := false
		for i := range v.Members {
			if v.Members[i].Key == key {
				v.Members[i].Value = val
				replaced = true
				break
			}
		}
		if !replaced {
			v.Members = append(v.Members, Member{Key: key, Value: val})
		}
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, &ParseError{Offset: p.pos, Reason: "unexpected end of input inside an object"}
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return v, nil
		default:
			return nil, &ParseError{Offset: p.pos, Reason: "expected ',' or '}' in an object"}
		}
	}
}

func (p *parser) parseArray(depth int) (*Value, error) {
	p.pos++ // '['
	v := &Value{Kind: KindArray}
	p.skipSpace()
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		p.skipSpace()
		item, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		v.Items = append(v.Items, item)
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, &ParseError{Offset: p.pos, Reason: "unexpected end of input inside an array"}
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return v, nil
		default:
			return nil, &ParseError{Offset: p.pos, Reason: "expected ',' or ']' in an array"}
		}
	}
}

func (p *parser) parseNumber() (*Value, error) {
	start := p.pos
	if p.pos < len(p.src) && p.src[p.pos] == '-' {
		p.pos++
	}
	// Integer part: '0' alone, or a non-zero digit followed by digits.
	if p.pos >= len(p.src) {
		return nil, &ParseError{Offset: p.pos, Reason: "unexpected end of input in a number"}
	}
	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return nil, &ParseError{Offset: p.pos, Reason: "a number may not start with a leading zero"}
		}
	} else if p.src[p.pos] >= '1' && p.src[p.pos] <= '9' {
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, &ParseError{Offset: p.pos, Reason: "unexpected character in a number"}
	}
	// Fraction.
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return nil, &ParseError{Offset: p.pos, Reason: "a fraction needs at least one digit"}
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	// Exponent.
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		expStart := p.pos
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		digitsStart := p.pos
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return nil, &ParseError{Offset: p.pos, Reason: "an exponent needs at least one digit"}
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
		// Reject an exponent whose magnitude this engine cannot render. Bounding it HERE
		// rather than in the printer is what keeps every accepted document printable:
		// the printer would otherwise have to return something that is not valid JSON,
		// and a candidate file containing that is worse than a refused one. jq itself
		// gives up on such an exponent too, but by degrading to a double -- a behaviour
		// this engine does not reproduce (recorded divergence, tested).
		mag := p.src[digitsStart:p.pos]
		trimmed := strings.TrimLeft(string(mag), "0")
		if len(trimmed) > 7 {
			return nil, &ParseError{Offset: expStart,
				Reason: "exponent magnitude exceeds this engine's printable range"}
		}
		if n, err := strconv.Atoi(trimmed); err == nil && n > 1000000 {
			return nil, &ParseError{Offset: expStart,
				Reason: "exponent magnitude exceeds this engine's printable range"}
		}
	}

	// Bound the COEFFICIENT for the same reason as the exponent, and this bound was
	// missing. formatNumber refuses a coefficient longer than maxCoefficientDigits, but
	// what it returns on refusal is the literal `0` -- which is VALID JSON. So an
	// unbounded coefficient did not fail loudly at the next step as the comment in
	// jqprint.go claimed: it silently rewrote the number to zero in the candidate file.
	// A 5000-digit integer in a hand-edited config was enough to reach it, because only
	// the exponent was gated here. Gating both makes the invariant jqprint.go states --
	// "a document that reaches the printer can always be rendered" -- actually true,
	// and turns a silent corruption into a refused parse.
	if digits := coefficientDigits(p.src[start:p.pos]); digits > maxCoefficientDigits {
		return nil, &ParseError{Offset: start,
			Reason: fmt.Sprintf("number has %d significant digits, over the %d this engine can print",
				digits, maxCoefficientDigits)}
	}
	return &Value{Kind: KindNumber, Number: string(p.src[start:p.pos])}, nil
}

// coefficientDigits counts the SIGNIFICANT mantissa digits of a numeric lexeme: leading
// zeros are dropped, trailing zeros are kept, and the sign, decimal point and exponent
// are ignored.
//
// Leading zeros are dropped because that is exactly the quantity the printer bounds
// (`coeff` after TrimLeft). Counting them here instead would reject `0.000…1` documents
// the printer renders happily, and the point of this bound is to agree with the printer,
// not to be stricter than it.
func coefficientDigits(lexeme []byte) int {
	n := 0
	significant := false
	for _, c := range lexeme {
		switch {
		case c == 'e' || c == 'E':
			return n
		case c >= '1' && c <= '9':
			significant = true
			n++
		case c == '0':
			if significant {
				n++
			}
		}
	}
	return n
}

func (p *parser) parseString() (string, error) {
	p.pos++ // opening quote
	var sb strings.Builder
	for {
		if p.pos >= len(p.src) {
			return "", &ParseError{Offset: p.pos, Reason: "unterminated string"}
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return sb.String(), nil
		case c == '\\':
			p.pos++
			if p.pos >= len(p.src) {
				return "", &ParseError{Offset: p.pos, Reason: "unterminated escape"}
			}
			switch p.src[p.pos] {
			case '"':
				sb.WriteByte('"')
				p.pos++
			case '\\':
				sb.WriteByte('\\')
				p.pos++
			case '/':
				sb.WriteByte('/')
				p.pos++
			case 'b':
				sb.WriteByte('\b')
				p.pos++
			case 'f':
				sb.WriteByte('\f')
				p.pos++
			case 'n':
				sb.WriteByte('\n')
				p.pos++
			case 'r':
				sb.WriteByte('\r')
				p.pos++
			case 't':
				sb.WriteByte('\t')
				p.pos++
			case 'u':
				p.pos++
				r, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				// A high surrogate must be followed by its low surrogate. Producing
				// a lone surrogate here would emit text that is not valid UTF-8 and
				// that the printer could not escape back to the same bytes.
				if r >= 0xD800 && r <= 0xDBFF {
					if p.pos+1 >= len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
						return "", &ParseError{Offset: p.pos,
							Reason: "a high surrogate must be followed by a low surrogate"}
					}
					p.pos += 2
					lo, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if lo < 0xDC00 || lo > 0xDFFF {
						return "", &ParseError{Offset: p.pos,
							Reason: "a high surrogate must be followed by a low surrogate"}
					}
					sb.WriteRune(0x10000 + (r-0xD800)<<10 + (lo - 0xDC00))
				} else if r >= 0xDC00 && r <= 0xDFFF {
					return "", &ParseError{Offset: p.pos, Reason: "a lone low surrogate"}
				} else {
					sb.WriteRune(r)
				}
			default:
				return "", &ParseError{Offset: p.pos,
					Reason: fmt.Sprintf("unknown escape \\%c", p.src[p.pos])}
			}
		case c < 0x20:
			return "", &ParseError{Offset: p.pos,
				Reason: "a control character must be escaped inside a string"}
		default:
			// Copy one UTF-8 sequence. The bytes are not validated here beyond
			// what the printer will do with them; a malformed sequence would be
			// re-emitted as the same invalid bytes, which is a documented
			// divergence from jq's sanitising decoder (see jqprint.go).
			start := p.pos
			for p.pos < len(p.src) && p.src[p.pos] != '"' && p.src[p.pos] != '\\' &&
				p.src[p.pos] >= 0x20 {
				p.pos++
			}
			sb.Write(p.src[start:p.pos])
			if p.pos == start {
				return "", &ParseError{Offset: p.pos, Reason: "unexpected character in a string"}
			}
		}
	}
}

func (p *parser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.src) {
		return 0, &ParseError{Offset: p.pos, Reason: "a \\u escape needs four hex digits"}
	}
	n, err := strconv.ParseUint(string(p.src[p.pos:p.pos+4]), 16, 32)
	if err != nil {
		return 0, &ParseError{Offset: p.pos, Reason: "a \\u escape needs four hex digits"}
	}
	p.pos += 4
	return rune(n), nil
}

// Get returns the value of a member by key, or nil.
//
// A DUPLICATE key resolves LAST-WINS, which is jq's behaviour: jq builds an object, so a
// repeated key overwrites the earlier value while KEEPING the first key's position.
// Measured: `{"b":1,"a":2,"a":3,"c":4}` prints as `{"b":1,"a":3,"c":4}`. The parser also
// collapses duplicates (see parseObject), so a parsed document never carries two members
// with the same key and this loop's "last" and "first" cases coincide — the ordering here
// is defensive for a document built by hand.
func (v *Value) Get(key string) *Value {
	if v == nil || v.Kind != KindObject {
		return nil
	}
	var found *Value
	for i := range v.Members {
		if v.Members[i].Key == key {
			found = v.Members[i].Value
		}
	}
	return found
}

// Has reports whether an object carries a key.
func (v *Value) Has(key string) bool { return v.Get(key) != nil }

// IsObject reports whether the value is an object.
func (v *Value) IsObject() bool { return v != nil && v.Kind == KindObject }

// IsArray reports whether the value is an array.
func (v *Value) IsArray() bool { return v != nil && v.Kind == KindArray }

// IsString reports whether the value is a string.
func (v *Value) IsString() bool { return v != nil && v.Kind == KindString }

// IsNumber reports whether the value is a number.
func (v *Value) IsNumber() bool { return v != nil && v.Kind == KindNumber }

// Null reports whether the value is JSON null. A nil *Value is NOT null: it is
// "absent", which is a different thing and the distinction is load-bearing
// throughout the validation (`.name // ""` in jq collapses both, and reproducing
// that collapse deliberately is what makes the two engines agree).
func (v *Value) Null() bool { return v != nil && v.Kind == KindNull }

// DashSlashDash returns the value jq's `expr // default` yields, and reports whether
// the substitution actually happened.
//
// This is the replacement for an earlier FieldText helper that rendered every surviving
// value to a STRING. That rendering was wrong in both directions, and the measurements
// that show it are worth keeping:
//
//	jq '($rn | sort) == ($hn | sort)' with names [0] and ["0"]     -> FALSE (sets differ)
//	jq '($rn | length) == ($rn | unique | length)' with [0,"0"]   -> TRUE  (not duplicates)
//	jq '($rn | sort) == ($hn | sort)' with [{"a":1},{"b":2}] keys swapped -> TRUE
//
// jq compares values, not their text. Flattening `0` and `"0"` to the same string made
// this engine report "name sets differ" as matching (FAIL-OPEN, it would have committed
// a document the Shell refuses) while simultaneously reporting `[0,"0"]` as duplicate
// names (FAIL-CLOSED, it would have refused a document the Shell accepts). Both are the
// same root cause, so both are fixed by carrying the VALUE through the comparison.
//
// The substitution rule itself is narrow, and narrower than "any falsy value":
//
//	null    -> default   (measured: `null // ""` is "")
//	false   -> default   (measured: `false // ""` is ""; `true` is NOT substituted)
//	absent  -> default   (the nil *Value)
//	""      -> SURVIVES  (a real empty string is not falsy to `//`)
//	0       -> SURVIVES  (0 is not falsy to `//`)
//	{} / [] -> SURVIVE
func (v *Value) DashSlashDash(defaultValue *Value) (*Value, bool) {
	if v == nil || v.Kind == KindNull || (v.Kind == KindBool && !v.Bool) {
		return defaultValue, true
	}
	return v, false
}

// Equal reports jq's `==` for two values.
//
// The rules are the ones `==`, `unique`, `index` and `sort`-then-compare all share:
//
//   - Type first. A number is never equal to a string, so `0 != "0"` and `true != "true"`.
//     This is the single fact the old text-flattening helper destroyed.
//   - Numbers compare by VALUE, not by lexeme: `1 == 1.0 == 1e0 == 10e-1`, and every form
//     of zero compares equal. jq stores numbers with decimal precision rather than as
//     float64, which is why `0.1 != 0.10000000000000001` even though both round to the
//     same double. EquivalentNumber reproduces that.
//   - Objects compare member-by-member IGNORING key order, because jq objects are
//     unordered mappings; arrays compare element-by-element IN ORDER.
//   - null equals null; absent (nil) is equal to nothing, not even to null -- the
//     distinction between the two is load-bearing throughout this package.
func Equal(a, b *Value) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case KindNull:
		return true
	case KindBool:
		return a.Bool == b.Bool
	case KindNumber:
		return EquivalentNumber(a.Number, b.Number)
	case KindString:
		return a.String == b.String
	case KindArray:
		if len(a.Items) != len(b.Items) {
			return false
		}
		for i := range a.Items {
			if !Equal(a.Items[i], b.Items[i]) {
				return false
			}
		}
		return true
	case KindObject:
		if len(a.Members) != len(b.Members) {
			return false
		}
		// Duplicate keys are folded at parse time, so every key here is unique and this
		// is a genuine one-to-one match rather than a best effort.
		for i := range a.Members {
			other := b.Get(a.Members[i].Key)
			if other == nil || !Equal(a.Members[i].Value, other) {
				return false
			}
		}
		return true
	}
	return false
}

// EquivalentNumber reports whether two numeric lexemes denote the same decimal value.
//
// Lexeme equality is not enough (`1` and `10e-1` are the same number) and float64
// equality is too coarse (`0.1` and `0.10000000000000001` are DIFFERENT numbers to jq but
// the same double). So this normalises each lexeme to a sign, a digit string with no
// leading or trailing zeros, and a decimal exponent, and compares those three. The
// normalisation is the same one jqprint.go already uses to predict jq's printed form, so
// the two agree by construction rather than by a second hand-written rule.
//
// A lexeme that cannot be normalised is compared by its literal text: two identical
// unparseable lexemes are still the same lexeme, and Parse rejects the forms that would
// make this ambiguous.
func EquivalentNumber(a, b string) bool {
	if a == b {
		return true
	}
	as, ac, ae, aok := normaliseNumber(a)
	bs, bc, be, bok := normaliseNumber(b)
	if !aok || !bok {
		return false
	}
	return as == bs && ac == bc && ae == be
}

// normaliseNumber reduces a JSON number lexeme to (sign, significant digits, exponent)
// with all leading and trailing zeros removed from the digit string, so that two lexemes
// denoting the same decimal value reduce to the same triple.
//
// Zero is special-cased to a single canonical triple because jq treats every spelling of
// zero as equal, including the negative one: `[-0,0.0,0e5] | unique | length` is 1.
func normaliseNumber(lexeme string) (sign, digits string, exp int, ok bool) {
	body := lexeme
	if len(body) > 0 && (body[0] == '-' || body[0] == '+') {
		if body[0] == '-' {
			sign = "-"
		}
		body = body[1:]
	}
	if body == "" {
		return "", "", 0, false
	}
	mantissa := body
	expIn := 0
	if i := strings.IndexAny(body, "eE"); i >= 0 {
		mantissa = body[:i]
		e, err := strconv.ParseInt(body[i+1:], 10, 64)
		if err != nil {
			return "", "", 0, false
		}
		expIn = int(e)
	}
	intPart := mantissa
	fracPart := ""
	if i := strings.IndexByte(mantissa, '.'); i >= 0 {
		intPart = mantissa[:i]
		fracPart = mantissa[i+1:]
	}
	all := intPart + fracPart
	for i := 0; i < len(all); i++ {
		if all[i] < '0' || all[i] > '9' {
			return "", "", 0, false
		}
	}
	digits = strings.TrimLeft(all, "0")
	if digits == "" {
		// Every spelling of zero is the same value, and jq agrees: the sign is dropped.
		return "", "0", 0, true
	}
	exp = expIn - len(fracPart)
	// Strip the trailing zeros the digit string carries and give them back to the
	// exponent, so `1.230` and `1.23` compare equal.
	trimmed := strings.TrimRight(digits, "0")
	exp += len(digits) - len(trimmed)
	return sign, trimmed, exp, true
}

// StringOrEmpty returns the text of a string, or "" for anything else.
//
// It is kept for callers that genuinely want "the string, else nothing" -- notably
// `GetCredentials`, where a numeric uuid is not a usable credential. It is NOT the
// right reading for the validation predicates; those go through DashSlashDash and
// compare VALUES, because flattening a number to text is what made `0` and `"0"` look
// like the same client name.
func (v *Value) StringOrEmpty() string {
	if v == nil || v.Kind != KindString {
		return ""
	}
	return v.String
}

// Clone returns a deep copy. Every transform in this package clones rather than
// mutating, so a caller holding a document for comparison cannot observe a change.
func (v *Value) Clone() *Value {
	if v == nil {
		return nil
	}
	out := *v
	if len(v.Items) > 0 {
		out.Items = make([]*Value, len(v.Items))
		for i, item := range v.Items {
			out.Items[i] = item.Clone()
		}
	}
	if len(v.Members) > 0 {
		out.Members = make([]Member, len(v.Members))
		for i, m := range v.Members {
			out.Members[i] = Member{Key: m.Key, Value: m.Value.Clone()}
		}
	}
	return &out
}

// SetMember replaces an existing member in place (keeping its position) or appends
// a new one at the END. Appending at the end is jq's behaviour for `obj.key = v`
// when the key is new, and it is why the candidate's byte difference is confined to
// the operation: existing members do not move.
func (v *Value) SetMember(key string, value *Value) {
	if v == nil || v.Kind != KindObject {
		return
	}
	for i := range v.Members {
		if v.Members[i].Key == key {
			v.Members[i].Value = value
			return
		}
	}
	v.Members = append(v.Members, Member{Key: key, Value: value})
}

// RawText renders the value the way `jq -r` does. It is NOT the JSON printer: `-r`
// prints a string's own bytes without quotes, prints a number in jq's canonical form,
// and prints a compound value as INDENTED JSON rather than compact JSON.
//
// The distinction matters because the Shell reads fields through two different pipes
// and the same document can mean different things through each:
//
//	get_client_credentials uses  jq -r '... | (.uuid // "")'   -> text
//	candidate_problems uses      jq    '... | (.uuid // "")'   -> typed value
//
// So a numeric uuid reaches get_client_credentials as "7" (a usable, non-empty string)
// and reaches candidate_problems as 7 (which is not "".). Measured on jq 1.8.2:
//
//	jq -r '.' <<< '{"x":1,"a":2}'  prints two indented lines, not {"a":2,"x":1}
//	jq -r '.' <<< '"a b"'          prints  a b   (no quotes)
//	jq -r '.' <<< '1e3'            prints  1E+3
//
// A nil *Value prints the empty string, which is what `// ""` guarantees the caller can
// never observe: the substitution happens before this is reached.
func (v *Value) RawText() string {
	if v == nil {
		return ""
	}
	switch v.Kind {
	case KindNull:
		return "null"
	case KindBool:
		if v.Bool {
			return "true"
		}
		return "false"
	case KindNumber:
		return formatNumber(v.Number)
	case KindString:
		// `-r` emits the string's own bytes: no quotes, no escaping, no trailing
		// newline. Trailing newlines are the caller's business (`jq -r` adds one per
		// output value, which the Shell strips or the comparison accounts for).
		return v.String
	default:
		return string(MarshalIndent(v))
	}
}
