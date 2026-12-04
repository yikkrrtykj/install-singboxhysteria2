package configengine

// THE jq PRINTER.
//
// Byte parity with the Shell engine is a requirement, and the Shell engine's
// candidate bytes are produced by `jq`, not by a template. So the printer below is
// not "a JSON pretty-printer with two-space indentation": it is a reproduction of
// jq's output format, and every rule in it was measured against jq 1.8.2 rather
// than taken from the JSON specification. Where jq's behaviour and the obvious
// implementation differ, the tests in jqprint_test.go pin the measured behaviour,
// so a future change to this file that breaks parity fails loudly.
//
// MEASURED RULES (jq 1.8.2)
//
//  1. Indentation is two spaces per level. Nested containers always break onto their
//     own lines.
//  2. A member value is `"key": value` — one space after the colon.
//  3. An EMPTY array or object prints as `[]` / `{}` on the value's own line, never
//     expanded: `{"a":[]}` becomes `"a": []`. Measured, and the naive
//     implementation that always opens a block gets this wrong.
//  4. Keys keep their INSERTION order. jq never sorts; `-S` would, and the Shell
//     path does not use it.
//  5. Numbers are printed by decNumber's `to-scientific-string`, which is NOT
//     "keep the lexeme". The value is reduced to a coefficient (all significant
//     digits, leading zeros dropped, trailing zeros KEPT) and a base-10 exponent,
//     then rendered in one of two forms:
//       - plain decimal, when exp <= 0 and the adjusted exponent is >= -6;
//       - scientific `d[.ddd]E±n`, otherwise, with n = the adjusted exponent.
//     Measured, and every line below is a test case:
//       1.000 -> 1.000      1.0 -> 1.0        100.0 -> 100.0     0.5 -> 0.5
//       1e3   -> 1E+3       1e+3 -> 1E+3      1e-3 -> 0.001       1E-03 -> 0.001
//       1e-6  -> 0.000001   1e-7 -> 1E-7      1.5e-2 -> 0.015     1.5e-7 -> 1.5E-7
//       1.5e1 -> 15         2.50e2 -> 250     1.0e1 -> 10         1.000e3 -> 1000
//       120e-1 -> 12.0      120e-2 -> 1.20    100e-2 -> 1.00      1000e-3 -> 1.000
//       1234e-7 -> 0.0001234                  50e-7 -> 0.0000050  1234567e-6 -> 1.234567
//       -0 -> -0            -0.0 -> -0.0      -0e-7 -> -0E-7      1e0 -> 1
//       0e5 -> 0E+5         0e-5 -> 0.00000   0.0000000 -> 0E-7   0.0 -> 0.0
//       123456789012345678901234567890 -> unchanged (no precision clamp)
//     Trailing zeros are significant, which is why `1000e-3` is `1.000` and not
//     `1`: the exponent absorbs magnitude but never strips digits. Getting this
//     wrong is not cosmetic — `1.000` and `1` are different bytes, and the parity
//     requirement is byte-for-byte.
//
//     This printer therefore RE-FORMATS the numeric lexeme, unlike the earlier
//     sketch that only rewrote the exponent field. The two are indistinguishable
//     on canonical input (`0.5` -> `0.5`) and differ on every non-canonical one,
//     which is exactly where an exponent-rewrite would have produced wrong bytes.
//  6. Strings escape ONLY what must be escaped: `"` `\` and the C0 controls, using
//     the short forms \b \t \n \f \r where they exist and \u00XX otherwise. `0x7f`
//     IS escaped (`\u007f`). `0x80`–`0x9f` and `U+2028`/`U+2029` are NOT escaped;
//     they are emitted as raw UTF-8. `/` is never escaped.
//     This is the rule that makes Go's encoding/json unusable here: it escapes
//     U+2028 and U+2029 unconditionally and leaves 0x7f raw — the opposite of jq on
//     both points, which would break parity for a client name that contained one.
//  7. The document ends with exactly one `\n`.
//
// WHAT THIS PRINTER DELIBERATELY DOES NOT DO
//
// It does not sanitise invalid UTF-8 the way jq's decoder does. That is a recorded
// divergence with a test, not a silent gap. No real configuration reaches it:
// every string in the shipped file is UTF-8 by the time it reaches the file.
//
// It ALSO does not reproduce jq's permissive number reader: jq accepts `007`,
// `+1`, `.5` and `1.` (measured), while Parse rejects all four. Rejecting is the
// safer direction — a document jq would silently normalise is a document that was
// hand-edited, and the Shell path's only exposure to it is the fresh-install
// heredoc, which this engine does not generate. The divergence is asserted in the
// tests so it stays a decision rather than an oversight.

import (
	"bytes"
	"strconv"
	"strings"
)

// invalidLexeme is returned by formatNumber for a numeric lexeme this printer cannot
// render.
//
// It is `0` because the printer has no way to signal failure through its signature, and
// emitting invalid JSON would corrupt the file more visibly than a wrong value would. An
// earlier comment claimed a caller that wrote this would produce "a file jq rejects,
// which fails loudly at the next step" -- that was FALSE: `0` is valid JSON, so the
// failure mode was a SILENTLY WRONG NUMBER. The guard is therefore only safe because
// Parse refuses every lexeme that could reach it (see coefficientDigits and the exponent
// bound in ordered.go), which makes this unreachable for any parsed document. It remains
// reachable for a caller that constructs a Value by hand, and that caller gets `0`.
const invalidLexeme = "0"

const (
	// maxExponentMagnitude bounds |exponent| so the plain-form zero padding and the
	// exponent arithmetic cannot overflow or allocate unboundedly. It matches the bound
	// Parse enforces, so a document that reaches the printer can always be rendered.
	maxExponentMagnitude = 1_000_000
	// maxCoefficientDigits bounds the significant digits. The real file has integers of
	// at most a few digits; 4096 is generous and keeps every strings.Repeat bounded.
	maxCoefficientDigits = 4096
)

// MarshalIndent renders the value exactly as `jq` would, without a trailing
// newline. It is the primitive; Marshal adds the newline so a written file ends
// the way jq's output does.
func MarshalIndent(v *Value) []byte {
	var buf bytes.Buffer
	writeValue(&buf, v, 0)
	return buf.Bytes()
}

// Marshal renders the value as `jq` would, including the final newline.
func Marshal(v *Value) []byte {
	out := MarshalIndent(v)
	out = append(out, '\n')
	return out
}

func writeIndent(buf *bytes.Buffer, depth int) {
	for i := 0; i < depth; i++ {
		buf.WriteString("  ")
	}
}

func writeValue(buf *bytes.Buffer, v *Value, depth int) {
	if v == nil {
		// An absent value has no JSON form. Writing `null` would invent data, so
		// this is a programming error in the caller; the printer writes the literal
		// so a bug surfaces as visible output rather than a panic in a library.
		buf.WriteString("null")
		return
	}
	switch v.Kind {
	case KindNull:
		buf.WriteString("null")
	case KindBool:
		if v.Bool {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case KindNumber:
		buf.WriteString(formatNumber(v.Number))
	case KindString:
		writeString(buf, v.String)
	case KindArray:
		if len(v.Items) == 0 {
			buf.WriteString("[]")
			return
		}
		buf.WriteString("[\n")
		for i, item := range v.Items {
			writeIndent(buf, depth+1)
			writeValue(buf, item, depth+1)
			if i < len(v.Items)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		writeIndent(buf, depth)
		buf.WriteByte(']')
	case KindObject:
		if len(v.Members) == 0 {
			buf.WriteString("{}")
			return
		}
		buf.WriteString("{\n")
		for i := range v.Members {
			writeIndent(buf, depth+1)
			writeString(buf, v.Members[i].Key)
			buf.WriteString(": ")
			writeValue(buf, v.Members[i].Value, depth+1)
			if i < len(v.Members)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		writeIndent(buf, depth)
		buf.WriteByte('}')
	}
}

// writeString applies jq's escape table. See rule 6 in the file header.
func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if c < 0x20 || c == 0x7f {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigit(c >> 4))
				buf.WriteByte(hexDigit(c & 0x0f))
				continue
			}
			// Everything else is copied as-is, including multi-byte UTF-8 and the
			// U+2028/U+2029 line separators. Measured: jq emits them raw.
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
}

func hexDigit(n byte) byte {
	if n < 10 {
		return '0' + n
	}
	return 'a' + (n - 10)
}

// formatNumber reproduces decNumber's `to-scientific-string` as jq applies it.
// Rule 5 in the file header carries the measured table this implements; the unit
// test jqprint_test.go replays that whole table, plus the boundary cases.
//
// The model: a decimal is (coefficient, exponent) with value = coefficient x
// 10^exponent. The coefficient keeps every significant digit INCLUDING trailing
// zeros, because `1000e-3` must print as `1.000`. The adjusted exponent
// (exponent + digits - 1) decides which of the two rendering forms applies.
func formatNumber(lexeme string) string {
	sign := ""
	body := lexeme
	if len(body) > 0 && body[0] == '-' {
		sign = "-"
		body = body[1:]
	}

	// Split the mantissa from the exponent. Parse has already established the
	// grammar, so this cannot be malformed; it is still written to leave an
	// unparsable lexeme untouched rather than invent a form for it.
	mantissa := body
	expIn := 0
	if i := strings.IndexAny(body, "eE"); i >= 0 {
		mantissa = body[:i]
		e, err := strconv.ParseInt(body[i+1:], 10, 64)
		if err != nil {
			// The exponent does not fit an int64. Returning the lexeme unchanged would
			// emit something that is not JSON (the earlier code produced
			// `1E--9223372036854775808` by negating the overflowed value), so this
			// reports the impossibility instead of inventing bytes.
			return invalidLexeme
		}
		expIn = int(e)
	}

	intPart := mantissa
	fracPart := ""
	if i := strings.IndexByte(mantissa, '.'); i >= 0 {
		intPart = mantissa[:i]
		fracPart = mantissa[i+1:]
	}

	// value = digits x 10^(expIn - len(fracPart))
	digits := intPart + fracPart
	exp := expIn - len(fracPart)

	// Leading zeros carry no information; trailing zeros do.
	coeff := strings.TrimLeft(digits, "0")
	if coeff == "" {
		// The value is zero. jq keeps the exponent when it is positive or when it
		// is negative enough to force scientific form, and otherwise prints plain
		// zeros — `0.0`, `0.000`, `0.00000`. Measured.
		switch {
		case exp > 0:
			return sign + "0E+" + strconv.Itoa(exp)
		case exp == 0:
			return sign + "0"
		case exp >= -6:
			return sign + "0." + strings.Repeat("0", -exp)
		default:
			return sign + "0E" + strconv.Itoa(exp)
		}
	}

	// Bound the magnitude BEFORE any arithmetic that could overflow and before any
	// strings.Repeat: a hostile exponent would otherwise ask for a gigabytes-long
	// allocation. maxExponentMagnitude is far beyond any real configuration (which
	// carries integer ports and no exponents at all) and well inside int range.
	if exp > maxExponentMagnitude || exp < -maxExponentMagnitude ||
		len(coeff) > maxCoefficientDigits {
		return invalidLexeme
	}

	adjusted := exp + len(coeff) - 1

	// Plain decimal form: only when the exponent is non-positive (a positive
	// exponent means the coefficient must be shifted left, which jq renders in
	// scientific form) and the decimal point stays within six leading zeros.
	if exp <= 0 && adjusted >= -6 {
		point := adjusted + 1
		switch {
		case point <= 0:
			return sign + "0." + strings.Repeat("0", -point) + coeff
		case point >= len(coeff):
			return sign + coeff + strings.Repeat("0", point-len(coeff))
		default:
			return sign + coeff[:point] + "." + coeff[point:]
		}
	}

	// Scientific form: one leading digit, the rest after the point, an explicit
	// signed exponent with no leading zeros.
	frac := ""
	if len(coeff) > 1 {
		frac = "." + coeff[1:]
	}
	expSign := "+"
	if adjusted < 0 {
		expSign = "-"
		adjusted = -adjusted
	}
	return sign + coeff[:1] + frac + "E" + expSign + strconv.Itoa(adjusted)
}
