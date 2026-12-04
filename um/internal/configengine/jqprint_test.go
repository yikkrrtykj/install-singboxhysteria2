package configengine

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestFormatNumberMatchesJQ is the byte-parity table for rule 5. EVERY case below
// was produced by running the input through `jq -c .` with jq 1.8.2 and copying
// its stdout, not by reasoning about what jq ought to print. A future change to
// formatNumber that breaks any line here breaks byte parity with the Shell
// candidate, and this test is the alarm.
func TestFormatNumberMatchesJQ(t *testing.T) {
	cases := []struct{ in, want string }{
		// Canonical decimals: unchanged.
		{"1.000", "1.000"},
		{"1.0", "1.0"},
		{"0.5", "0.5"},
		{"100.0", "100.0"},
		{"0.000001", "0.000001"},
		{"0.1000", "0.1000"},
		{"0.01234", "0.01234"},

		// Integers: unchanged, no trailing point.
		{"0", "0"},
		{"-0", "-0"},
		{"9e0", "9"},
		{"100e0", "100"},
		{"250e0", "250"},
		{"123e0", "123"},
		{"1e0", "1"},
		{"0.1e1", "1"},
		{"1.0e1", "10"},
		{"1.000e3", "1000"},
		{"1.5e1", "15"},
		{"2.50e2", "250"},
		{"0.5e1", "5"},

		// Positive exponent: scientific, upper-case E, explicit '+'.
		{"1e3", "1E+3"},
		{"1E3", "1E+3"},
		{"1e+3", "1E+3"},
		{"1e1", "1E+1"},
		{"1e03", "1E+3"},
		{"1e+03", "1E+3"},
		{"15e1", "1.5E+2"},
		{"150e1", "1.50E+3"},
		{"1234e2", "1.234E+5"},
		{"100e1", "1.00E+3"},
		{"1.234e5", "1.234E+5"},
		{"1e300", "1E+300"},
		{"1e400", "1E+400"},
		{"1.7976931348623157e308", "1.7976931348623157E+308"},

		// Small negative exponent within six places: plain decimal.
		{"1e-1", "0.1"},
		{"1e-2", "0.01"},
		{"1e-3", "0.001"},
		{"1E-03", "0.001"},
		{"-1e-3", "-0.001"},
		{"1e-5", "0.00001"},
		{"1e-6", "0.000001"},
		{"12e-2", "0.12"},
		{"1.5e-2", "0.015"},
		{"1.234e-5", "0.00001234"},
		{"1.234e-6", "0.000001234"},
		{"1234e-2", "12.34"},
		{"1234e-5", "0.01234"},
		{"1234e-6", "0.001234"},
		{"1234e-7", "0.0001234"},
		{"1234e-1", "123.4"},
		{"1234567e-6", "1.234567"},

		// Negative exponent beyond six places: scientific.
		{"1e-7", "1E-7"},
		{"1e-400", "1E-400"},
		{"1.5e-7", "1.5E-7"},
		{"-1.5e-7", "-1.5E-7"},
		{"5e-7", "5E-7"},
		{"-2.5e-9", "-2.5E-9"},

		// Trailing zeros are SIGNIFICANT and survive the exponent shift. This is
		// the group an exponent-only rewrite gets wrong.
		{"120e-1", "12.0"},
		{"120e-2", "1.20"},
		{"100e-2", "1.00"},
		{"300e-2", "3.00"},
		{"1000e-3", "1.000"},
		{"10e-1", "1.0"},
		{"50e-7", "0.0000050"},
		{"-0.0", "-0.0"},

		// Zero with an exponent. Note: `00e1` is NOT listed here because Parse rejects a
		// leading zero, so formatNumber can never receive it -- asserting it would test an
		// unreachable path. The leading-zero REJECTION is covered by
		// TestParseRejectsWhatJQAccepts.
		{"0e0", "0"},
		{"0e5", "0E+5"},
		{"0e-5", "0.00000"},
		{"0.0000000", "0E-7"},
		{"-0e-7", "-0E-7"},
		{"0.0", "0.0"},
		{"0.000", "0.000"},
		{"0.000000", "0.000000"},

		// No precision clamp: jq keeps every digit the literal had.
		{"123456789012345678901234567890", "123456789012345678901234567890"},
		{"1234567890123456789012345678901234", "1234567890123456789012345678901234"},
		{"9007199254740993", "9007199254740993"},
		{"1.000000000000000000000000000000000001", "1.000000000000000000000000000000000001"},
	}

	for _, c := range cases {
		if got := formatNumber(c.in); got != c.want {
			t.Errorf("formatNumber(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestWriteStringMatchesJQ is the byte-parity table for rule 6. The expected
// bytes were taken from `jq -c . | od -c`, which is why some cases are written as
// literal byte strings rather than as the escape they look like.
func TestWriteStringMatchesJQ(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// The mandatory escapes, each in its short form.
		{`quote`, "a\"b", `"a\"b"`},
		{`backslash`, `a\b`, `"a\\b"`},
		{`tab`, "a\tb", `"a\tb"`},
		{`newline`, "a\nb", `"a\nb"`},
		{`return`, "a\rb", `"a\rb"`},
		{`backspace`, "a\bb", `"a\bb"`},
		{`formfeed`, "a\fb", `"a\fb"`},

		// "/" is NEVER escaped. This is a common over-escaping mistake.
		{`slash`, "a/b", `"a/b"`},

		// C0 controls without a short form use \u00XX, lower-case hex.
		{`0x01`, "a\x01b", `"a\u0001b"`},
		{`0x1f`, "a\x1fb", `"a\u001fb"`},
		{`0x1c`, "a\x1cb", `"a\u001cb"`},

		// 0x7f IS escaped. Measured directly from a raw DEL byte in the input, and
		// also when it arrives as a \u007f escape: jq emits `\u007f` either way.
		{`0x7f raw`, "a\x7fb", `"a\u007fb"`},

		// 0x80-0x9f are NOT escaped: they are raw UTF-8 continuation bytes as far
		// as jq is concerned. This is the point where Go's encoding/json disagrees
		// (it escapes nothing here either, but it escapes U+2028/2029, below).
		{"U+0080", "a\u0080b", "\"a\u0080b\""},

		// U+2028 and U+2029 are NOT escaped. encoding/json escapes both, which is
		// precisely why it cannot be used for parity.
		{"U+2028", "a\u2028b", "\"a\u2028b\""},
		{"U+2029", "a\u2029b", "\"a\u2029b\""},

		// Ordinary non-ASCII passes through as UTF-8.
		{"CJK", "客户端", "\"客户端\""},
		{"emoji", "a\xf0\x9f\x98\x80b", "\"a\xf0\x9f\x98\x80b\""},
	}

	for _, c := range cases {
		var buf bytes.Buffer
		writeString(&buf, c.in)
		if got := buf.String(); got != c.want {
			t.Errorf("%s: writeString(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// TestMarshalIndentLayout pins rules 1-4 and 7: two-space indent, one space after
// a colon, empty containers NOT expanded, insertion order preserved, one trailing
// newline.
func TestMarshalIndentLayout(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			name: "empty containers stay flat",
			in:   `{"a":[],"b":{},"c":[[]],"d":{"e":{}}}`,
			want: "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    []\n  ],\n  \"d\": {\n    \"e\": {}\n  }\n}\n",
		},
		{
			name: "insertion order is preserved, not sorted",
			in:   `{"z":1,"a":2,"m":3}`,
			want: "{\n  \"z\": 1,\n  \"a\": 2,\n  \"m\": 3\n}\n",
		},
		{
			name: "nested array of objects",
			in:   `{"inbounds":[{"type":"vless","tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]}]}`,
			want: "{\n  \"inbounds\": [\n    {\n      \"type\": \"vless\",\n      \"tag\": \"vless-in\",\n      \"users\": [\n        {\n" +
				"          \"name\": \"a\",\n          \"uuid\": \"u\",\n          \"flow\": \"xtls-rprx-vision\"\n        }\n      ]\n    }\n  ]\n}\n",
		},
		{
			name: "top-level scalars",
			in:   `"x"`,
			want: "\"x\"\n",
		},
		{
			name: "top-level array",
			in:   `[1,2]`,
			want: "[\n  1,\n  2\n]\n",
		},
	}

	for _, c := range cases {
		v, err := Parse([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: Parse: %v", c.name, err)
		}
		if got := string(Marshal(v)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// TestMarshalTrailingNewlineExactlyOne is rule 7 on its own, because "one newline"
// and "at least one newline" are different byte sequences and the Shell comparison
// would catch the difference only at the very end of a diff.
func TestMarshalTrailingNewlineExactlyOne(t *testing.T) {
	v, err := Parse([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	out := Marshal(v)
	if !bytes.HasSuffix(out, []byte("}\n")) {
		t.Fatalf("output does not end with a single newline: %q", out)
	}
	if bytes.HasSuffix(out, []byte("}\n\n")) {
		t.Fatalf("output ends with a doubled newline: %q", out)
	}
	if strings.Count(string(out), "\n") != 3 {
		t.Fatalf("expected 3 newlines for a one-member object (open, member, close), got %d in %q",
			strings.Count(string(out), "\n"), out)
	}
}

// TestParseRejectsWhatJQAccepts records a deliberate divergence. jq accepts all of
// these non-canonical number forms and normalises them; Parse rejects them, because
// a non-canonical literal in the live file could only have come from a hand edit
// and this engine would rather fail loudly than silently reformat a value it did
// not write.
func TestParseRejectsWhatJQAccepts(t *testing.T) {
	for _, in := range []string{`007`, `+1`, `.5`, `1.`, `01.5`, `00`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%q) accepted a non-canonical number; expected rejection", in)
		}
	}
}

// TestParseRejectsMalformed is the malformed-input table. Each case is a distinct
// failure CLASS the differential harness needs to distinguish, so each has its own
// name.
func TestParseRejectsMalformed(t *testing.T) {
	cases := []struct{ name, in string }{
		{"no value", ""},
		{"truncated object", `{"a":`},
		{"truncated string", `"abc`},
		{"unquoted key", `{a:1}`},
		{"missing colon", `{"a" 1}`},
		{"trailing comma object", `{"a":1,}`},
		{"trailing comma array", `[1,]`},
		{"trailing data", `{"a":1} {"b":2}`},
		{"control char in string", "{\"a\":\"x\x01y\"}"},
		{"bad escape", `"a\qb"`},
		{"lone high surrogate", `"\ud800"`},
		{"lone low surrogate", `"\udc00"`},
		{"unpaired high surrogate", `"\ud800\u0041"`},
		{"short hex escape", `"\u12"`},
		{"bare word", `nul`},
		{"capitalised literal", `True`},
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c.in)); err == nil {
			t.Errorf("%s: Parse(%q) accepted malformed input", c.name, c.in)
		}
	}
}

// TestParseRejectsDeepNesting pins MaxDepth so a hostile document fails with the
// bounded error instead of exhausting the stack.
func TestParseRejectsDeepNesting(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+5) + strings.Repeat("]", MaxDepth+5)
	if _, err := Parse([]byte(deep)); err == nil {
		t.Fatal("expected a depth error")
	}
	ok := strings.Repeat("[", 10) + strings.Repeat("]", 10)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("shallow document rejected: %v", err)
	}
}

// TestParseKeepsUnknownMembers is the property that makes a candidate able to
// differ from the live file in exactly the bytes the operation changed: members
// this engine does not model must survive, in place.
func TestParseKeepsUnknownMembers(t *testing.T) {
	in := `{"log":{"level":"warn"},"inbounds":[],"experimental":{"cache_file":true},"route":{"rules":[]}}`
	v, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out := string(MarshalIndent(v))
	for _, want := range []string{`"cache_file": true`, `"route": {`, `"experimental": {`, `"log": {`} {
		if !strings.Contains(out, want) {
			t.Errorf("round trip dropped or reordered %s; got:\n%s", want, out)
		}
	}
	// Order must be identical to the source.
	if !strings.HasPrefix(out, "{\n  \"log\": {") {
		t.Errorf("first member is not \"log\"; got:\n%s", out)
	}
}

// TestRoundTripIsStable is the determinism property: printing a parsed document
// twice yields identical bytes, and re-parsing the output yields the same
// document. A non-deterministic printer would make the shadow comparison flap.
func TestRoundTripIsStable(t *testing.T) {
	in := `{"a":[1,2,{"b":"x\ty"}],"c":{"d":null,"e":true},"f":"\u2028"}`
	v1, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	b1 := Marshal(v1)
	b2 := Marshal(v1)
	if !bytes.Equal(b1, b2) {
		t.Fatal("printing the same document twice produced different bytes")
	}
	v2, err := Parse(b1)
	if err != nil {
		t.Fatalf("re-parsing printed output failed: %v", err)
	}
	b3 := Marshal(v2)
	if !bytes.Equal(b1, b3) {
		t.Fatalf("round trip is not idempotent:\nfirst  %q\nsecond %q", b1, b3)
	}
}

// TestDuplicateKeysCollapseLikeJQ: jq builds an object from a JSON object, so a repeated
// key overwrites the earlier VALUE while keeping the FIRST position. Measured:
// `{"b":1,"a":2,"a":3,"c":4}` prints as `{"b":1,"a":3,"c":4}`.
//
// Without this, Marshal would print both members, producing bytes jq never emits and
// breaking parity on a document the Shell could carry.
func TestDuplicateKeysCollapseLikeJQ(t *testing.T) {
	v, err := Parse([]byte(`{"b":1,"a":2,"a":3,"c":4}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(MarshalIndent(v)); got != "{\n  \"b\": 1,\n  \"a\": 3,\n  \"c\": 4\n}" {
		t.Fatalf("duplicate keys were not collapsed the way jq does; got:/n%s", got)
	}
	if got := v.Get("a"); got == nil || got.Number != "3" {
		t.Fatalf("Get(\"a\") = %v, want the LAST value 3", got)
	}
	// Nested duplicates too.
	v2, err := Parse([]byte(`{"o":{"x":1,"x":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(MarshalIndent(v2)); got != "{\n  \"o\": {\n    \"x\": 2\n  }\n}" {
		t.Fatalf("nested duplicate keys not collapsed; got:/n%s", got)
	}
}

// TestRedactNameTruncatesOnRuneBoundary: the error path must not emit an invalid UTF-8
// fragment. A 40-BYTE slice would split a multi-byte sequence.
func TestRedactNameTruncatesOnRuneBoundary(t *testing.T) {
	// 50 CJK runes = 150 bytes. A byte truncation at 40 would leave 13 whole runes (39
	// bytes) plus one broken byte.
	long := strings.Repeat("客", 50)
	got := redactName(long)
	if !utf8.ValidString(got) {
		t.Fatalf("redactName produced invalid UTF-8: %q", got)
	}
	if n := utf8.RuneCountInString(strings.TrimSuffix(got, "…")); n != 40 {
		t.Fatalf("expected 40 runes before the ellipsis, got %d", n)
	}
	// Control characters are still removed.
	if s := redactName("a\x01b\x7fc"); s != "abc" {
		t.Fatalf("control characters not removed: %q", s)
	}
}

// TestEveryParsedNumberIsPrintable is the invariant that replaced the sentinel: whatever
// Parse ACCEPTS, Marshal must render as valid JSON that Parse accepts again, AND that
// denotes the SAME VALUE.
//
// The second half is not decoration. The printer's out-of-range fallback is the literal
// `0`, which parses cleanly, so a "still valid JSON" assertion passes on a number that
// was silently rewritten to zero. Only the value check catches that. The bound that makes
// the fallback unreachable lives in Parse (ordered.go), and it covers the coefficient as
// well as the exponent -- a 5000-digit integer used to slip past the exponent gate alone.
func TestEveryParsedNumberIsPrintable(t *testing.T) {
	cases := []string{
		"0", "-0", "1", "123456789", "-987654321",
		"0.5", "1.000", "-0.0", "100.0", "0.000001",
		"1e3", "1E3", "1e+3", "1e-3", "1E-03", "1e-6", "1e-7",
		"1e1000", "1e-1000", "1e999999", "1e-999999", "9e999999",
		"1.7976931348623157e308",
		"123456789012345678901234567890",
		// The coefficient bound: exactly at the limit must still work.
		strings.Repeat("9", maxCoefficientDigits),
		"0." + strings.Repeat("1", maxCoefficientDigits),
	}
	for _, in := range cases {
		v, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("Parse(%q) rejected a number inside the printable range: %v", in, err)
		}
		out := MarshalIndent(v)
		reparsed, err := Parse(out)
		if err != nil {
			t.Fatalf("Parse accepted %q but emitted unprintable JSON %q: %v", in, out, err)
		}
		if !EquivalentNumber(in, string(out)) {
			t.Fatalf("Parse accepted %q but the printer changed its VALUE to %q; "+
				"a candidate file carrying that would commit a different number",
				truncateForMessage(in), truncateForMessage(string(out)))
		}
		if !Equal(v, reparsed) {
			t.Fatalf("Parse accepted %q but the printed form does not compare equal to it", in)
		}
	}

	// And the bounds are enforced at PARSE time, so the printer never sees a lexeme it
	// cannot render. These are rejected, and the rejection carries a position.
	for _, in := range []string{
		"1e-9223372036854775808", "1e99999999999", "1e-999999999",
		"1e1000000000", "1e4000000000000000000000",
		// One digit past the coefficient bound. Before the bound existed these parsed
		// and printed as `0`, which is valid JSON -- so nothing failed, and the number
		// was silently replaced.
		strings.Repeat("9", maxCoefficientDigits+1),
		"0." + strings.Repeat("1", maxCoefficientDigits+1),
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse accepted %q whose magnitude this engine cannot print", in)
		} else {
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Errorf("Parse(%q) returned an unclassified error %T", in, err)
			}
		}
	}
}

// truncateForMessage keeps a failure message readable when the value under test is a
// few thousand digits long.
func truncateForMessage(s string) string {
	const max = 48
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(" + strconv.Itoa(len(s)) + " bytes)"
}
