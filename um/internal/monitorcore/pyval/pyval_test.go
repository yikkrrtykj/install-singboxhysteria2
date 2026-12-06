package pyval

import (
	"math"
	"testing"
)

// The expected strings are CPython 3.12's repr() output, captured from the
// oracle. They are the boundary cases the formatter's two branches disagree on,
// so they are pinned rather than regenerated: a regression here changes bytes
// the rev-7 agent reads.
func TestFloatReprMatchesPython(t *testing.T) {
	// Runtime addition, not a constant expression: Go folds 0.1+0.2 exactly at
	// compile time and rounds once, which gives 0.3, while Python's float
	// addition gives 0.30000000000000004. The oracle is the float operation.
	a, b := 0.1, 0.2
	cases := []struct {
		in   float64
		want string
	}{
		{1e15, "1000000000000000.0"},
		{1e16, "1e+16"},
		{1e17, "1e+17"},
		{1.5e16, "1.5e+16"},
		{123456789012345.6, "123456789012345.6"},
		{0.0001, "0.0001"},
		{0.00001, "1e-05"},
		{0, "0.0"},
		{math.Copysign(0, -1), "-0.0"},
		{1, "1.0"},
		{100, "100.0"},
		{1e21, "1e+21"},
		{1e22, "1e+22"},
		{5e-324, "5e-324"},
		{1.7976931348623157e308, "1.7976931348623157e+308"},
		{a + b, "0.30000000000000004"},
		{2.675, "2.675"},
		{-2.5, "-2.5"},
		{1.234, "1.234"},
	}
	for _, c := range cases {
		got, err := FloatRepr(c.in)
		if err != nil {
			t.Fatalf("FloatRepr(%v): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("FloatRepr(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFloatReprRefusesNonFinite(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := FloatRepr(f); err == nil {
			t.Errorf("FloatRepr(%v) accepted a value JSON cannot carry", f)
		}
	}
}

// Python: round(1.2345, 3) == 1.234 and round(1.23450001, 3) == 1.235.
// Go's math.Round would give 1.235 for both, which is why Round goes through the
// decimal representation.
func TestRoundMatchesPythonHalfEven(t *testing.T) {
	cases := []struct {
		in    float64
		place int
		want  float64
	}{
		{1.2345, 3, 1.234},
		{1.23450001, 3, 1.235},
		{2.675, 3, 2.675},
		{1.0005, 3, 1.0},
		{0.0005, 3, 0.001},
		{2.5, 0, 2.0},
		{3.5, 0, 4.0},
		{-2.5, 0, -2.0},
		{1000.0, 3, 1000.0},
	}
	for _, c := range cases {
		if got := Round(c.in, c.place); got != c.want {
			t.Errorf("Round(%v, %d) = %v, want %v", c.in, c.place, got, c.want)
		}
	}
}

func TestEncodeCompactMatchesPythonSeparators(t *testing.T) {
	doc := VObject(
		"b", VInt(1),
		"a", VArray(VInt(1), VString("x")),
		"c", VObject("z", VNull()),
	)
	got, err := Encode(doc, Compact)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":[1,"x"],"b":1,"c":{"z":null}}`
	if string(got) != want {
		t.Fatalf("compact encode = %s, want %s", got, want)
	}
}

func TestEncodeIndent2MatchesPythonLayout(t *testing.T) {
	doc := VObject("b", VInt(1), "a", VArray(VInt(1)))
	got, err := Encode(doc, Indent2)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"a\": [\n    1\n  ],\n  \"b\": 1\n}"
	if string(got) != want {
		t.Fatalf("indent encode =\n%s\nwant\n%s", got, want)
	}
}

func TestEncodeEmptyContainers(t *testing.T) {
	got, err := Encode(VObject("a", VArray(), "b", VObject()), Indent2)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"a\": [],\n  \"b\": {}\n}"
	if string(got) != want {
		t.Fatalf("empty containers =\n%s\nwant\n%s", got, want)
	}
}

// ensure_ascii=True: a non-ASCII device name must not appear as raw UTF-8 in a
// document that is compared against the Python oracle.
func TestEncodeEscapesNonASCII(t *testing.T) {
	got, err := Encode(VString("同事电脑"), Compact)
	if err != nil {
		t.Fatal(err)
	}
	want := `"\u540c\u4e8b\u7535\u8111"`
	if string(got) != want {
		t.Fatalf("escape = %s, want %s", got, want)
	}
}

func TestEncodeEscapesControlsAndQuotes(t *testing.T) {
	got, err := Encode(VString("a\"b\\c\nd\te\x01"), Compact)
	if err != nil {
		t.Fatal(err)
	}
	want := `"a\"b\\c\nd\te\u0001"`
	if string(got) != want {
		t.Fatalf("escape = %s, want %s", got, want)
	}
}

// Astral plane characters are a surrogate PAIR in Python's ensure_ascii output.
func TestEncodeEscapesAstralAsSurrogatePair(t *testing.T) {
	got, err := Encode(VString("🚀"), Compact)
	if err != nil {
		t.Fatal(err)
	}
	want := `"\ud83d\ude80"`
	if string(got) != want {
		t.Fatalf("astral escape = %s, want %s", got, want)
	}
}

func TestObjectKeepsInsertionOrderButSortsOnEncode(t *testing.T) {
	o := NewObject()
	o.Set("z", VInt(1))
	o.Set("a", VInt(2))
	if got := o.Keys(); got[0] != "z" || got[1] != "a" {
		t.Fatalf("insertion order lost: %v", got)
	}
	got, err := Encode(&Value{Kind: KindObject, O: o}, Compact)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":2,"z":1}` {
		t.Fatalf("encode order = %s", got)
	}
}

func TestSpacedModeMatchesJSONDumpsDefaults(t *testing.T) {
	// json.dumps without indent uses (", ", ": "). The web broker publishes
	// exactly that, so the mode has to exist and has to be distinct from both
	// other layouts.
	v := &Value{Kind: KindObject, O: func() *Object {
		o := NewObject()
		o.Set("a", VInt(1))
		o.Set("b", VArray(VInt(2), VString("x"), VNull()))
		o.Set("c", &Value{Kind: KindObject, O: func() *Object {
			inner := NewObject()
			inner.Set("d", VBool(true))
			return inner
		}()})
		return o
	}()}

	got, err := Encode(v, Spaced)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want := `{"a": 1, "b": [2, "x", null], "c": {"d": true}}`
	if string(got) != want {
		t.Fatalf("spaced = %s, want %s", got, want)
	}
	// Empty containers have no separators to choose, and must not gain spaces.
	empty, err := Encode(VArray(), Spaced)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if string(empty) != "[]" {
		t.Fatalf("empty array = %s", empty)
	}
}
