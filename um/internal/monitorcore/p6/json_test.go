package p6

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

func TestCanonicalJSONMatchesPythonDumps(t *testing.T) {
	cases := []struct {
		name     string
		value    any
		expected string
	}{
		{name: "sorted compact", value: map[string]any{"b": 1, "a": "x"}, expected: `{"a":"x","b":1}`},
		{name: "nested", value: map[string]any{"z": map[string]any{"b": true, "a": nil}, "a": []any{1, 2}},
			expected: `{"a":[1,2],"z":{"a":null,"b":true}}`},
		{name: "ensure ascii", value: map[string]any{"watched_group": "自动选择"},
			expected: `{"watched_group":"\u81ea\u52a8\u9009\u62e9"}`},
		{name: "astral surrogate pair", value: "😀", expected: `"\ud83d\ude00"`},
		{name: "control escapes", value: "a\tb\nc\"d\\e", expected: `"a\tb\nc\"d\\e"`},
		{name: "delete escaped", value: "\u007f", expected: `"\u007f"`},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			raw, err := CanonicalJSON(testCase.value)
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			if string(raw) != testCase.expected {
				t.Fatalf("CanonicalJSON = %s, want %s", raw, testCase.expected)
			}
		})
	}
}

func TestCanonicalJSONRefusesNonFinite(t *testing.T) {
	if _, err := CanonicalJSON(map[string]any{"f": math.NaN()}); err == nil {
		t.Fatal("NaN reached a canonical manifest")
	}
	if _, err := CanonicalJSON(map[string]any{"f": math.Inf(1)}); err == nil {
		t.Fatal("Inf reached a canonical manifest")
	}
}

func TestPythonDefaultJSONKeepsInsertionOrder(t *testing.T) {
	value := pyval.VObject(
		"v", pyval.VInt(1),
		"client", pyval.VString("event-pc"),
		"files", pyval.VObject("a", pyval.VString("x"), "b", pyval.VString("y")),
	)
	raw, err := encodePythonDefault(value)
	if err != nil {
		t.Fatalf("encodePythonDefault: %v", err)
	}
	want := `{"v": 1, "client": "event-pc", "files": {"a": "x", "b": "y"}}`
	if string(raw) != want {
		t.Fatalf("encodePythonDefault = %s, want %s", raw, want)
	}
}

func TestStrictJSONRejectsDuplicateKeys(t *testing.T) {
	for name, raw := range map[string]string{
		"top level":     `{"v":1,"v":1}`,
		"nested":        `{"a":{"b":1,"b":2}}`,
		"array element": `[{"k":1,"k":2}]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeStrictJSON([]byte(raw)); !errors.Is(err, errDuplicateJSONKey) {
				t.Fatalf("decodeStrictJSON(%s) error = %v, want duplicate-key refusal", raw, err)
			}
		})
	}
}

func TestStrictJSONAcceptsOneValueAndWhitespaceOnly(t *testing.T) {
	if _, err := decodeStrictJSON([]byte("{\"a\":1}  \n")); err != nil {
		t.Fatalf("trailing whitespace refused: %v", err)
	}
	for _, raw := range []string{"", " ", `{"a":1} x`, `{"a":1}{"b":2}`, "{"} {
		if _, err := decodeStrictJSON([]byte(raw)); err == nil {
			t.Fatalf("decodeStrictJSON(%q) accepted malformed input", raw)
		}
	}
}

func TestStrictJSONKeepsIntFloatDistinction(t *testing.T) {
	value, err := decodeStrictJSON([]byte(`{"i":1,"f":1.0,"big":123456789012345678,"b":true}`))
	if err != nil {
		t.Fatalf("decodeStrictJSON: %v", err)
	}
	object, ok := jsonObject(value)
	if !ok {
		t.Fatal("not an object")
	}
	if integer, ok := jsonInt(object.Get("i")); !ok || integer != 1 {
		t.Fatal("integer literal is not an int")
	}
	if _, ok := jsonInt(object.Get("f")); ok {
		t.Fatal("float literal 1.0 satisfied a Python `type is int` check")
	}
	if _, ok := jsonBool(object.Get("b")); !ok {
		t.Fatal("bool not decoded as bool")
	}
	if integer, ok := jsonInt(object.Get("big")); !ok || integer != 123456789012345678 {
		t.Fatal("large integer not exact")
	}
}

func TestRPCValueNormalizationAcceptsIntegerFloatsOnly(t *testing.T) {
	value, err := valueFromAny(map[string]any{
		"size":     float64(42), // encoding/json decoded the RPC integer as float64
		"fraction": 1.5,
		"flag":     true,
	})
	if err != nil {
		t.Fatalf("valueFromAny: %v", err)
	}
	object, _ := jsonObject(value)
	if integer, ok := jsonInt(object.Get("size")); !ok || integer != 42 {
		t.Fatal("an integral transport float was not accepted as an int")
	}
	if _, ok := jsonInt(object.Get("fraction")); ok {
		t.Fatal("fractional float became an int")
	}
	if _, ok := jsonInt(object.Get("flag")); ok {
		t.Fatal("bool became an int")
	}
}

func TestCanonicalJSONIsStableAcrossMapOrder(t *testing.T) {
	first := map[string]any{"b": 1, "a": map[string]any{"d": 2, "c": 3}}
	second := map[string]any{"a": map[string]any{"c": 3, "d": 2}, "b": 1}
	firstRaw := mustCanonical(t, first)
	secondRaw := mustCanonical(t, second)
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatalf("canonical form depends on map order: %s != %s", firstRaw, secondRaw)
	}
}
