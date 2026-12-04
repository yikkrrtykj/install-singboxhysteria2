package configengine

import (
	"fmt"
	"testing"
)

// TestNormaliseNumberAgreesWithJQ pins the equivalence classes measured against jq 1.8.2.
//
// Each group lists lexemes jq treats as the SAME number: `jq -c '.[0]==.[1]'` returns true
// for every pair inside a group, and false across groups. The normaliser must reproduce
// that, which is what lets the set comparison and the duplicate test agree with the Shell
// on numeric names, uuids and passwords.
func TestNormaliseNumberAgreesWithJQ(t *testing.T) {
	groups := [][]string{
		// every spelling of zero, including the negative one
		{"0", "0.0", "-0", "-0.0", "0e5", "0E-99", "0.000"},
		{"1", "1.0", "1e0", "10e-1", "1.00", "0.1e1"},
		{"1.5", "1.50", "15e-1", "1.500"},
		{"0.1", "0.10", "1e-1", "10e-2"},
		{"1000", "1e3", "10e2", "1.0e3"},
		{"0.001", "1e-3", "10e-4"},
		{"12300", "1.23e4", "123e2"},
		{"-5", "-5.0", "-5.000", "-50e-1"},
		{"1e400", "10e399"},
	}
	for _, g := range groups {
		want := normalKey(g[0])
		for _, lex := range g[1:] {
			got := normalKey(lex)
			if got != want {
				t.Errorf("group %v: %q normalises to %v, want %v (jq says EQUAL)", g, lex, got, want)
			}
			if !EquivalentNumber(g[0], lex) {
				t.Errorf("EquivalentNumber(%q,%q)=false, want true", g[0], lex)
			}
		}
	}

	// Across groups: jq says DIFFERENT, so the normaliser must too.
	distinct := []string{"1", "1.5", "0.1", "1000", "0.001", "12300", "-5", "1e400", "1.0000000000000001"}
	for i := 0; i < len(distinct); i++ {
		for j := i + 1; j < len(distinct); j++ {
			if EquivalentNumber(distinct[i], distinct[j]) {
				t.Errorf("EquivalentNumber(%q,%q)=true, want false", distinct[i], distinct[j])
			}
		}
	}

	// The precision edge jq keeps and float64 loses.
	if EquivalentNumber("0.1", "0.10000000000000001") {
		t.Error(`jq says 0.1 != 0.10000000000000001, got equal`)
	}
	// Type identity: a number is never the empty string.
	if Equal(&Value{Kind: KindNumber, Number: "0"}, emptyString()) {
		t.Error(`0 == "" must be false`)
	}
}

func normalKey(lex string) string {
	s, d, e, ok := normaliseNumber(lex)
	return fmt.Sprintf("%s|%s|%d|%v", s, d, e, ok)
}
