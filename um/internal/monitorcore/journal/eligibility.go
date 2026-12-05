package journal

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Drop counters. Every dropped line is accounted for, so "nothing happened" and
// "everything was filtered" stay distinguishable in the exchange header.
const (
	DropInfo    = "info_dropped"
	DropNomatch = "nomatch_dropped"
)

// Disposition values.
const (
	DispositionEligible = "eligible"
	DispositionDrop     = "drop"
)

// Verdict is the frozen eligibility decision for one journal entry.
type Verdict struct {
	Disposition      string
	Counter          string // DropInfo / DropNomatch when dropping, else ""
	PriorityUnusable bool
	Cls              string // "" means the caller assigns other+fp
	Proto            string
	Port             int
	HavePort         bool
	Dcls             string
	Text             string
}

// PriorityInt parses a journal PRIORITY strictly: a string or integer in the
// 0..7 syslog domain, else ok=false. A bool is excluded -- it is not a valid
// PRIORITY even though Python's isinstance(True, int) would let it through.
func PriorityInt(raw any) (int, bool) {
	if _, isBool := raw.(bool); isBool {
		return 0, false
	}
	switch value := raw.(type) {
	case json.Number:
		// Only an integer literal is a PRIORITY. "5.0" is a float in the
		// oracle and therefore unusable.
		text := value.String()
		if strings.ContainsAny(text, ".eE") {
			return 0, false
		}
		n, err := strconv.Atoi(text)
		if err != nil {
			return 0, false
		}
		if n < 0 || n > 7 {
			return 0, false
		}
		return n, true
	case string:
		// The oracle requires str.isdigit() AND len == 1, i.e. exactly one
		// digit character, and THEN applies the 0..7 domain check. Skipping the
		// domain check here would make "8" a usable priority, which flips
		// priority_unusable on the very lines this flag exists to explain.
		// Restricted to ASCII; see the package note.
		if len(value) != 1 || value[0] < '0' || value[0] > '9' {
			return 0, false
		}
		n := int(value[0] - '0')
		if n < 0 || n > 7 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// Assess is the single source of truth for eligibility.
//
// The frozen decision table:
//
//	token = ERROR/WARN           -> eligible, always (any/absent/malformed PRIORITY)
//	token = INFO/DEBUG           -> drop + info_dropped, always
//	tokenless, matches class 1-7 -> eligible with that class
//	tokenless, mismatch, PRIORITY parses to 0..4 -> eligible, other + fp
//	tokenless, mismatch, PRIORITY missing/malformed/out-of-range
//	                             -> drop + nomatch_dropped
//	                                (present-but-unusable also bumps priority_unusable)
//
// The application token is authoritative; PRIORITY is advisory metadata used
// ONLY on the tokenless-mismatch route and can never reject an explicit
// ERROR/WARN line.
func Assess(rawMessage, rawPriority any) Verdict {
	text, level := NormalizeMessage(rawMessage)
	switch level {
	case "error", "warn":
		decision := ClassifyEntry(text)
		// An ERROR/WARN line with no class token takes the SAME other+fp
		// fall-through route as the tokenless case; an empty Cls tells the
		// caller to assign it.
		return eligible(decision, text)
	case "info", "debug":
		return Verdict{
			Disposition: DispositionDrop, Counter: DropInfo, Text: text,
		}
	}
	decision := ClassifyEntry(text)
	if decision.Cls != "" {
		return eligible(decision, text)
	}
	priority, ok := PriorityInt(rawPriority)
	if ok && priority >= 0 && priority <= 4 {
		// Eligible fall-through: the caller assigns other + fp.
		return eligible(decision, text)
	}
	// Usable-but-5..7 drops WITHOUT the flag; present-yet-unparseable or
	// out-of-domain marks priority_unusable.
	unusable := rawPriority != nil &&
		strings.TrimSpace(pyStr(rawPriority)) != "" && !ok
	return Verdict{
		Disposition:      DispositionDrop,
		Counter:          DropNomatch,
		PriorityUnusable: unusable,
		Text:             text,
	}
}

// IsEligible is the convenience predicate the acceptance probe uses. It covers
// both the class-matched and the other+fp fall-through.
func IsEligible(rawMessage, rawPriority any) bool {
	return Assess(rawMessage, rawPriority).Disposition == DispositionEligible
}

func eligible(decision Decision, text string) Verdict {
	return Verdict{
		Disposition: DispositionEligible,
		Cls:         decision.Cls,
		Proto:       decision.Proto,
		Port:        decision.Port,
		HavePort:    decision.HavePort,
		Dcls:        decision.Dcls,
		Text:        text,
	}
}

// pyStr renders a decoded JSON value the way Python's str() would for the
// priority_unusable test, which only ever needs "is this non-blank".
func pyStr(raw any) string {
	switch value := raw.(type) {
	case nil:
		return "None"
	case bool:
		if value {
			return "True"
		}
		return "False"
	case string:
		return value
	case json.Number:
		return value.String()
	}
	return ""
}
