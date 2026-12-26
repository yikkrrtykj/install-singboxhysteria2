package incidentpresenter

import "math/bits"

// TokenText is one decoded token plus its frozen explanation, the oracle's
// [{"token", "text"}] object. The struct exists rather than a map so the wire
// shape has exactly two keys by construction and no caller can attach a third.
type TokenText struct {
	Token string `json:"token"`
	Text  string `json:"text"`
}

// BitsToEvidence decodes a stored evidence bitset to its sorted token list.
//
// ok is false when the value is not a bitset over the frozen 45-token width --
// negative, at or beyond 1<<45, or not a plain integer at all. The oracle refuses
// a float (even an integral one) and a bool because they are not ints; a Go bool
// and float64 are refused here for the same reason. `any` is the boundary type
// precisely so that refusal is this package's decision and not a coercion made
// silently by a caller.
//
// The width is pinned by the v4 schema CHECK (evidence_bits <= 2^45 - 1): one bit
// past the vocabulary is not a truncated answer, it is a value this vocabulary
// cannot describe, so it decodes to nothing.
func BitsToEvidence(value any) ([]string, bool) {
	return bitsToTokens(value, evidenceTokenOrder)
}

// BitsToUnknown decodes a stored unknown bitset (frozen 28-token width), or
// reports ok=false under the same rule.
func BitsToUnknown(value any) ([]string, bool) {
	return bitsToTokens(value, unknownTokenOrder)
}

func bitsToTokens(value any, order []string) ([]string, bool) {
	number, ok := exactInt(value)
	if !ok || number < 0 || number >= int64(1)<<uint(len(order)) {
		return nil, false
	}
	tokens := make([]string, 0, bits.OnesCount64(uint64(number)))
	for position, token := range order {
		if number&(int64(1)<<uint(position)) != 0 {
			tokens = append(tokens, token)
		}
	}
	return tokens, true
}

// exactInt reports the value as an integer if, and only if, a Python caller could
// have passed it to the oracle as `int`.
//
// The store hands the column back as int64 (SQLite INTEGER); `int` is accepted
// because a Go caller may hold the same value in its native spelling. Floats,
// booleans, strings, json.Number and nil are refused: the oracle's
// `type(value) is int` check treats every one of them as "not a bitset", and a
// coerced float would silently decode 1.0 as bit 0.
func exactInt(value any) (int64, bool) {
	switch number := value.(type) {
	case int64:
		return number, true
	case int:
		return int64(number), true
	default:
		return 0, false
	}
}

// EvidenceTexts renders a decoded evidence token list as [{"token", "text"}].
//
// A token without a frozen explanation is a presentation defect and is DROPPED,
// never paraphrased: inventing a sentence at read time would let the wire say
// something the closed vocabulary never reviewed. The empty result is an empty
// list (never null) because the oracle returns a list and the UI iterates it.
func EvidenceTexts(tokens []string) []TokenText {
	return tokenTexts(tokens, EvidenceExplanations)
}

// UnknownTexts renders a decoded unknown token list under the same discipline.
func UnknownTexts(tokens []string) []TokenText {
	return tokenTexts(tokens, UnknownExplanations)
}

func tokenTexts(tokens []string, explanations map[string]string) []TokenText {
	out := make([]TokenText, 0, len(tokens))
	for _, token := range tokens {
		text, ok := explanations[token]
		if !ok {
			continue
		}
		out = append(out, TokenText{Token: token, Text: text})
	}
	return out
}

// EvidenceTextsFromBits composes the decode and the render, which is exactly how
// the oracle's incident-detail handler uses the two functions. ok=false means the
// column was not a bitset at all; the caller must answer the closed internal
// error, never a fabricated empty verdict.
func EvidenceTextsFromBits(value any) ([]TokenText, bool) {
	tokens, ok := BitsToEvidence(value)
	if !ok {
		return nil, false
	}
	return EvidenceTexts(tokens), true
}

// UnknownTextsFromBits is the same composition over the unknown vocabulary.
func UnknownTextsFromBits(value any) ([]TokenText, bool) {
	tokens, ok := BitsToUnknown(value)
	if !ok {
		return nil, false
	}
	return UnknownTexts(tokens), true
}
