package incident

import "sort"

// evidenceSet is the closed evidence vocabulary: the hand-written tokens plus one
// derived from each journal failure class and one per closed ingest-audit code.
var evidenceSet = func() map[string]struct{} {
	out := map[string]struct{}{}
	for _, token := range BaseEvidenceTokens {
		out[token] = struct{}{}
	}
	for _, class := range JournalClasses {
		out["journal_cls_"+class] = struct{}{}
	}
	for _, code := range JournalAuditCodes {
		out["journal_audit_"+code] = struct{}{}
	}
	return out
}()

// unknownSet is the closed unknown vocabulary: the hand-written tokens plus one
// per rejected evidence section.
var unknownSet = func() map[string]struct{} {
	out := map[string]struct{}{}
	for _, token := range BaseUnknownTokens {
		out[token] = struct{}{}
	}
	for _, section := range EvidenceSectns {
		out["evidence_rejected_"+section] = struct{}{}
	}
	return out
}()

// EvidenceTokens and UnknownTokens are the vocabularies as sorted slices. They are
// exported so the differential corpus can compare the whole vocabulary rather than
// only the tokens some scenario happened to produce.
func EvidenceTokens() []string { return sortedKeys(evidenceSet) }

// UnknownTokens is the unknown vocabulary as a sorted slice.
func UnknownTokens() []string { return sortedKeys(unknownSet) }

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for token := range set {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

// The persistence bitsets are positional: bit i of a stored integer is token i of
// the SORTED vocabulary. That makes the mapping reviewable from the vocabulary
// alone, and it makes the v4 DDL's upper-bound CHECKs (2^45-1 / 2^28-1) exactly the
// wall that turns a vocabulary growth into a failed write instead of silently
// shifting the meaning of every already-stored bit.
var (
	evidenceBitOrder = EvidenceTokens()
	unknownBitOrder  = UnknownTokens()
	evidenceBitIndex = indexOf(evidenceBitOrder)
	unknownBitIndex  = indexOf(unknownBitOrder)
)

func indexOf(order []string) map[string]int {
	out := make(map[string]int, len(order))
	for position, token := range order {
		out[token] = position
	}
	return out
}

// EvidenceToBits encodes a verdict's evidence tuple, or nil when any token is
// outside the vocabulary. A guessed position would corrupt every stored row, so an
// unknown token is a refusal rather than a best effort.
func EvidenceToBits(tokens []string) *int64 { return tokensToBits(tokens, evidenceBitIndex) }

// UnknownToBits is the same encoding over the unknown vocabulary.
func UnknownToBits(tokens []string) *int64 { return tokensToBits(tokens, unknownBitIndex) }

// BitsToEvidence is the exact inverse of EvidenceToBits, or nil when the integer
// is not a bitset over this vocabulary.
func BitsToEvidence(value int64) []string { return bitsToTokens(value, evidenceBitOrder) }

// BitsToUnknown is the inverse over the unknown vocabulary.
func BitsToUnknown(value int64) []string { return bitsToTokens(value, unknownBitOrder) }

func tokensToBits(tokens []string, index map[string]int) *int64 {
	if tokens == nil {
		return nil
	}
	bits := int64(0)
	for _, token := range tokens {
		position, ok := index[token]
		if !ok {
			return nil
		}
		bits |= int64(1) << uint(position)
	}
	return &bits
}

func bitsToTokens(value int64, order []string) []string {
	// A negative value or a bit at or beyond the vocabulary width is not a bitset
	// of this vocabulary at all, so it decodes to nothing rather than to a
	// truncated set.
	if value < 0 || value >= int64(1)<<uint(len(order)) {
		return nil
	}
	out := []string{}
	for position, token := range order {
		if value&(int64(1)<<uint(position)) != 0 {
			out = append(out, token)
		}
	}
	return out
}

// Classification is the closed typed verdict: every string is a vocabulary token,
// both tuples are sorted and deduplicated, and the status/category pairing is
// enforced by seal.
type Classification struct {
	Version     int
	Status      string
	Category    string
	WindowStart float64
	WindowEnd   float64
	Buckets     int
	Evidence    []string
	Unknowns    []string
}

// Detection is the verdict plus WHERE inside the window the anomalous buckets sat.
//
// The metadata restates the candidate list the single analysis path already
// computed, so Detect(e).Classification == Classify(e) holds by construction rather
// than by a second derivation. AnomalyBucketIndex is empty when the verdict carries
// no anomaly (a refused bundle, a quiet window, or an unprovable one), and the two
// epoch fields are then zero.
type Detection struct {
	Classification     Classification
	AnomalyBucketIndex []int
	FirstSignalEpoch   float64
	LastSignalEpoch    float64
	hasSignal          bool
}

// HasSignal reports whether the verdict carries anomalous bucket positions. The two
// epochs are meaningless without it, which is why they are not bare floats a caller
// could read as zero.
func (d Detection) HasSignal() bool { return d.hasSignal }
