package incidentpresenter

// The presenter tests pin the properties the Python lane pins: the mirrors ARE the
// classifier's vocabularies (token by token, because the bitset positions depend on
// the list order), the explanation tables cover those vocabularies exactly, the
// decoders are positional and refuse everything outside the frozen width, and the
// texts surface is exactly [{"token","text"}].

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incident"
)

// TestVocabularyMirrorsClassifier equality-gates the duplicated mirrors against
// the live Go classifier. The Python presenter duplicates these tuples on purpose
// (single-consumer wall) and its lane compares them to the classifier's; this test
// is the Go half of that same contract.
func TestVocabularyMirrorsClassifier(t *testing.T) {
	evidence := EvidenceTokens()
	unknown := UnknownTokens()
	if !reflect.DeepEqual(evidence, incident.EvidenceTokens()) {
		t.Errorf("evidence vocabulary differs from the classifier:\n presenter %v\n classifier %v",
			evidence, incident.EvidenceTokens())
	}
	if !reflect.DeepEqual(unknown, incident.UnknownTokens()) {
		t.Errorf("unknown vocabulary differs from the classifier:\n presenter %v\n classifier %v",
			unknown, incident.UnknownTokens())
	}
	wantCategories := make([]string, 0, len(incident.EmittableCategories))
	for category := range incident.EmittableCategories {
		wantCategories = append(wantCategories, category)
	}
	sort.Strings(wantCategories)
	if !reflect.DeepEqual(EmittableCategories, wantCategories) {
		t.Errorf("emittable categories differ from the classifier:\n presenter %v\n classifier %v",
			EmittableCategories, wantCategories)
	}
	if !reflect.DeepEqual(JournalClasses, incident.JournalClasses) {
		t.Errorf("journal classes differ: %v", JournalClasses)
	}
	if !reflect.DeepEqual(JournalAuditCodes, incident.JournalAuditCodes) {
		t.Errorf("journal audit codes differ: %v", JournalAuditCodes)
	}
	if !reflect.DeepEqual(EvidenceSections, incident.EvidenceSectns) {
		t.Errorf("evidence sections differ: %v", EvidenceSections)
	}
}

// TestVocabularyWidthsAreFrozen pins the two persistence widths. Bit i of a stored
// bitset is token i of the sorted vocabulary, and the v4 DDL CHECK is 2^45-1 /
// 2^28-1: a drift here would silently re-point every stored bit.
func TestVocabularyWidthsAreFrozen(t *testing.T) {
	if got := len(EvidenceTokens()); got != 45 {
		t.Fatalf("evidence vocabulary width = %d, want 45", got)
	}
	if got := len(UnknownTokens()); got != 28 {
		t.Fatalf("unknown vocabulary width = %d, want 28", got)
	}
	for name, tokens := range map[string][]string{
		"evidence": EvidenceTokens(), "unknown": UnknownTokens(),
	} {
		if !sort.StringsAreSorted(tokens) {
			t.Errorf("%s vocabulary is not sorted; the bitset order would shift", name)
		}
		seen := map[string]struct{}{}
		for _, token := range tokens {
			if token == "" {
				t.Errorf("%s vocabulary holds an empty token", name)
			}
			if _, duplicate := seen[token]; duplicate {
				t.Errorf("%s vocabulary holds %q twice", name, token)
			}
			seen[token] = struct{}{}
		}
	}
}

// TestExplanationTablesCoverTheClosedVocabularies pins full coverage in both
// directions: a token without an explanation would be silently dropped from the
// wire, and an explanation for a non-token would be an invented sentence.
func TestExplanationTablesCoverTheClosedVocabularies(t *testing.T) {
	cases := []struct {
		name         string
		tokens       []string
		explanations map[string]string
	}{
		{"evidence", EvidenceTokens(), EvidenceExplanations},
		{"unknown", UnknownTokens(), UnknownExplanations},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			tokenSet := map[string]struct{}{}
			for _, token := range testCase.tokens {
				tokenSet[token] = struct{}{}
			}
			if len(testCase.explanations) != len(tokenSet) {
				t.Errorf("explanation table has %d entries for a %d-token vocabulary",
					len(testCase.explanations), len(tokenSet))
			}
			for token := range tokenSet {
				text, ok := testCase.explanations[token]
				if !ok || text == "" {
					t.Errorf("token %q has no explanation", token)
				}
			}
			for token := range testCase.explanations {
				if _, ok := tokenSet[token]; !ok {
					t.Errorf("explanation for non-token %q", token)
				}
			}
		})
	}
}

// TestFrozenWordingGates pins the reviewer-frozen sentences the oracle's lane calls
// out: one successful probe is not the Internet, a destination class is broader
// than plain web, and a QUIC error is not a Hysteria2 attribution.
func TestFrozenWordingGates(t *testing.T) {
	generic := EvidenceExplanations["probe_generic_tcp_healthy"]
	if !strings.Contains(generic, "does not prove general Internet reachability") {
		t.Errorf("generic probe wording lost its limit: %q", generic)
	}
	if strings.Contains(generic, "proving") {
		t.Errorf("generic probe wording claims proof: %q", generic)
	}
	destination := EvidenceExplanations["journal_burst_destination"]
	if destination != "Destination-classed sing-box error records spiked above their baseline." {
		t.Errorf("destination burst wording drifted: %q", destination)
	}
	if strings.Contains(destination, "plain web") {
		t.Errorf("destination burst wording names plain web: %q", destination)
	}
	quic := EvidenceExplanations["journal_cls_quic_error"]
	if !strings.Contains(quic, "QUIC-class") || strings.Contains(quic, "Hysteria2") {
		t.Errorf("QUIC class wording names a protocol family: %q", quic)
	}
}

// TestMarkerLabelsCoverTheMarkerKinds pins the closed two-kind label map and the
// oracle's exact-type refusal: a non-string kind is not looked up, coerced or
// guessed.
func TestMarkerLabelsCoverTheMarkerKinds(t *testing.T) {
	if got := len(MarkerLabels); got != len(MarkerKinds) {
		t.Fatalf("marker labels = %d kinds, want %d", got, len(MarkerKinds))
	}
	for _, kind := range MarkerKinds {
		if label, ok := MarkerLabels[kind]; !ok || label == "" {
			t.Errorf("marker kind %q has no label", kind)
		}
	}
	if got := len(history.MarkerKinds); got != len(MarkerKinds) {
		t.Fatalf("history marker kinds = %d, presenter = %d", got, len(MarkerKinds))
	}
	for kind := range history.MarkerKinds {
		if _, ok := MarkerLabels[kind]; !ok {
			t.Errorf("history marker kind %q is not labelled", kind)
		}
	}
	cases := []struct {
		kind any
		want *string
	}{
		{"tt_live_studio_login_failed", ptr("TT Live Studio login failed")},
		{"operator_event", ptr("Operator-observed event")},
		{"free text", nil},
		{"", nil},
		{nil, nil},
		{int64(1), nil},
		{1.0, nil},
		{true, nil},
		{[]any{"operator_event"}, nil},
		{map[string]any{"kind": "operator_event"}, nil},
	}
	for _, testCase := range cases {
		got := MarkerLabel(testCase.kind)
		if testCase.want == nil {
			if got != nil {
				t.Errorf("MarkerLabel(%#v) = %q, want nil", testCase.kind, *got)
			}
			continue
		}
		if got == nil || *got != *testCase.want {
			t.Errorf("MarkerLabel(%#v) = %v, want %q", testCase.kind, got, *testCase.want)
		}
	}
}

// TestBitsDecodeIsPositional pins every single-token bitset and the full union: the
// mapping is bit i == sorted-token position i, in both directions.
func TestBitsDecodeIsPositional(t *testing.T) {
	evidence := EvidenceTokens()
	for position, token := range evidence {
		tokens, ok := BitsToEvidence(int64(1) << uint(position))
		if !ok || !reflect.DeepEqual(tokens, []string{token}) {
			t.Errorf("BitsToEvidence(1<<%d) = %v, %v; want [%s]", position, tokens, ok, token)
		}
	}
	unknown := UnknownTokens()
	for position, token := range unknown {
		tokens, ok := BitsToUnknown(int64(1) << uint(position))
		if !ok || !reflect.DeepEqual(tokens, []string{token}) {
			t.Errorf("BitsToUnknown(1<<%d) = %v, %v; want [%s]", position, tokens, ok, token)
		}
	}
	fullEvidence := int64(1)<<45 - 1
	if tokens, ok := BitsToEvidence(fullEvidence); !ok || !reflect.DeepEqual(tokens, evidence) {
		t.Errorf("full evidence union does not decode to the whole vocabulary")
	}
	fullUnknown := int64(1)<<28 - 1
	if tokens, ok := BitsToUnknown(fullUnknown); !ok || !reflect.DeepEqual(tokens, unknown) {
		t.Errorf("full unknown union does not decode to the whole vocabulary")
	}
	if tokens, ok := BitsToEvidence(int64(0)); !ok || tokens == nil || len(tokens) != 0 {
		t.Errorf("zero evidence bitset = %v, %v; want an empty list", tokens, ok)
	}
	if tokens, ok := BitsToUnknown(int64(0)); !ok || tokens == nil || len(tokens) != 0 {
		t.Errorf("zero unknown bitset = %v, %v; want an empty list", tokens, ok)
	}
	// The int spelling is the same integer; the store's int64 spelling is the
	// common one.
	if tokens, ok := BitsToEvidence(int(1)); !ok || !reflect.DeepEqual(tokens, []string{evidence[0]}) {
		t.Errorf("int spelling of bit 0 = %v, %v", tokens, ok)
	}
}

// TestBitsDecodeRefusesValuesOutsideTheFrozenWidth pins the refusal half: one bit
// past the width, a negative value, and every non-int (bool, float, string, null,
// list, object, json.Number) is refused rather than truncated or coerced.
func TestBitsDecodeRefusesValuesOutsideTheFrozenWidth(t *testing.T) {
	refused := []any{
		int64(1) << 45, // evidence: one past the frozen width
		int64(-1),
		true,
		false,
		1.0,
		"1",
		nil,
		[]any{int64(1)},
		map[string]any{"bits": int64(1)},
		json.Number("1"),
	}
	for _, value := range refused {
		if tokens, ok := BitsToEvidence(value); ok || tokens != nil {
			t.Errorf("BitsToEvidence(%#v) = %v, %v; want refusal", value, tokens, ok)
		}
	}
	for _, value := range []any{int64(1) << 28, int64(-1), true, 1.0, "1", nil, json.Number("1")} {
		if tokens, ok := BitsToUnknown(value); ok || tokens != nil {
			t.Errorf("BitsToUnknown(%#v) = %v, %v; want refusal", value, tokens, ok)
		}
	}
}

// TestEvidenceTextsRenderTheClosedShape pins the exact [{"token","text"}] object
// and the drop-never-paraphrase rule.
func TestEvidenceTextsRenderTheClosedShape(t *testing.T) {
	texts := EvidenceTexts([]string{"api_stale", "not_a_token", "egress_ip_changed"})
	if len(texts) != 2 {
		t.Fatalf("texts = %v, want the two known tokens only", texts)
	}
	if texts[0].Token != "api_stale" || texts[0].Text != EvidenceExplanations["api_stale"] {
		t.Errorf("first text = %+v", texts[0])
	}
	if texts[1].Token != "egress_ip_changed" ||
		texts[1].Text != EvidenceExplanations["egress_ip_changed"] {
		t.Errorf("second text = %+v", texts[1])
	}
	encoded := mustJSON(t, texts)
	decoded := jsonValue(t, encoded)
	want := []any{
		map[string]any{"token": "api_stale", "text": EvidenceExplanations["api_stale"]},
		map[string]any{"token": "egress_ip_changed", "text": EvidenceExplanations["egress_ip_changed"]},
	}
	if !reflect.DeepEqual(decoded, want) {
		t.Errorf("wire shape = %s", encoded)
	}
	if empty := EvidenceTexts(nil); empty == nil || len(empty) != 0 {
		t.Errorf("EvidenceTexts(nil) = %#v, want an empty non-nil list", empty)
	}
	if texts, ok := EvidenceTextsFromBits(int64(0)); !ok || texts == nil || len(texts) != 0 {
		t.Errorf("EvidenceTextsFromBits(0) = %v, %v", texts, ok)
	}
	if texts, ok := EvidenceTextsFromBits(int64(1) << 45); ok || texts != nil {
		t.Errorf("EvidenceTextsFromBits(one past width) = %v, %v; want refusal", texts, ok)
	}
	if texts, ok := UnknownTextsFromBits(int64(1) << 28); ok || texts != nil {
		t.Errorf("UnknownTextsFromBits(one past width) = %v, %v; want refusal", texts, ok)
	}
}

// TestCoreTextsCoverEveryToken renders the whole vocabulary through both text
// functions: the count pins that no token is silently dropped by a typo in the
// table (the differential test pins the strings themselves).
func TestCoreTextsCoverEveryToken(t *testing.T) {
	if got := len(EvidenceTexts(EvidenceTokens())); got != 45 {
		t.Errorf("evidence texts cover %d tokens, want 45", got)
	}
	if got := len(UnknownTexts(UnknownTokens())); got != 28 {
		t.Errorf("unknown texts cover %d tokens, want 28", got)
	}
}
