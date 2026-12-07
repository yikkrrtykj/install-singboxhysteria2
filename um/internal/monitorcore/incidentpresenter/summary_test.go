package incidentpresenter

// The summary tests pin the L1 contract the oracle lane freezes: exactly ten keys,
// the SIGNAL window (never the analysis window), the only interpolation being the
// unknown-token count, no action for insufficient_evidence, and a refusal -- never
// an invented verdict -- for an unknown category or an unusable window.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// sampleIncident is one persisted row view; the analysis window deliberately
// differs from the signal window so the tests can tell them apart.
func sampleIncident(category string) map[string]any {
	return map[string]any{
		"incident_id":               int64(7),
		"category":                  category,
		"analysis_start_epoch":      1700000000.0,
		"first_signal_epoch":        1700000180.0,
		"last_signal_epoch":         1700000240.0,
		"last_classified_end_epoch": 1700000300.0,
	}
}

// TestSummaryHasExactlyTheTenKeys pins the closed document shape for every
// emittable category.
func TestSummaryHasExactlyTheTenKeys(t *testing.T) {
	for _, category := range EmittableCategories {
		summary := Summarize(sampleIncident(category), nil)
		if summary == nil {
			t.Errorf("category %q does not summarize", category)
			continue
		}
		document := asJSONObject(t, mustJSON(t, summary))
		if len(document) != len(SummaryKeys) {
			t.Errorf("category %q summary has %d keys, want %d", category, len(document), len(SummaryKeys))
		}
		for _, key := range SummaryKeys {
			if _, ok := document[key]; !ok {
				t.Errorf("category %q summary is missing %q", category, key)
			}
		}
		if len(document) != 10 {
			t.Errorf("category %q summary has %d keys, want exactly 10", category, len(document))
		}
	}
}

// TestSummaryWindowIsTheSignalWindow pins that the presented window is
// first_signal -> last_signal, with the analysis window never substituted for it.
func TestSummaryWindowIsTheSignalWindow(t *testing.T) {
	summary := Summarize(sampleIncident("reality_tcp_path"), nil)
	if summary == nil {
		t.Fatal("summary refused")
	}
	want := SummaryWindow{StartEpoch: 1700000180.0, EndEpoch: 1700000240.0, DurationSeconds: 60.0}
	if summary.Window != want {
		t.Fatalf("window = %+v, want %+v", summary.Window, want)
	}
	if summary.Window.StartEpoch == 1700000000.0 || summary.Window.EndEpoch == 1700000300.0 {
		t.Fatal("the analysis window leaked into the summary")
	}
	document := asJSONObject(t, mustJSON(t, summary))
	window, ok := document["window"].(map[string]any)
	if !ok || len(window) != 3 {
		t.Fatalf("wire window = %v", document["window"])
	}
	for _, key := range []string{"start_epoch", "end_epoch", "duration_seconds"} {
		if _, ok := window[key]; !ok {
			t.Errorf("wire window is missing %q", key)
		}
	}
}

// TestSummaryAcceptsPythonNumericTypes pins that an int and a float epoch are both
// accepted (the oracle's `type(x) in (int, float)`), and that a non-number is
// refused rather than coerced.
func TestSummaryAcceptsPythonNumericTypes(t *testing.T) {
	base := map[string]any{
		"category":           "vps_outbound",
		"first_signal_epoch": int64(100),
		"last_signal_epoch":  int64(160),
	}
	summary := Summarize(base, nil)
	if summary == nil || summary.Window != (SummaryWindow{100, 160, 60}) {
		t.Fatalf("integer epochs were refused or misread: %+v", summary)
	}
	base["first_signal_epoch"] = json.Number("100")
	base["last_signal_epoch"] = json.Number("160")
	if summary := Summarize(base, nil); summary == nil || summary.Window.DurationSeconds != 60 {
		t.Fatalf("JSON number epochs were refused: %+v", summary)
	}
	for _, value := range []any{true, "100", nil, []any{100}, map[string]any{"epoch": 100}} {
		refused := map[string]any{
			"category":           "vps_outbound",
			"first_signal_epoch": value,
			"last_signal_epoch":  160.0,
		}
		if summary := Summarize(refused, nil); summary != nil {
			t.Errorf("non-number epoch %#v produced a summary", value)
		}
	}
}

// TestSummaryRefusesUnusableRows pins the refusal half: no incident, no category,
// an unknown/unemittable category, a non-string category, and inverted epochs all
// answer nil. The oracle refuses rather than inventing a fault domain.
func TestSummaryRefusesUnusableRows(t *testing.T) {
	cases := []struct {
		name     string
		incident map[string]any
	}{
		{"nil incident", nil},
		{"empty incident", map[string]any{}},
		{"missing category", map[string]any{"first_signal_epoch": 1.0, "last_signal_epoch": 2.0}},
		{"destination_specific", map[string]any{
			"category": "destination_specific", "first_signal_epoch": 1.0, "last_signal_epoch": 2.0}},
		{"unknown category", map[string]any{
			"category": "made_up", "first_signal_epoch": 1.0, "last_signal_epoch": 2.0}},
		{"non-string category", map[string]any{
			"category": int64(1), "first_signal_epoch": 1.0, "last_signal_epoch": 2.0}},
		{"missing epochs", map[string]any{"category": "reality_tcp_path"}},
		{"missing last", map[string]any{"category": "reality_tcp_path", "first_signal_epoch": 1.0}},
		{"inverted epochs", map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": 5.0, "last_signal_epoch": 1.0}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if summary := Summarize(testCase.incident, nil); summary != nil {
				t.Errorf("summary = %+v, want nil", summary)
			}
		})
	}
}

// TestSummaryUncertaintyIsTheOnlyInterpolation pins the 0/1/N forms and that the
// count is the unknown-token tuple length (duplicates count, like the oracle's
// len(tuple(...))).
func TestSummaryUncertaintyIsTheOnlyInterpolation(t *testing.T) {
	cases := []struct {
		name   string
		tokens []string
		want   string
	}{
		{"none", nil, "No open questions were recorded for this verdict."},
		{"one", []string{"no_corroboration"},
			"The evidence records 1 open question; see the reasons below."},
		{"two", []string{"no_corroboration", "count_drop_only"},
			"The evidence records 2 open questions; see the reasons below."},
		{"duplicates count", []string{"root_cause_not_established", "root_cause_not_established"},
			"The evidence records 2 open questions; see the reasons below."},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			summary := Summarize(sampleIncident("reality_tcp_path"), testCase.tokens)
			if summary == nil || summary.Uncertainty != testCase.want {
				t.Fatalf("uncertainty = %q, want %q", summaryText(summary), testCase.want)
			}
		})
	}
}

func summaryText(summary *Summary) string {
	if summary == nil {
		return "<nil>"
	}
	return summary.Uncertainty
}

// TestInsufficientEvidenceCarriesNoAction pins the one category with no action: an
// insufficient verdict must not recommend doing anything.
func TestInsufficientEvidenceCarriesNoAction(t *testing.T) {
	summary := Summarize(sampleIncident("insufficient_evidence"), nil)
	if summary == nil {
		t.Fatal("insufficient_evidence does not summarize")
	}
	if summary.RecommendedAction != nil {
		t.Fatalf("insufficient_evidence recommends %q", *summary.RecommendedAction)
	}
	document := asJSONObject(t, mustJSON(t, summary))
	value, present := document["recommended_action"]
	if !present || value != nil {
		t.Fatalf("wire recommended_action = %v, want an explicit null", value)
	}
	for _, category := range EmittableCategories {
		if category == "insufficient_evidence" {
			continue
		}
		other := Summarize(sampleIncident(category), nil)
		if other == nil || other.RecommendedAction == nil || *other.RecommendedAction == "" {
			t.Errorf("category %q has no recommended action", category)
		}
	}
}

// TestSummaryCarriesTheFrozenWording pins the reviewer-frozen sentences and the
// cannot-claim limitations.
func TestSummaryCarriesTheFrozenWording(t *testing.T) {
	summary := Summarize(sampleIncident("reality_tcp_path"), []string{"root_cause_not_established"})
	if summary == nil {
		t.Fatal("summary refused")
	}
	action := ""
	if summary.RecommendedAction != nil {
		action = *summary.RecommendedAction
	}
	if !strings.Contains(action, "If Hysteria2 is independently confirmed healthy") {
		t.Errorf("reality action is not conditional: %q", action)
	}
	if !strings.Contains(summary.ProtocolState, "does not prove Hysteria2 was healthy") {
		t.Errorf("reality protocol state claims too much: %q", summary.ProtocolState)
	}
	encoded := string(mustJSON(t, summary))
	if strings.Contains(strings.ToLower(encoded), "server down") {
		t.Errorf("summary names a server down: %s", encoded)
	}
	if !strings.Contains(summary.Limitations, "root cause is not established") {
		t.Errorf("limitations lost the root-cause sentence: %q", summary.Limitations)
	}
	if !strings.Contains(summary.Limitations, "ISP ownership or path identity") {
		t.Errorf("limitations lost the ISP sentence: %q", summary.Limitations)
	}
	if !strings.Contains(summary.Limitations, "cannot authoritatively determine which logical clients were affected") {
		t.Errorf("limitations lost the client sentence: %q", summary.Limitations)
	}
	if strings.Contains(summary.Limitations, "client identity") {
		t.Errorf("limitations drifted from the frozen sentence: %q", summary.Limitations)
	}
	if summary.Limitations != Limitations {
		t.Errorf("summary limitations differ from the package constant")
	}
}

// TestCategoryLabelsCoverTheEmittableCategories pins the label map to the closed
// category vocabulary.
func TestCategoryLabelsCoverTheEmittableCategories(t *testing.T) {
	if len(CategoryLabels) != len(EmittableCategories) {
		t.Fatalf("category labels = %d, categories = %d", len(CategoryLabels), len(EmittableCategories))
	}
	for _, category := range EmittableCategories {
		label, ok := CategoryLabels[category]
		if !ok || label == "" {
			t.Errorf("category %q has no label", category)
		}
		if _, ok := summaryTable[category]; !ok {
			t.Errorf("category %q has no summary template", category)
		}
	}
	if _, ok := summaryTable["destination_specific"]; ok {
		t.Error("destination_specific must have no summary template")
	}
}

// TestSummaryKeysMatchTheWireDocument pins SUMMARY_KEYS order and content.
func TestSummaryKeysMatchTheWireDocument(t *testing.T) {
	if !reflect.DeepEqual(SummaryKeys, []string{
		"headline", "window", "impact", "protocol_state", "server_state",
		"affected_scope", "assessment", "recommended_action", "uncertainty",
		"limitations"}) {
		t.Fatalf("SummaryKeys drifted: %v", SummaryKeys)
	}
}
