package incidentpresenter

// Differential tests against the REAL Python oracle.
//
// The static tests pin the port against the contract; this file pins it against
// monitor-v2 itself. Every bit pattern, every marker value and every summary case is
// replayed through web.incident_presenter, and every remote-plane case through
// web.incident_remote; the Go answers are compared value for value with the
// oracle's. The oracle scripts live in testdata/.
//
// The tests SKIP when no usable Python 3 interpreter is available (the repo has no
// Python dependency for the shipped Go service). Set UM_PYTHON to a specific
// interpreter to run them on a host without python3 on PATH; a curated interpreter
// that does not run is a failure, not a skip.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// -- oracle plumbing -----------------------------------------------------------

// oraclePython returns a usable CPython 3 interpreter or skips the test.
func oraclePython(t *testing.T) string {
	t.Helper()
	if explicit := os.Getenv("UM_PYTHON"); explicit != "" {
		if !python3Usable(explicit) {
			t.Fatalf("UM_PYTHON=%q is not a usable Python 3 interpreter", explicit)
		}
		return explicit
	}
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if python3Usable(path) {
			return path
		}
	}
	t.Skip("no usable python3 interpreter on PATH; differential oracle test skipped")
	return ""
}

// python3Usable reports whether path really runs CPython 3. Windows exposes
// non-installed App Execution Alias stubs on PATH; running one must not count.
func python3Usable(path string) bool {
	probe := exec.Command(path, "-c",
		"import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)")
	return probe.Run() == nil
}

// monitorV2Root locates the monitor-v2 checkout by walking up from the package
// directory. The differential test skips outside the repository.
func monitorV2Root(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	for depth := 0; depth < 8; depth++ {
		candidate := filepath.Join(directory, "monitor-v2")
		if _, err := os.Stat(filepath.Join(candidate, "web", "incident_presenter.py")); err == nil {
			return candidate
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			break
		}
		directory = parent
	}
	t.Skip("monitor-v2 checkout not found above the package directory; differential oracle test skipped")
	return ""
}

// runPythonOracle runs one testdata harness with request JSON on stdin and returns
// its stdout document.
func runPythonOracle(t *testing.T, script string, request any) any {
	t.Helper()
	python := oraclePython(t)
	root := monitorV2Root(t)
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal oracle request: %v", err)
	}
	command := exec.Command(python, filepath.Join("testdata", script))
	command.Env = append(os.Environ(),
		"UM_MONITOR_V2="+root,
		"PYTHONIOENCODING=utf-8",
	)
	command.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("run oracle %s: %v\n%s", script, err, stderr.String())
	}
	return normalizeJSON(t, stdout.Bytes())
}

// normalizeJSON decodes JSON into the generic value tree so both sides of a
// comparison use the same number model (float64).
func normalizeJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, raw)
	}
	return value
}

// normalizeValue marshals and re-decodes one Go value into the generic tree.
func normalizeValue(t *testing.T, value any) any {
	t.Helper()
	return normalizeJSON(t, mustJSON(t, value))
}

// compareOracleSections compares one section of a differential document and
// reports the first divergent case with both values.
func compareOracleSections(t *testing.T, name string, goValue, oracleValue any) {
	t.Helper()
	if reflect.DeepEqual(goValue, oracleValue) {
		return
	}
	goCases, goIsList := goValue.([]any)
	oracleCases, oracleIsList := oracleValue.([]any)
	if goIsList && oracleIsList {
		for index := 0; index < len(goCases) || index < len(oracleCases); index++ {
			if index >= len(goCases) || index >= len(oracleCases) ||
				!reflect.DeepEqual(goCases[index], oracleCases[index]) {
				t.Fatalf("%s case %d diverges:\n  go:     %s\n  oracle: %s", name, index,
					showJSON(goCases, index), showJSON(oracleCases, index))
			}
		}
	}
	t.Fatalf("%s diverges:\n  go:     %s\n  oracle: %s",
		name, showJSONValue(goValue), showJSONValue(oracleValue))
}

// showJSON renders one case (or "<missing>") for a failure message.
func showJSON(cases []any, index int) string {
	if index >= len(cases) {
		return "<missing>"
	}
	return showJSONValue(cases[index])
}

func showJSONValue(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("<unmarshalable: %v>", err)
	}
	return string(encoded)
}

// -- incident presenter oracle -------------------------------------------------

// summaryOracleCase is one input to the oracle's summarize.
type summaryOracleCase struct {
	Incident      any `json:"incident"`
	UnknownTokens any `json:"unknown_tokens"`
}

// presenterOracleRequest is the input document of testdata/oracle_presenter.py.
// The scalar grids are raw JSON so an int and a float stay exactly the literals
// Python's json.loads will classify them as (Go's number model would print 1.0 as
// 1 and silently turn the float case into an int case).
type presenterOracleRequest struct {
	EvidenceBits  []json.RawMessage   `json:"evidence_bits"`
	UnknownBits   []json.RawMessage   `json:"unknown_bits"`
	EvidenceTexts []any               `json:"evidence_texts"`
	UnknownTexts  []any               `json:"unknown_texts"`
	Markers       []json.RawMessage   `json:"markers"`
	Summaries     []summaryOracleCase `json:"summaries"`
}

// rawJSON is one exact JSON literal for the differential grid.
func rawJSON(text string) json.RawMessage { return json.RawMessage(text) }

// pythonCaseValue decodes one grid literal the way Python's json.loads types it:
// an integer literal is an int, a fractional literal is a float, and nested values
// keep that distinction.
func pythonCaseValue(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	decoded, ok := decodeRetainedSample(raw)
	if !ok {
		t.Fatalf("grid literal %q is not valid JSON", raw)
	}
	return pythonTyped(decoded)
}

func pythonTyped(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if isFractionalLiteral(typed.String()) {
			parsed, _ := typed.Float64()
			return parsed
		}
		parsed, _ := typed.Int64()
		return parsed
	case []any:
		for index := range typed {
			typed[index] = pythonTyped(typed[index])
		}
		return typed
	case map[string]any:
		for key := range typed {
			typed[key] = pythonTyped(typed[key])
		}
		return typed
	default:
		return value
	}
}

// presenterOracleCases is the generated differential grid: every single-bit
// pattern, the full unions and the width boundaries; text lists including foreign
// tokens; marker values of every JSON type; and summary rows covering all
// emittable categories, both numeric spellings, refusals and the 0/1/N counts.
func presenterOracleCases(t *testing.T) presenterOracleRequest {
	t.Helper()
	evidence := EvidenceTokens()
	unknown := UnknownTokens()

	evidenceBits := make([]json.RawMessage, 0, len(evidence)+12)
	for position := range evidence {
		evidenceBits = append(evidenceBits, rawJSON(fmt.Sprintf("%d", int64(1)<<uint(position))))
	}
	evidenceBits = append(evidenceBits,
		rawJSON("0"),
		rawJSON("1"),
		rawJSON("5"),
		rawJSON(fmt.Sprintf("%d", int64(1)<<45-1)), // full union
		rawJSON(fmt.Sprintf("%d", int64(1)<<45)),   // one bit past the frozen width
		rawJSON("-1"),
		rawJSON("true"),
		rawJSON("false"),
		rawJSON("1.0"),
		rawJSON(`"1"`),
		rawJSON("null"),
		rawJSON("[1]"),
		rawJSON(`{"bits":1}`),
	)
	unknownBits := make([]json.RawMessage, 0, len(unknown)+10)
	for position := range unknown {
		unknownBits = append(unknownBits, rawJSON(fmt.Sprintf("%d", int64(1)<<uint(position))))
	}
	unknownBits = append(unknownBits,
		rawJSON("0"),
		rawJSON(fmt.Sprintf("%d", int64(1)<<28-1)),
		rawJSON(fmt.Sprintf("%d", int64(1)<<28)),
		rawJSON("-1"),
		rawJSON("true"),
		rawJSON("1.0"),
		rawJSON(`"1"`),
		rawJSON("null"),
	)

	unknownTextCases := []any{
		nil,
		[]string{},
		unknown,
		[]string{"api_stale", "not_a_token", "egress_ip_changed"},
		[]string{"root_cause_not_established"},
		[]string{""},
		[]string{"api_stale", "api_stale"},
	}
	evidenceTextCases := append([]any{
		nil,
		[]string{},
		evidence,
	}, unknownTextCases[3:]...)

	summaryCases := make([]summaryOracleCase, 0, 32)
	summaryCases = append(summaryCases,
		summaryOracleCase{Incident: nil, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{}, UnknownTokens: nil},
		summaryOracleCase{Incident: []any{}, UnknownTokens: nil},
	)
	for _, category := range EmittableCategories {
		base := map[string]any{
			"category":           category,
			"first_signal_epoch": 1700000180.0,
			"last_signal_epoch":  1700000240.0,
		}
		summaryCases = append(summaryCases,
			summaryOracleCase{Incident: base, UnknownTokens: nil},
			summaryOracleCase{Incident: base, UnknownTokens: []string{"no_corroboration"}},
			summaryOracleCase{Incident: base, UnknownTokens: []string{
				"no_corroboration", "count_drop_only", "root_cause_not_established"}},
		)
	}
	summaryCases = append(summaryCases,
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": int64(100), "last_signal_epoch": int64(160),
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "vps_outbound", "first_signal_epoch": int64(100), "last_signal_epoch": 160.5,
		}, UnknownTokens: []string{"root_cause_not_established"}},
		summaryOracleCase{Incident: map[string]any{
			"category": "destination_specific", "first_signal_epoch": 1.0, "last_signal_epoch": 2.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "not_a_category", "first_signal_epoch": 1.0, "last_signal_epoch": 2.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": int64(1), "first_signal_epoch": 1.0, "last_signal_epoch": 2.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": 5.0, "last_signal_epoch": 1.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": -5.0, "last_signal_epoch": 5.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "last_signal_epoch": 5.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": "1", "last_signal_epoch": 5.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": true, "last_signal_epoch": 5.0,
		}, UnknownTokens: nil},
		summaryOracleCase{Incident: map[string]any{
			"category": "reality_tcp_path", "first_signal_epoch": 1.0, "last_signal_epoch": 2.0,
			"analysis_start_epoch": 0.0, "extra": "ignored",
		}, UnknownTokens: []string{"root_cause_not_established"}},
	)

	return presenterOracleRequest{
		EvidenceBits:  evidenceBits,
		UnknownBits:   unknownBits,
		EvidenceTexts: evidenceTextCases,
		UnknownTexts:  unknownTextCases,
		Markers: []json.RawMessage{
			rawJSON(`"tt_live_studio_login_failed"`),
			rawJSON(`"operator_event"`),
			rawJSON(`"free text"`),
			rawJSON(`""`),
			rawJSON("null"),
			rawJSON("1"),
			rawJSON("1.5"),
			rawJSON("true"),
			rawJSON(`["operator_event"]`),
			rawJSON(`{"kind":"operator_event"}`),
		},
		Summaries: summaryCases,
	}
}

// tokenListOf converts one generated text case back to the []string the Go
// functions take.
func tokenListOf(value any) []string {
	if value == nil {
		return nil
	}
	list, _ := value.([]string)
	return list
}

// TestPresenterMatchesPythonOracle replays the whole presenter grid through the
// real web.incident_presenter and compares every answer.
func TestPresenterMatchesPythonOracle(t *testing.T) {
	request := presenterOracleCases(t)
	oracleDocument, ok := runPythonOracle(t, "oracle_presenter.py", request).(map[string]any)
	if !ok {
		t.Fatal("oracle response is not a JSON object")
	}

	evidenceAnswers := make([]any, 0, len(request.EvidenceBits))
	for _, literal := range request.EvidenceBits {
		tokens, valid := BitsToEvidence(pythonCaseValue(t, literal))
		evidenceAnswers = append(evidenceAnswers, bitAnswer(tokens, valid))
	}
	unknownAnswers := make([]any, 0, len(request.UnknownBits))
	for _, literal := range request.UnknownBits {
		tokens, valid := BitsToUnknown(pythonCaseValue(t, literal))
		unknownAnswers = append(unknownAnswers, bitAnswer(tokens, valid))
	}
	evidenceTextAnswers := make([]any, 0, len(request.EvidenceTexts))
	for _, value := range request.EvidenceTexts {
		evidenceTextAnswers = append(evidenceTextAnswers, EvidenceTexts(tokenListOf(value)))
	}
	unknownTextAnswers := make([]any, 0, len(request.UnknownTexts))
	for _, value := range request.UnknownTexts {
		unknownTextAnswers = append(unknownTextAnswers, UnknownTexts(tokenListOf(value)))
	}
	markerAnswers := make([]any, 0, len(request.Markers))
	for _, literal := range request.Markers {
		if label := MarkerLabel(pythonCaseValue(t, literal)); label != nil {
			markerAnswers = append(markerAnswers, *label)
		} else {
			markerAnswers = append(markerAnswers, nil)
		}
	}
	summaryAnswers := make([]any, 0, len(request.Summaries))
	for _, testCase := range request.Summaries {
		var incident map[string]any
		if object, ok := testCase.Incident.(map[string]any); ok {
			incident = object
		}
		var tokens []string
		if list, ok := testCase.UnknownTokens.([]string); ok {
			tokens = list
		}
		if summary := Summarize(incident, tokens); summary != nil {
			summaryAnswers = append(summaryAnswers, summary)
		} else {
			summaryAnswers = append(summaryAnswers, nil)
		}
	}

	goDocument := normalizeValue(t, map[string]any{
		"vocab": map[string]any{
			"evidence": EvidenceTokens(),
			"unknown":  UnknownTokens(),
			"markers":  MarkerKinds,
		},
		"evidence":       evidenceAnswers,
		"unknown":        unknownAnswers,
		"evidence_texts": evidenceTextAnswers,
		"unknown_texts":  unknownTextAnswers,
		"markers":        markerAnswers,
		"summaries":      summaryAnswers,
	})

	goObject, ok := goDocument.(map[string]any)
	if !ok {
		t.Fatal("Go document is not an object")
	}
	for _, section := range []string{
		"vocab", "evidence", "unknown", "evidence_texts", "unknown_texts",
		"markers", "summaries",
	} {
		compareOracleSections(t, section, goObject[section], oracleDocument[section])
	}
	t.Logf("compared %d evidence bitsets, %d unknown bitsets, %d evidence text lists, "+
		"%d unknown text lists, %d marker values, %d summary rows against CPython",
		len(request.EvidenceBits), len(request.UnknownBits), len(request.EvidenceTexts),
		len(request.UnknownTexts), len(request.Markers), len(request.Summaries))
}

// bitAnswer is the oracle harness's answer shape for one bitset value.
func bitAnswer(tokens []string, valid bool) map[string]any {
	if !valid {
		return map[string]any{"valid": false, "tokens": nil}
	}
	return map[string]any{"valid": true, "tokens": tokens}
}

// -- incident remote oracle ----------------------------------------------------

// remoteOracleCase is one fake-plane case of testdata/oracle_remote.py.
type remoteOracleCase struct {
	IncidentID int64              `json:"incident_id"`
	Start      float64            `json:"start"`
	End        float64            `json:"end"`
	Now        float64            `json:"now"`
	Plane      *remoteOraclePlane `json:"plane"`
}

type remoteOraclePlane struct {
	FenceError bool               `json:"fence_error"`
	Status     remoteOracleStatus `json:"status"`
	ReadError  string             `json:"read_error,omitempty"`
	Rows       []remoteOracleRow  `json:"rows"`
}

type remoteOracleStatus struct {
	Status  string                       `json:"status"`
	Subcode *string                      `json:"subcode"`
	Probes  map[string]remoteOracleProbe `json:"probes"`
	Store   *remoteOracleStore           `json:"store"`
}

type remoteOracleProbe struct {
	Status          string   `json:"status"`
	Subcode         *string  `json:"subcode"`
	LastSampleEpoch *float64 `json:"last_sample_epoch"`
	SiteLabel       *string  `json:"site_label"`
	PathLabel       *string  `json:"path_label"`
}

type remoteOracleStore struct {
	RetainedSinceEpoch *float64 `json:"retained_since_epoch"`
	BudgetPruned       bool     `json:"budget_pruned"`
}

type remoteOracleRow struct {
	Sample         json.RawMessage `json:"sample"`
	MappingRetired bool            `json:"mapping_retired"`
	SiteLabel      *string         `json:"site_label"`
	PathLabel      *string         `json:"path_label"`
}

// remoteOracleRequest is the input document of testdata/oracle_remote.py.
type remoteOracleRequest struct {
	Cases []remoteOracleCase `json:"cases"`
}

// rowOf builds one fake-plane row from an admissible sample.
func rowOf(t *testing.T, sample map[string]any, retired bool, siteLabel, pathLabel *string) remoteOracleRow {
	t.Helper()
	return remoteOracleRow{
		Sample:         mustJSON(t, sample),
		MappingRetired: retired,
		SiteLabel:      siteLabel,
		PathLabel:      pathLabel,
	}
}

// remoteOracleCases is the generated differential grid: absent plane, happy plane,
// both closed degradation statuses, both fence/read failure classes, retention and
// capture-time intersection, the truncation witness and the malformed-sample gate.
func remoteOracleCases(t *testing.T) remoteOracleRequest {
	t.Helper()
	now := fixedNow
	freshStatus := func() remoteOracleStatus {
		return remoteOracleStatus{
			Status: "fresh",
			Probes: map[string]remoteOracleProbe{
				"device-b": {
					Status: "fresh", LastSampleEpoch: ptr(now - 30),
					SiteLabel: ptr("office"), PathLabel: ptr("device-b-path"),
				},
				"device-a": {
					Status: "source_unavailable", Subcode: ptr("probe_not_reporting"),
					SiteLabel: ptr("office"), PathLabel: ptr("device-a-path"),
				},
			},
			Store: &remoteOracleStore{RetainedSinceEpoch: ptr(now - 1000)},
		}
	}
	withStore := func(store *remoteOracleStore) remoteOracleStatus {
		status := freshStatus()
		status.Store = store
		return status
	}

	cases := []remoteOracleCase{
		// Absent plane: the not_configured document.
		{IncidentID: 1, Start: fixedStart, End: fixedEnd, Now: now},
		// Happy plane with one labeled row.
		{
			IncidentID: 2, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(now-20)), false, ptr("office"), ptr("device-a-path")),
					rowOf(t, baseSample(2, "device-b", int64(now-10)), false, ptr("office"), ptr("device-b-path")),
				},
			},
		},
		// Retired mapping: labels stay null.
		{
			IncidentID: 3, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(now-20)), true, nil, nil),
				},
			},
		},
		// Raw retained facts: a failed slot and a failed active test.
		{
			IncidentID: 4, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{rowOf(t, func() map[string]any {
					sample := baseSample(1, "device-a", int64(now-20))
					sample["dns"] = map[string]any{
						"status": "failed", "latency_ms": nil, "error_code": "timeout",
					}
					return sample
				}(), false, ptr("office"), ptr("device-a-path"))},
			},
		},
		// Budget pruning is explicit.
		{
			IncidentID: 5, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: withStore(&remoteOracleStore{
					RetainedSinceEpoch: ptr(now - 1000), BudgetPruned: true,
				}),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(now-20)), false, nil, nil),
				},
			},
		},
		// Degraded status subcodes answer now, without a read.
		{
			IncidentID: 6, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{Status: remoteOracleStatus{
				Status: "degraded", Subcode: ptr(SubcodeRemoteStoreUnavailable),
			}},
		},
		{
			IncidentID: 7, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{Status: remoteOracleStatus{
				Status: "degraded", Subcode: ptr(SubcodeRemoteConfigInvalid),
			}},
		},
		// Fence failure: configuration unavailable, no status read.
		{
			IncidentID: 8, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{FenceError: true, Status: freshStatus()},
		},
		// Store and registry failures inside the read.
		{
			IncidentID: 9, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{Status: freshStatus(), ReadError: "store"},
		},
		{
			IncidentID: 10, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{Status: freshStatus(), ReadError: "registry"},
		},
		// The incident window is longer than the retention horizon: the read starts
		// at the cutoff.
		{
			IncidentID: 11, Start: 0, End: MaxAgeSeconds + 900, Now: MaxAgeSeconds + 500,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(MaxAgeSeconds+400)), false, nil, nil),
				},
			},
		},
		// Capture time caps the read end.
		{
			IncidentID: 12, Start: fixedStart, End: fixedEnd, Now: fixedStart + 100,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(fixedStart+10)), false, nil, nil),
				},
			},
		},
		// Entire window aged out: nothing to read.
		{
			IncidentID: 13, Start: 0, End: 100, Now: MaxAgeSeconds + 1000,
			Plane: &remoteOraclePlane{Status: freshStatus()},
		},
		// Truncation witness: 256 rows returned, 255 presented.
		{
			IncidentID: 14, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows:   truncationRows(t, now, RemoteReadLimit),
			},
		},
		// Exactly the limit: no truncation claim.
		{
			IncidentID: 15, Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows:   truncationRows(t, now, RemoteRowLimit),
			},
		},
	}
	// An unusual but admissible sample: every failure fact kept as a fact (failed
	// slots with no latency, null egress IP, empty active list) and the float
	// spellings the schema also accepts.
	unusual := baseSample(3, "device-a", int64(now-5))
	unusual["v"] = json.Number("1.0")
	unusual["sample_epoch"] = json.Number("1700000499.5")
	unusual["dns"] = map[string]any{
		"status": "failed", "latency_ms": nil, "error_code": "timeout",
	}
	unusual["egress"] = map[string]any{
		"status": "failed", "latency_ms": nil, "error_code": "timeout",
		"ip": nil, "change": "unknown",
	}
	unusual["active"] = []any{}
	unusual["flags"] = map[string]any{"truncated": false, "source_unavailable": []any{"egress"}}
	cases = append(cases, remoteOracleCase{
		IncidentID: 16, Start: fixedStart, End: fixedEnd, Now: now,
		Plane: &remoteOraclePlane{
			Status: freshStatus(),
			Rows:   []remoteOracleRow{rowOf(t, unusual, false, ptr("office"), ptr("device-a-path"))},
		},
	})
	// Malformed retained samples: one valid row followed by one broken row must
	// close the whole read. The mutations cover the rule families of the admission
	// schema so the presentation gate's validity is compared, not just its output.
	mutations := []struct {
		name   string
		mutate func(sample map[string]any)
	}{
		{"nested extra field", func(sample map[string]any) {
			sample["dns"].(map[string]any)["private"] = "must-not-leak"
		}},
		{"unhashable active role", func(sample map[string]any) {
			sample["active"].([]any)[0].(map[string]any)["role"] = []any{}
		}},
		{"unknown slot enum", func(sample map[string]any) {
			sample["dns"].(map[string]any)["status"] = "maybe"
		}},
		{"float seq", func(sample map[string]any) { sample["seq"] = json.Number("1.0") }},
		{"bool body version", func(sample map[string]any) { sample["v"] = true }},
		{"failed egress with an ip", func(sample map[string]any) {
			egress := sample["egress"].(map[string]any)
			egress["status"], egress["error_code"], egress["latency_ms"] = "failed", "timeout", nil
		}},
		{"unknown flags source", func(sample map[string]any) {
			sample["flags"] = map[string]any{"truncated": false, "source_unavailable": []any{"gps"}}
		}},
		{"empty active test id", func(sample map[string]any) {
			sample["active"].([]any)[0].(map[string]any)["test_id"] = ""
		}},
		{"too many active entries", func(sample map[string]any) {
			entry := sample["active"].([]any)[0].(map[string]any)
			entries := make([]any, 0, maxActiveEntries+1)
			for index := 0; index <= maxActiveEntries; index++ {
				copied := make(map[string]any, len(entry))
				for key, value := range entry {
					copied[key] = value
				}
				entries = append(entries, copied)
			}
			sample["active"] = entries
		}},
		{"ok slot without latency", func(sample map[string]any) {
			sample["dns"].(map[string]any)["latency_ms"] = nil
		}},
		{"egress ip grammar", func(sample map[string]any) {
			sample["egress"].(map[string]any)["ip"] = "not an address"
		}},
	}
	for index, mutation := range mutations {
		broken := baseSample(2, "device-a", int64(now-10))
		mutation.mutate(broken)
		cases = append(cases, remoteOracleCase{
			IncidentID: int64(20 + index), Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(now-20)), false, ptr("office"), ptr("device-a-path")),
					rowOf(t, broken, false, ptr("office"), ptr("device-a-path")),
				},
			},
		})
	}
	// Retained bodies that are not even a sample object.
	for index, raw := range [][]byte{[]byte(`{}`), []byte(`[]`), []byte(`"sample"`), []byte(`null`)} {
		cases = append(cases, remoteOracleCase{
			IncidentID: int64(40 + index), Start: fixedStart, End: fixedEnd, Now: now,
			Plane: &remoteOraclePlane{
				Status: freshStatus(),
				Rows: []remoteOracleRow{
					rowOf(t, baseSample(1, "device-a", int64(now-20)), false, ptr("office"), ptr("device-a-path")),
					{Sample: raw, MappingRetired: false, SiteLabel: ptr("office")},
				},
			},
		})
	}
	// Invalid windows: each must be refused exactly like the oracle's ValueError.
	cases = append(cases,
		remoteOracleCase{IncidentID: 30, Start: -1, End: fixedEnd, Now: now},
		remoteOracleCase{IncidentID: 31, Start: fixedEnd, End: fixedStart, Now: now},
		remoteOracleCase{IncidentID: 32, Start: fixedStart, End: fixedEnd, Now: -1},
	)
	return remoteOracleRequest{Cases: cases}
}

// truncationRows builds count admissible samples around now, in stable order.
func truncationRows(t *testing.T, now float64, count int) []remoteOracleRow {
	t.Helper()
	rows := make([]remoteOracleRow, 0, count)
	for index := 0; index < count; index++ {
		rows = append(rows, rowOf(t,
			baseSample(int64(index+1), "device-a", int64(now)-int64(count)+int64(index)),
			false, nil, nil))
	}
	return rows
}

// goPlaneFor builds the recording fake plane for one oracle case, or nil.
func goPlaneFor(t *testing.T, spec *remoteOraclePlane) RemotePlane {
	t.Helper()
	if spec == nil {
		return nil
	}
	plane := &fakePlane{
		entries: make([]RemoteSampleEntry, 0, len(spec.Rows)),
		status: RemoteStatus{
			Status:  spec.Status.Status,
			Subcode: spec.Status.Subcode,
			Probes:  make(map[string]RemoteProbeStatus, len(spec.Status.Probes)),
			Store:   nil,
		},
	}
	if spec.FenceError {
		plane.liveErr = errors.New("private credential path")
	}
	switch spec.ReadError {
	case "registry":
		plane.readErr = fmt.Errorf("%w: private key path", ErrRegistry)
	case "store":
		plane.readErr = fmt.Errorf("%w: private disk path", ErrStore)
	}
	if spec.Status.Store != nil {
		plane.status.Store = &RemoteStoreStatus{
			RetainedSinceEpoch: spec.Status.Store.RetainedSinceEpoch,
			BudgetPruned:       spec.Status.Store.BudgetPruned,
		}
	}
	for probeID, probe := range spec.Status.Probes {
		plane.status.Probes[probeID] = RemoteProbeStatus{
			Status:          probe.Status,
			Subcode:         probe.Subcode,
			LastSampleEpoch: probe.LastSampleEpoch,
			SiteLabel:       probe.SiteLabel,
			PathLabel:       probe.PathLabel,
		}
	}
	for _, row := range spec.Rows {
		plane.entries = append(plane.entries, RemoteSampleEntry{
			SampleJSON:     row.Sample,
			MappingRetired: row.MappingRetired,
			SiteLabel:      row.SiteLabel,
			PathLabel:      row.PathLabel,
		})
	}
	return plane
}

// TestRemoteMatchesPythonOracle replays every fake-plane case through the real
// web.incident_remote and compares the response document, the bounded read windows
// and the call counts.
func TestRemoteMatchesPythonOracle(t *testing.T) {
	request := remoteOracleCases(t)
	oracleDocument, ok := runPythonOracle(t, "oracle_remote.py", request).(map[string]any)
	if !ok {
		t.Fatal("oracle response is not a JSON object")
	}
	oracleResults, ok := oracleDocument["results"].([]any)
	if !ok {
		t.Fatalf("oracle results = %v", oracleDocument["results"])
	}
	if len(oracleResults) != len(request.Cases) {
		t.Fatalf("oracle returned %d results for %d cases", len(oracleResults), len(request.Cases))
	}

	goResults := make([]any, 0, len(request.Cases))
	for _, testCase := range request.Cases {
		plane := goPlaneFor(t, testCase.Plane)
		response, err := IncidentRemote(plane, testCase.IncidentID, testCase.Start, testCase.End, testCase.Now)
		if err != nil {
			if !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("case %d: unexpected error: %v", testCase.IncidentID, err)
			}
			goResults = append(goResults, map[string]any{"error": "invalid incident window"})
			continue
		}
		reads := make([]any, 0, len(planeReadCalls(plane)))
		for _, call := range planeReadCalls(plane) {
			reads = append(reads, map[string]any{
				"start": call.Start,
				"end":   call.End,
				"limit": call.Limit,
			})
		}
		goResults = append(goResults, map[string]any{
			"response":     response,
			"reads":        reads,
			"status_calls": planeStatusCalls(plane),
		})
	}
	compareOracleSections(t, "remote", normalizeValue(t, goResults), oracleResults)
	readCallsCompared := 0
	for _, result := range goResults {
		if entry, ok := result.(map[string]any); ok {
			if reads, ok := entry["reads"].([]any); ok {
				readCallsCompared += len(reads)
			}
		}
	}
	t.Logf("compared %d fake-plane cases and %d bounded read calls against CPython",
		len(request.Cases), readCallsCompared)
}

// planeReadCalls / planeStatusCalls read the recorder without assuming the
// concrete type at each call site.
func planeReadCalls(plane RemotePlane) []readCall {
	if fake, ok := plane.(*fakePlane); ok {
		return fake.readCalls()
	}
	return nil
}

func planeStatusCalls(plane RemotePlane) int {
	if fake, ok := plane.(*fakePlane); ok {
		return fake.statusCount()
	}
	return 0
}
