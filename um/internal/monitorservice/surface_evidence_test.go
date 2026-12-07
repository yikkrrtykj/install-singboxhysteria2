package monitorservice

// The subject-bound evidence read.
//
// The window is SERVER-derived, so the tests assert the WINDOW as well as the payload:
// a handler that accepted caller-chosen start/end would return a shape the oracle
// cannot produce, and one that ignored the subject would answer for the wrong window.

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

// dedicatedHistory installs a fixed-clock store on the fixture and restores the
// original before the fixture stops (components.Stop closes whatever the field points
// at).
func dedicatedHistory(t *testing.T, f *surfaceFixture, now float64) *history.Store {
	t.Helper()
	original := f.components.History
	store, err := history.Open(history.Options{Dir: t.TempDir(),
		RunID: strings.Repeat("c", 32), Clock: func() float64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	f.components.History = store
	t.Cleanup(func() {
		f.components.History = original
		store.Close()
	})
	return store
}

// seedIncidentAndMarker creates one closed incident and one marker.
func seedIncidentAndMarker(t *testing.T, store *history.Store, now float64) (int64, int64) {
	t.Helper()
	if !store.IncidentActivate(now - 1000) {
		t.Fatal("activate refused")
	}
	tail := history.IncidentTail{Category: "vps_outbound",
		LastSignal: now - 30, ClassifiedEnd: now - 20, Buckets: 2}
	incidentID, ok := store.IncidentOpenWindow(now-100, now-90, tail)
	if !ok {
		t.Fatal("open refused")
	}
	if !store.IncidentCloseWindow(incidentID, tail, history.ClosureCleanBuckets) {
		t.Fatalf("close refused: %+v", store.IncidentStatus())
	}
	epoch := now - 80
	outcome, row := store.RecordMarker("operator_event", &epoch)
	if outcome != history.OutcomeRecorded {
		t.Fatalf("marker = %v", outcome)
	}
	return incidentID, row.MarkerID
}

// evidenceOf runs one evidence read.
func evidenceOf(t *testing.T, f *surfaceFixture, query string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	recorder := f.do(t, f.authed("/api/v1/evidence"+query))
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v (%s)", err, recorder.Body.String())
	}
	return recorder, payload
}

// TestEvidenceDerivesTheIncidentWindow pins the incident subject: the window is the
// row's own analysis span, not anything the caller sent.
func TestEvidenceDerivesTheIncidentWindow(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	store := dedicatedHistory(t, f, now)
	incidentID, _ := seedIncidentAndMarker(t, store, now)

	recorder, payload := evidenceOf(t, f, "?section=samples&incident_id="+
		strconv.FormatInt(incidentID, 10))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	subject, _ := payload["subject"].(map[string]any)
	if subject["type"] != "incident" || subject["id"] != float64(incidentID) {
		t.Fatalf("subject = %v", subject)
	}
	window, _ := payload["window"].(map[string]any)
	if window["start_epoch"] != now-100 || window["end_epoch"] != now-20 {
		t.Fatalf("window = %v, want the incident analysis span", window)
	}
	if payload["section"] != "samples" {
		t.Fatalf("section = %v", payload["section"])
	}
	if _, present := payload["retention_cutoff_epoch"]; !present {
		t.Fatal("retention_cutoff_epoch is missing")
	}
}

// TestEvidenceDerivesTheMarkerSpan pins the marker subject: +/-900 s around the marker,
// clamped at zero, and rows inside it.
func TestEvidenceDerivesTheMarkerSpan(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	store := dedicatedHistory(t, f, now)
	_, markerID := seedIncidentAndMarker(t, store, now)
	latency := int64(10)
	egress := int64(9)
	ip := "1.1.1.1"
	result := probe.Result{V: 1, Epoch: now - 1, CycleID: strings.Repeat("d", 32),
		Slots: map[string]probe.Slot{
			"dns":    {Status: "ok", LatencyMS: &latency, ErrorCode: "NONE"},
			"https":  {Status: "ok", LatencyMS: &latency, ErrorCode: "NONE"},
			"udp":    {Status: "ok", LatencyMS: &latency, ErrorCode: "NONE"},
			"egress": {Status: "ok", LatencyMS: &egress, ErrorCode: "NONE", IP: &ip},
		}}
	// No previous probe row exists on this dedicated store, so the baseline is
	// unknown and the change token must say exactly that.
	if !store.RecordProbeResult(result, "unknown") {
		t.Fatalf("probe refused: %s", store.ProbeStatus().LastErrorCode)
	}

	recorder, payload := evidenceOf(t, f, "?section=probe_rows&marker_id="+
		strconv.FormatInt(markerID, 10))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	window, _ := payload["window"].(map[string]any)
	if window["start_epoch"] != now-980 || window["end_epoch"] != now+820 {
		t.Fatalf("window = %v, want the marker context span", window)
	}
	rows, _ := payload["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want the probe row inside the span", len(rows))
	}
	subject, _ := payload["subject"].(map[string]any)
	if subject["type"] != "marker" {
		t.Fatalf("subject = %v", subject)
	}
}

// TestEvidenceRefusesAmbiguousOrMalformedSubjects pins the closed 400s.
func TestEvidenceRefusesAmbiguousOrMalformedSubjects(t *testing.T) {
	f := newAuthFixture(t)
	cases := []struct {
		query string
		want  string
	}{
		{"?section=samples", "invalid_subject"},
		{"?section=samples&incident_id=1&marker_id=1", "invalid_subject"},
		{"?section=samples&incident_id=0", "invalid_subject"},
		{"?section=samples&incident_id=007", "invalid_subject"},
		{"?section=samples&marker_id=abc", "invalid_subject"},
		{"?section=unknown&incident_id=1", "invalid_section"},
		{"?incident_id=1", "invalid_section"},
		{"?section=samples&start=0&end=1", "invalid_subject"},
	}
	for _, test := range cases {
		recorder, payload := evidenceOf(t, f, test.query)
		if recorder.Code != 400 {
			t.Fatalf("%q status = %d", test.query, recorder.Code)
		}
		if payload["error"] != test.want {
			t.Fatalf("%q error = %v, want %q", test.query, payload["error"], test.want)
		}
	}
}

// TestEvidenceMissingSubjectsPinTheTwo404s pins the closed not-found tokens.
func TestEvidenceMissingSubjectsPinTheTwo404s(t *testing.T) {
	f := newAuthFixture(t)
	recorder, payload := evidenceOf(t, f, "?section=samples&incident_id=999999")
	if recorder.Code != 404 || payload["error"] != "incident_not_found" {
		t.Fatalf("incident: %d %v", recorder.Code, payload["error"])
	}
	recorder, payload = evidenceOf(t, f, "?section=samples&marker_id=999999")
	if recorder.Code != 404 || payload["error"] != "marker_not_found" {
		t.Fatalf("marker: %d %v", recorder.Code, payload["error"])
	}
}

// TestSupportingSubroutesAnswerForTheirOwnPlane pins that the host-evidence and
// remote-probe routes reach their own handlers: a missing incident is the closed
// 404 from the history read, never a fall-through to the detail document (which
// would answer 200 for the wrong subject).
func TestSupportingSubroutesAnswerForTheirOwnPlane(t *testing.T) {
	f := newAuthFixture(t)
	for _, path := range []string{
		"/api/v1/incidents/999999/host-evidence",
		"/api/v1/incidents/999999/remote-probes",
	} {
		recorder := f.do(t, f.authed(path))
		if recorder.Code != 404 {
			t.Fatalf("%s status = %d, want 404 incident_not_found", path, recorder.Code)
		}
	}
}
