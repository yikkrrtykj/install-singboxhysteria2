package monitorservice

// The local operator mutations: markers and the re-arm.
//
// The refusals are the point: a marker append is an append-only evidence log, so a free
// text field, an unknown kind and an epoch outside the retention window must all be
// closed 400s before the store is touched.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
)

// markerPost builds a POST for one marker body through the fixture's step-up session.
func markerPost(t *testing.T, f *surfaceFixture, body string) map[string]any {
	t.Helper()
	recorder := f.do(t, f.post("/api/v1/markers", body))
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v (%s)", err, recorder.Body.String())
	}
	if recorder.Code != 200 {
		payload["_status"] = recorder.Code
	}
	return payload
}

// TestMarkerAddStoresOneClosedMarker pins the success path and the stored row.
func TestMarkerAddStoresOneClosedMarker(t *testing.T) {
	f := newAuthFixture(t)
	payload := markerPost(t, f, `{"kind": "operator_event"}`)
	if payload["_status"] != nil {
		t.Fatalf("refused: %v", payload)
	}
	if payload["kind"] != "operator_event" ||
		payload["label"] != "Operator-observed event" {
		t.Fatalf("payload = %v", payload)
	}
	if _, ok := payload["marker_id"].(float64); !ok {
		t.Fatalf("marker_id = %v", payload["marker_id"])
	}
	// The marker is readable through the bounded list.
	recorder := f.do(t, f.authed("/api/v1/markers"))
	var list map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	markers, _ := list["markers"].([]any)
	if len(markers) != 1 {
		t.Fatalf("markers = %v", list["markers"])
	}
	if list["limit"] != float64(200) {
		t.Fatalf("limit = %v", list["limit"])
	}
}

// TestMarkerAddRefusesMalformedBodies pins the closed body contract.
func TestMarkerAddRefusesMalformedBodies(t *testing.T) {
	f := newAuthFixture(t)
	cases := []struct {
		body string
		want string
	}{
		{`{}`, "invalid_request_body"},
		{`[]`, "invalid_request_body"},
		{`{"kind": "operator_event", "extra": 1}`, "invalid_request_body"},
		{`{"kind": "unknown_kind"}`, "invalid_marker_kind"},
		{`{"kind": 7}`, "invalid_marker_kind"},
	}
	for _, test := range cases {
		recorder := f.do(t, f.post("/api/v1/markers", test.body))
		var payload map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if recorder.Code != 400 || payload["error"] != test.want {
			t.Fatalf("body %s status = %d error = %v", test.body, recorder.Code,
				payload["error"])
		}
	}
}

// TestMarkerAddRefusesEpochOutsideRetention pins the time contract: a future epoch, an
// epoch older than retention, a null, a string and a bool are all closed 400s.
func TestMarkerAddRefusesEpochOutsideRetention(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	old := now - f.components.History.RetentionSeconds() - 10
	cases := []string{
		`{"kind": "operator_event", "epoch": null}`,
		`{"kind": "operator_event", "epoch": "2026-01-01"}`,
		`{"kind": "operator_event", "epoch": true}`,
		`{"kind": "operator_event", "epoch": -1}`,
	}
	for _, body := range cases {
		recorder := f.do(t, f.post("/api/v1/markers", body))
		var payload map[string]any
		_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
		if recorder.Code != 400 || payload["error"] != "invalid_marker_epoch" {
			t.Fatalf("body %s status = %d error = %v", body, recorder.Code,
				payload["error"])
		}
	}
	for _, epoch := range []float64{now + 3600, old} {
		body, _ := json.Marshal(map[string]any{"kind": "operator_event", "epoch": epoch})
		recorder := f.do(t, f.post("/api/v1/markers", string(body)))
		var payload map[string]any
		_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
		if recorder.Code != 400 || payload["error"] != "invalid_marker_epoch" {
			t.Fatalf("epoch %v status = %d error = %v", epoch, recorder.Code,
				payload["error"])
		}
	}
}

// TestMarkerAddNeedsStepUp pins that the handler cannot be reached around the gate.
func TestMarkerAddNeedsStepUp(t *testing.T) {
	f := newAuthFixture(t)
	f.components.Auth.Sessions.RevokeAllStepUps()
	recorder := f.do(t, f.post("/api/v1/markers", `{"kind": "operator_event"}`))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
}

// TestRearmRefusesADarkScanner pins the 409: the current projection is not rearmable,
// and the web layer says so without touching the store.
func TestRearmRefusesADarkScanner(t *testing.T) {
	f := newAuthFixture(t)
	recorder := f.do(t, f.post("/api/v1/incidents/rearm", `{}`))
	if recorder.Code != 409 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if payload["error"] != "incident_runtime_not_rearmable" {
		t.Fatalf("error = %v", payload["error"])
	}
}

// TestIncidentListUsesTheFrozenErrorTokens pins the two 400 tokens the UI switches on.
func TestIncidentListUsesTheFrozenErrorTokens(t *testing.T) {
	f := newAuthFixture(t)
	for _, test := range []struct {
		query string
		want  string
	}{
		{"?state=OPEN", "invalid_state"},
		{"?limit=0", "invalid_limit"},
	} {
		recorder := f.do(t, f.authed("/api/v1/incidents"+test.query))
		var payload map[string]any
		_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
		if recorder.Code != 400 || payload["error"] != test.want {
			t.Fatalf("%s status = %d error = %v", test.query, recorder.Code,
				payload["error"])
		}
	}
	recorder := f.do(t, f.authed("/api/v1/incidents"))
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	for _, key := range []string{"incidents", "runtime", "history", "truncated", "limit"} {
		if _, present := payload[key]; !present {
			t.Fatalf("missing %q: %v", key, payload)
		}
	}
}

// TestIncidentListProjectsTheClosedRowAndMarkerCount pins the oracle's row shape: only
// the frozen keys reach the browser, and marker_count is the in-window join (a zero
// from an unreadable marker table would be a 503, never a fabricated zero).
func TestIncidentListProjectsTheClosedRowAndMarkerCount(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	// A dedicated store with a fixed clock: this test exercises the HTTP row
	// projection, while the fixture's own store is shared with the publisher and an
	// activated scanner whose floor would reject a hand-built window.
	store, err := history.Open(history.Options{Dir: t.TempDir(),
		RunID: strings.Repeat("a", 32), Clock: func() float64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	originalHistory := f.components.History
	f.components.History = store
	// Restore before the fixture stops: components.Stop closes whatever the field
	// points at, and leaving it on the temporary store would leak the original.
	defer func() { f.components.History = originalHistory; store.Close() }()
	if !store.IncidentActivate(now - 1000) {
		t.Fatal("incident activate refused")
	}
	tail := history.IncidentTail{Category: "vps_outbound",
		LastSignal: now - 30, ClassifiedEnd: now - 20, Buckets: 2,
		EvidenceBits: 0, UnknownBits: 0}
	incidentID, opened := store.IncidentOpenWindow(now-100, now-90, tail)
	if !opened {
		t.Fatal("incident open refused")
	}
	if !store.IncidentCloseWindow(incidentID, tail,
		history.ClosureCleanBuckets) {
		t.Fatalf("incident close refused: %+v", store.IncidentStatus())
	}
	epoch := now - 80
	if outcome, _ := store.RecordMarker("operator_event", &epoch); outcome != history.OutcomeRecorded {
		t.Fatalf("marker = %v", outcome)
	}

	recorder := f.do(t, f.authed("/api/v1/incidents?state=closed"))
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	rows, _ := payload["incidents"].([]any)
	if len(rows) != 1 {
		t.Fatalf("incidents = %v", payload["incidents"])
	}
	row, _ := rows[0].(map[string]any)
	frozen := map[string]bool{"incident_id": true, "classifier_version": true,
		"state": true, "category": true, "analysis_start_epoch": true,
		"first_signal_epoch": true, "last_signal_epoch": true,
		"last_classified_end_epoch": true, "closed_epoch": true,
		"closure_reason": true, "buckets": true, "marker_count": true}
	for key := range row {
		if !frozen[key] {
			t.Fatalf("an unreviewed row key crossed the boundary: %q", key)
		}
	}
	for key := range frozen {
		if _, present := row[key]; !present {
			t.Fatalf("missing row key %q: %v", key, row)
		}
	}
	if row["marker_count"] != float64(1) {
		t.Fatalf("marker_count = %v, want the in-window join", row["marker_count"])
	}
	if row["state"] != "closed" || row["category"] != "vps_outbound" {
		t.Fatalf("row = %v", row)
	}
}
