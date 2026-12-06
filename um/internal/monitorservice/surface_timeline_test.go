package monitorservice

// The diagnostics-timeline projection's tests.
//
// The read is bounded and closed: these tests pin the parameter sentences, the cap, the
// fact that unknown query keys are IGNORED rather than interpreted, and that the two
// status planes keep their frozen key sets.

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// timelineOf runs one timeline read through the fixture.
func timelineOf(t *testing.T, f *surfaceFixture, query string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	recorder := f.do(t, f.authed("/api/v1/diagnostics/timeline"+query))
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v (%s)", err, recorder.Body.String())
	}
	return recorder, payload
}

// TestTimelineProjectionHasTheFrozenShape pins the response document.
func TestTimelineProjectionHasTheFrozenShape(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder, payload := timelineOf(t, f, "")
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	for _, key := range []string{"history", "samples", "device_states", "probe_rows",
		"probes", "incident_runtime", "truncated", "limit"} {
		if _, present := payload[key]; !present {
			t.Fatalf("missing key %q in %v", key, payload)
		}
	}
	if payload["limit"] != float64(500) {
		t.Fatalf("limit = %v, want the default 500", payload["limit"])
	}
	historyMap, ok := payload["history"].(map[string]any)
	if !ok {
		t.Fatalf("history = %T", payload["history"])
	}
	for _, key := range []string{"enabled", "degraded", "last_success_at",
		"failure_count", "last_error_code", "run_id"} {
		if _, present := historyMap[key]; !present {
			t.Fatalf("history is missing %q: %v", key, historyMap)
		}
	}
	probes, ok := payload["probes"].(map[string]any)
	if !ok {
		t.Fatalf("probes = %T; the DARK scheduler must still project", payload["probes"])
	}
	if probes["enabled"] != false || probes["running"] != false {
		t.Fatalf("a DARK scheduler projected as live: %v", probes)
	}
	runtime, ok := payload["incident_runtime"].(map[string]any)
	if !ok {
		t.Fatalf("incident_runtime = %T", payload["incident_runtime"])
	}
	if runtime["phase"] != "warmup" {
		t.Fatalf("phase = %v, want the closed warmup answer", runtime["phase"])
	}
}

// TestTimelineQueryParameterSentences pins the oracle's exact 400s.
func TestTimelineQueryParameterSentences(t *testing.T) {
	f := newSurfaceFixture(t)
	cases := []struct {
		query string
		want  string
	}{
		{"?since=abc", "since must be a numeric epoch"},
		{"?since=-1", "since must be a finite non-negative epoch"},
		{"?since=NaN", "since must be a finite non-negative epoch"},
		{"?since=Inf", "since must be a finite non-negative epoch"},
		{"?limit=abc", "limit must be an integer"},
		{"?limit=0", "limit must be at least 1"},
		{"?limit=-5", "limit must be at least 1"},
		{"?limit=1.5", "limit must be an integer"},
	}
	for _, test := range cases {
		recorder, payload := timelineOf(t, f, test.query)
		if recorder.Code != 400 {
			t.Fatalf("%q status = %d", test.query, recorder.Code)
		}
		if payload["error"] != test.want {
			t.Fatalf("%q error = %v, want %q", test.query, payload["error"], test.want)
		}
	}
}

// TestTimelineLimitIsCapped pins the hard ceiling and that the RESPONSE reports the
// capped value, not the requested one.
func TestTimelineLimitIsCapped(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder, payload := timelineOf(t, f, "?limit=99999")
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if payload["limit"] != float64(2000) {
		t.Fatalf("limit = %v, want the 2000 cap", payload["limit"])
	}
}

// TestTimelineIgnoresUnknownQueryKeys pins that the URL cannot express a filter.
func TestTimelineIgnoresUnknownQueryKeys(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder, _ := timelineOf(t, f, "?table=meta&where=1%3D1&limit=7")
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
}

// TestTimelineSinceIsApplied pins that a since epoch is honoured: a fixture with no
// rows at that time returns empty projections, not an error.
func TestTimelineSinceIsApplied(t *testing.T) {
	f := newSurfaceFixture(t)
	// A future epoch: the fixture's broker publishes at wall-clock time, so this is
	// the only way to observe "no rows at or after" without controlling its clock.
	recorder, payload := timelineOf(t, f, "?since=4102444800&limit=10")
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	samples, _ := payload["samples"].([]any)
	if len(samples) != 0 {
		t.Fatalf("samples = %d, want none at that epoch", len(samples))
	}
}
