package monitorservice

// The incident projection and machine-ingest wiring.
//
// The detail test pins the presenter's DECODED fields (evidence/unknowns/summary/
// markers) rather than raw columns, because the browser is not allowed to decode
// bitsets. The ingest tests pin the DARK route and the framing order.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/ingest"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/registry"
)

// TestIncidentDetailDecodesThroughThePresenter pins the detail projection.
func TestIncidentDetailDecodesThroughThePresenter(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	store := dedicatedHistory(t, f, now)
	incidentID, _ := seedIncidentAndMarker(t, store, now)

	recorder := f.do(t, f.authed("/api/v1/incidents/"+
		strconv.FormatInt(incidentID, 10)))
	var row map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	for _, key := range []string{"incident_id", "state", "category",
		"evidence_bits", "unknown_bits", "evidence", "unknowns", "summary",
		"markers", "marker_count", "created_epoch", "updated_epoch"} {
		if _, present := row[key]; !present {
			t.Fatalf("detail is missing %q: %v", key, row)
		}
	}
	if evidence, ok := row["evidence"].([]any); !ok {
		t.Fatalf("evidence = %T, want a list of {token,text}", row["evidence"])
	} else if len(evidence) == 0 {
		// evidence_bits is zero in the fixture: an EMPTY list is the honest answer.
		t.Log("zero evidence bits decoded to an empty list")
	}
	summary, ok := row["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary = %T", row["summary"])
	}
	if len(summary) != 10 {
		t.Fatalf("summary keys = %d, want the closed ten-key document: %v",
			len(summary), summary)
	}
	markers, ok := row["markers"].([]any)
	if !ok || len(markers) != 1 {
		t.Fatalf("markers = %v", row["markers"])
	}
	marker, _ := markers[0].(map[string]any)
	if marker["label"] != "Operator-observed event" {
		t.Fatalf("marker label = %v", marker["label"])
	}
	if row["marker_count"] != float64(1) {
		t.Fatalf("marker_count = %v", row["marker_count"])
	}
}

// TestHostEvidenceAnswersFromTheResourcePlane pins the supporting host route: a
// real (empty) evidence plane answers 200 with its three-valued availability rather
// than a fabricated summary.
func TestHostEvidenceAnswersFromTheResourcePlane(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	store := dedicatedHistory(t, f, now)
	incidentID, _ := seedIncidentAndMarker(t, store, now)

	recorder := f.do(t, f.authed("/api/v1/incidents/"+
		strconv.FormatInt(incidentID, 10)+"/host-evidence"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["incident_id"] != strconv.FormatInt(incidentID, 10) {
		t.Fatalf("incident_id = %v", payload["incident_id"])
	}
	switch payload["availability"] {
	case "no_records", "partial", "available":
	default:
		t.Fatalf("availability = %v, want the three-valued vocabulary",
			payload["availability"])
	}
	window, _ := payload["window"].(map[string]any)
	if window["start_epoch"] != now-100 || window["end_epoch"] != now-20 {
		t.Fatalf("window = %v, want the incident analysis span", window)
	}
}

// TestRemoteEvidenceIsClosedInDARK pins the DARK remote projection: the route
// answers 200 with the not_configured document, never a 503 that would imply the
// feature was never wired.
func TestRemoteEvidenceIsClosedInDARK(t *testing.T) {
	f := newAuthFixture(t)
	now := float64(time.Now().UnixNano()) / 1e9
	store := dedicatedHistory(t, f, now)
	incidentID, _ := seedIncidentAndMarker(t, store, now)

	recorder := f.do(t, f.authed("/api/v1/incidents/"+
		strconv.FormatInt(incidentID, 10)+"/remote-probes"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["v"] != float64(1) {
		t.Fatalf("v = %v", payload["v"])
	}
	current, _ := payload["current_status"].(map[string]any)
	if current["status"] != "not_configured" {
		t.Fatalf("current_status.status = %v, want not_configured", current["status"])
	}
	probes, _ := current["probes"].([]any)
	if len(probes) != 0 {
		t.Fatalf("probes = %v, want none", current["probes"])
	}
	rows, _ := payload["rows"].([]any)
	if len(rows) != 0 {
		t.Fatalf("rows = %v, want none", payload["rows"])
	}
}

// TestIngestIsADark404 pins the DARK default: no registry config means the route
// does not exist, exactly like an unknown path.
func TestIngestIsADark404(t *testing.T) {
	f := newAuthFixture(t)
	recorder := f.do(t, f.post("/api/v1/remote-probes/ingest", `{"v":1}`))
	if recorder.Code != 404 {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] != "not found" {
		t.Fatalf("error = %v", payload["error"])
	}
}

// TestIngestGlobalFramingRunsBeforeTheDarkCheck pins the order shared with every
// POST: a malformed length is a framing refusal even for an unconfigured plane.
func TestIngestGlobalFramingRunsBeforeTheDarkCheck(t *testing.T) {
	f := newAuthFixture(t)
	request := httptest.NewRequest("POST", "/api/v1/remote-probes/ingest",
		strings.NewReader("{}"))
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("Content-Length", "abc")
	recorder := f.do(t, request)
	if recorder.Code != 400 {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
	if recorder.Header().Get("Connection") != "close" {
		t.Fatal("a framing refusal must close the connection")
	}
}

// configuredRegistry is a REGISTRY-CONFIGURED authority with no identities: the
// machine-ingest plane is live, so its handler must be dispatched. It exists to
// pin the mount key: the dispatcher keys the route as
// FamilyIngest+Operation(IngestOperation), and a surface that mounts the handler
// under any other key answers the pipeline's unmounted 503 to every real probe.
type configuredRegistry struct{}

func (configuredRegistry) Configured() bool { return true }
func (configuredRegistry) Lookup(string) *registry.Entry {
	return nil
}
func (configuredRegistry) Health() (string, string) {
	return registry.StateReady, ""
}
func (configuredRegistry) Entries() []*registry.Entry { return nil }
func (configuredRegistry) IdentityProblems() map[string]string {
	return map[string]string{}
}
func (configuredRegistry) Live(fn func() error) error { return fn() }

// TestConfiguredIngestRouteReachesItsHandler pins the dispatch key of the ONE
// machine-auth route. The DARK test above cannot catch a wrong mount key (the
// pipeline answers 404 before handler lookup), so this drives a CONFIGURED plane
// and requires the request to reach the ingest handler's own authentication
// answer (401) rather than the unmounted-plane 503.
func TestConfiguredIngestRouteReachesItsHandler(t *testing.T) {
	f := newSurfaceFixture(t)
	// Replace the started DARK plane with a configured one on the same data dir.
	if f.components.Remote != nil {
		f.components.Remote.Close()
	}
	plane := ingest.New(f.components.Config.DataDir,
		ingest.Options{Registry: configuredRegistry{}})
	f.components.Remote = plane
	server := BuildSurface(f.components, f.options)

	request := httptest.NewRequest("POST", "/api/v1/remote-probes/ingest",
		strings.NewReader("{}"))
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Length", "2")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)

	if recorder.Code == 503 && strings.Contains(recorder.Body.String(),
		"not available") {
		t.Fatalf("a configured ingest plane answered the unmounted-plane 503; "+
			"the dispatcher and the mount disagree on the handler key: %s",
			recorder.Body.String())
	}
	// Framing is valid here, so the request reaches the route's OWN closed
	// authentication refusal. Asserting the exact token (not a status band)
	// means a handler mounted under any other wrong key cannot pass.
	if recorder.Code != 401 ||
		!strings.Contains(recorder.Body.String(), `"error":"unauthorized"`) {
		t.Fatalf("status = %d body = %s, want the ingest route's closed 401 "+
			"unauthorized", recorder.Code, recorder.Body.String())
	}
}

var _ = http.MethodPost
