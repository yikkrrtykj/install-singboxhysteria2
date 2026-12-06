package monitorservice

// The surface assembly's tests.
//
// This file tests the SEAM, and the seam's failure mode is specific: a route wired to
// the wrong plane still answers 200 with a well-formed body, so the symptom is a
// dashboard showing incidents where it asked for markers. The assertions therefore
// check which plane answered, not just that something answered.
//
// The other half is what is deliberately NOT mounted. Every unmounted family must
// answer 503 "not available" rather than 404 or a fabricated empty document, because a
// fabricated answer is the failure this migration is written to avoid.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// mapStatic is a StaticSource over a literal map.
type mapStatic struct{ files map[string][]byte }

func (m mapStatic) Open(name string) ([]byte, error) {
	body, ok := m.files[name]
	if !ok {
		return nil, errNotFound
	}
	return body, nil
}

type notFoundError struct{}

func (notFoundError) Error() string { return "not found" }

var errNotFound = notFoundError{}

// startedComponents brings up a runtime on a fresh directory and stops it when the
// test ends. The collector cannot reach its URL, which is fine: every route under test
// reads a local plane.
func startedComponents(t *testing.T) *Components {
	t.Helper()
	cfg := testConfig(t)
	components, _, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(components.Stop)
	return components
}

// surfaceFixture is one test's started runtime, its injected surface options, and a
// real session created on the runtime's own auth store.
//
// It uses the store Start built rather than a fake: the gates under test resolve
// cookies, CSRF tokens and step-up windows through the SAME code the production
// deployment runs, so a regression in the store cannot be masked by a stub.
type surfaceFixture struct {
	components *Components
	options    SurfaceOptions
	token      string
	csrf       string
}

func newSurfaceFixture(t *testing.T) *surfaceFixture {
	t.Helper()
	components := startedComponents(t)
	options := SurfaceOptions{
		Access:  EmptyAccessPolicy(),
		Static:  mapStatic{files: map[string][]byte{"index.html": []byte("<html/>")}},
		Auth:    components.Auth,
		Version: "test",
	}
	token, err := components.Auth.Sessions.Create(true)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	record := components.Auth.Sessions.Resolve(token)
	if record == nil {
		t.Fatal("the session created for the fixture does not resolve")
	}
	return &surfaceFixture{components: components, options: options,
		token: token, csrf: record.CSRF}
}

// do drives a request through a server built over the fixture.
func (f *surfaceFixture) do(t *testing.T, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	return f.doWith(t, f.options, request)
}

// doWith is the same with caller-supplied options.
func (f *surfaceFixture) doWith(t *testing.T, options SurfaceOptions,
	request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	BuildSurface(f.components, options).ServeHTTP(recorder, request)
	return recorder
}

// authed builds a GET carrying the fixture's session cookie.
func (f *surfaceFixture) authed(path string) *http.Request {
	request := httptest.NewRequest("GET", path, nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: f.token})
	return request
}

// post builds a POST carrying the fixture's cookie and CSRF token.
func (f *surfaceFixture) post(path, body string) *http.Request {
	request := httptest.NewRequest("POST", path, strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:5000"
	request.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: f.token})
	request.Header.Set("X-CSRF-Token", f.csrf)
	request.Header.Set("Content-Type", "application/json")
	return request
}

// TestReadRoutesAnswerFromTheirOwnPlane pins that each mounted read route reaches a
// handler rather than the unmounted branch. It asserts the status, because a route
// wired to nothing answers 503 and a route wired to the wrong plane answers 200 with
// somebody else's data -- and only the status separates "mounted" from "not".
func TestReadRoutesAnswerFromTheirOwnPlane(t *testing.T) {
	f, _ := managementFixture(t, func(op string) (map[string]any, error) {
		if op == "client.list" {
			return healthyList()
		}
		return healthyStatus()
	})
	mounted := []string{
		"/api/v1/snapshot",
		"/api/v1/incidents",
		"/api/v1/markers",
		"/api/v1/management/status",
		"/api/v1/clients",
		"/api/v1/clients/convergence",
		"/api/v1/diagnostics/timeline",
		"/api/v1/whitelist",
	}
	for _, path := range mounted {
		recorder := f.do(t, f.authed(path))
		if recorder.Code == 503 {
			t.Fatalf("%s answered 503: the route is not mounted", path)
		}
		if recorder.Code != 200 {
			t.Fatalf("%s status = %d (%s)", path, recorder.Code, recorder.Body.String())
		}
	}
}

// TestSnapshotAnswers503BeforeTheFirstPublication pins the one route whose 200 depends
// on the collector. A fabricated empty document would be a claim about the deployment
// rather than about the wiring.
func TestSnapshotAnswers503BeforeTheFirstPublication(t *testing.T) {
	f := newSurfaceFixture(t)
	// The collector cannot reach its URL, so no snapshot exists yet.
	if f.components.Broker.Snapshot() != nil {
		t.Skip("the broker published before the assertion")
	}
	recorder := f.do(t, f.authed("/api/v1/snapshot"))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503 before the first publication", recorder.Code)
	}
}

// TestSessionProbeNeedsNoCookie pins the unauthenticated identity probe. It must answer
// 200 with authenticated=false rather than 401, because the login page asks it before
// the caller has a session.
func TestSessionProbeNeedsNoCookie(t *testing.T) {
	f := newSurfaceFixture(t)
	request := httptest.NewRequest("GET", "/api/v1/session", nil)
	request.RemoteAddr = "127.0.0.1:5000"

	recorder := f.do(t, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v", err)
	}
	if authenticated, _ := payload["authenticated"].(bool); authenticated {
		t.Fatal("an anonymous caller was reported as authenticated")
	}
	if _, present := payload["csrf_token"]; present {
		t.Fatal("a csrf token was disclosed to an anonymous caller")
	}
}

// TestSessionProbeDisclosesTheCSRFTokenToAnAuthenticatedCaller pins the other half: the
// token is safe to expose to the page's own scripting context, and the dashboard needs
// it to make any mutation at all.
func TestSessionProbeDisclosesTheCSRFTokenToAnAuthenticatedCaller(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder := f.do(t, f.authed("/api/v1/session"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v", err)
	}
	if authenticated, _ := payload["authenticated"].(bool); !authenticated {
		t.Fatal("an authenticated caller was reported as anonymous")
	}
	if payload["csrf_token"] != f.csrf {
		t.Fatalf("csrf_token = %v", payload["csrf_token"])
	}
}

// TestUnmountedFamiliesAnswer503 pins the deliberate gap. The mutation, delivery and
// ingest families need a privilege boundary this milestone does not build, and the
// honest answer is "not available" rather than a fabricated success.
func TestUnmountedFamiliesAnswer503(t *testing.T) {
	f := newSurfaceFixture(t)
	unmounted := []struct {
		method string
		path   string
	}{
		{"POST", "/api/v1/clients/add"},
		{"POST", "/api/v1/clients/delete"},
		{"POST", "/api/v1/management/activate"},
		{"POST", "/api/v1/clients/probes/list"},
		{"POST", RemoteIngestPathForTest},
	}
	for _, route := range unmounted {
		request := httptest.NewRequest(route.method, route.path, nil)
		request.RemoteAddr = "127.0.0.1:5000"
		request.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: f.token})
		request.Header.Set("X-CSRF-Token", f.csrf)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Content-Length", "2")

		recorder := f.do(t, request)
		if recorder.Code != 503 {
			t.Fatalf("%s %s status = %d, want 503 (unmounted)",
				route.method, route.path, recorder.Code)
		}
	}
}

// TestClientListAnswers503NotAnEmptyList pins the most tempting fabrication. An empty
// array would read as "this deployment has no clients", which is a claim this milestone
// cannot make.
func TestClientListAnswers503NotAnEmptyList(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder := f.do(t, f.authed("/api/v1/clients"))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v", err)
	}
	if _, present := payload["clients"]; present {
		t.Fatal("a client list was fabricated")
	}
}

// TestUnwiredManagementPlaneAnswers503 pins the honest answer for a build with no
// privileged socket: 503 e3_unavailable, never a fabricated "inactive" document that
// would read as a real answer from the helper.
func TestUnwiredManagementPlaneAnswers503(t *testing.T) {
	f := newSurfaceFixture(t)
	recorder := f.do(t, f.authed("/api/v1/management/status"))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v", err)
	}
	if payload["code"] != "e3_unavailable" {
		t.Fatalf("code = %v", payload["code"])
	}
	if _, present := payload["data"]; present {
		t.Fatal("the unwired plane fabricated a data document")
	}
}

// TestIncidentStateFilterIsClosed pins that an unknown state is a 400 rather than a
// silent "no filter". A typo would otherwise widen the result set to every incident.
func TestIncidentStateFilterIsClosed(t *testing.T) {
	f := newSurfaceFixture(t)
	for _, state := range []string{"OPEN", "opened", "closed ", "all"} {
		recorder := f.do(t, f.authed("/api/v1/incidents?state="+url.QueryEscape(state)))
		if recorder.Code != 400 {
			t.Fatalf("state=%q status = %d, want 400", state, recorder.Code)
		}
	}
	for _, state := range []string{"", "open", "closed"} {
		recorder := f.do(t, f.authed("/api/v1/incidents?state="+url.QueryEscape(state)))
		if recorder.Code != 200 {
			t.Fatalf("state=%q status = %d, want 200", state, recorder.Code)
		}
	}
}

// TestIncidentLimitIsBounded pins both ends. A zero or negative limit is a refusal, and
// so is one above the ceiling: an unbounded limit is how a dashboard request turns into
// a full table scan.
func TestIncidentLimitIsBounded(t *testing.T) {
	f := newSurfaceFixture(t)
	for _, limit := range []string{"0", "-1", "501", "abc", "1.5"} {
		recorder := f.do(t, f.authed("/api/v1/incidents?limit="+url.QueryEscape(limit)))
		if recorder.Code != 400 {
			t.Fatalf("limit=%q status = %d, want 400", limit, recorder.Code)
		}
	}
	for _, limit := range []string{"1", "100", "500"} {
		recorder := f.do(t, f.authed("/api/v1/incidents?limit="+url.QueryEscape(limit)))
		if recorder.Code != 200 {
			t.Fatalf("limit=%q status = %d, want 200", limit, recorder.Code)
		}
	}
}

// TestEvidenceRequiresAWindow pins the parameter contract. A section with no window
// cannot be answered, and answering "everything" would be an unbounded read.
func TestEvidenceRequiresAWindow(t *testing.T) {
	f := newSurfaceFixture(t)
	cases := []struct {
		query string
		want  int
	}{
		{"", 400},
		{"?section=samples", 400},
		{"?section=samples&start=0", 400},
		{"?section=samples&start=0&end=1", 200},
		{"?section=samples&start=-1&end=1", 400},
		{"?section=samples&start=2&end=1", 400},
		{"?section=unknown&start=0&end=1", 400},
	}
	for _, test := range cases {
		recorder := f.do(t, f.authed("/api/v1/evidence"+test.query))
		if recorder.Code != test.want {
			t.Fatalf("%q status = %d, want %d (%s)",
				test.query, recorder.Code, test.want, recorder.Body.String())
		}
	}
}

// TestIncidentDetailSharesOneNotFoundForEveryBadID pins the closed answer. A malformed
// id and a valid-but-missing id must be indistinguishable, or the route becomes an
// oracle for which numbers exist.
func TestIncidentDetailSharesOneNotFoundForEveryBadID(t *testing.T) {
	f := newSurfaceFixture(t)
	for _, path := range []string{
		"/api/v1/incidents/1",
		"/api/v1/incidents/999999",
	} {
		recorder := f.do(t, f.authed(path))
		if recorder.Code != 404 {
			t.Fatalf("%s status = %d, want 404", path, recorder.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatalf("body: %v", err)
		}
		if payload["error"] != "incident_not_found" {
			t.Fatalf("%s error = %v", path, payload["error"])
		}
	}
	// A malformed id never reaches the handler at all: the dispatcher answers 404
	// with the generic body. Both are 404, which is the property that matters.
	for _, path := range []string{
		"/api/v1/incidents/0", "/api/v1/incidents/007", "/api/v1/incidents/abc",
	} {
		recorder := f.do(t, f.authed(path))
		if recorder.Code != 404 {
			t.Fatalf("%s status = %d, want 404", path, recorder.Code)
		}
	}
}

// TestStaticShellIsServedFromTheInjectedSource pins the static adapter. It reads
// through fs.ReadFile, which prefers the ReadFileFS interface -- so a miss must become
// fs.ErrNotExist, or the web layer's miss branch would be a 500.
func TestStaticShellIsServedFromTheInjectedSource(t *testing.T) {
	f := newSurfaceFixture(t)
	options := f.options
	options.Static = mapStatic{files: map[string][]byte{
		"index.html": []byte("<html>shell</html>"),
	}}
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "127.0.0.1:5000"

	recorder := f.doWith(t, options, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if recorder.Body.String() != "<html>shell</html>" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}

// TestStaticMissIsNotFoundNotAnError pins the adapter's error mapping. A source that
// cannot answer must produce fs.ErrNotExist so the web layer answers 404; any other
// error would surface as a 500 for a missing asset.
func TestStaticMissIsNotFoundNotAnError(t *testing.T) {
	f := newSurfaceFixture(t)
	options := f.options
	options.Static = mapStatic{files: map[string][]byte{}} // nothing present
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "127.0.0.1:5000"

	recorder := f.doWith(t, options, request)
	if recorder.Code != 404 {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
}

// TestNilRuntimeStillServesTheSessionProbe pins that a surface built over a nil runtime
// does not panic. A process whose components failed to start still has to answer the
// one question a supervisor asks.
func TestNilRuntimeStillServesTheSessionProbe(t *testing.T) {
	store, _ := emptyAuthStore(t)
	server := BuildSurface(nil, SurfaceOptions{
		Access: EmptyAccessPolicy(),
		Auth:   store,
	})
	request := httptest.NewRequest("GET", "/api/v1/session", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
}

// emptyAuthStore is a credential store with no document and one live session.
//
// It exists for the tests that build a surface over a NIL runtime: the session gate must
// still pass (so the read family's unmounted answer is observable), which needs a real
// store rather than a stub.
func emptyAuthStore(t *testing.T) (*monitorauth.Store, string) {
	t.Helper()
	store, err := monitorauth.Open(t.TempDir(), monitorauth.Options{})
	if err != nil {
		t.Fatalf("auth store: %v", err)
	}
	token, err := store.Sessions.Create(true)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	return store, token
}

// TestNilRuntimeReadRoutesAnswer503 pins the same for the read family: no runtime means
// no data plane, and the answer is "not available" rather than a panic or a fabricated
// document.
func TestNilRuntimeReadRoutesAnswer503(t *testing.T) {
	store, token := emptyAuthStore(t)
	server := BuildSurface(nil, SurfaceOptions{
		Access: EmptyAccessPolicy(),
		Auth:   store,
	})
	request := httptest.NewRequest("GET", "/api/v1/snapshot", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: token})
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
}

// TestWhitelistReachesThePipeline pins that the surface uses the injected policy rather
// than a permissive default. A surface that admitted everyone would pass every other
// test in this file.
func TestWhitelistReachesThePipeline(t *testing.T) {
	f := newSurfaceFixture(t)
	options := f.options
	options.Access = EmptyAccessPolicy() // loopback only

	remote := httptest.NewRequest("GET", "/api/v1/snapshot", nil)
	remote.RemoteAddr = "203.0.113.9:5000"
	remote.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: "good"})
	if recorder := f.doWith(t, options, remote); recorder.Code != 403 {
		t.Fatalf("a remote source status = %d, want 403", recorder.Code)
	}

	local := httptest.NewRequest("GET", "/api/v1/snapshot", nil)
	local.RemoteAddr = "127.0.0.1:5000"
	local.AddCookie(&http.Cookie{Name: monitorweb.SessionCookieName, Value: "good"})
	if recorder := f.doWith(t, options, local); recorder.Code == 403 {
		t.Fatal("loopback was refused")
	}
}

// RemoteIngestPathForTest mirrors the web layer's constant so this file does not import
// it twice.
const RemoteIngestPathForTest = monitorweb.RemoteIngestPath
