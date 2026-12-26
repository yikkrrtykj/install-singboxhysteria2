package monitorweb

// The pipeline's tests.
//
// These drive a REAL net/http handler through a real request, because the ordering
// facts this file exists to protect are not visible in a unit test of any single
// gate: "framing runs before the whitelist" is a claim about two gates' relative
// order, and only a request that would fail BOTH can distinguish the two orders.
//
// That is the technique used throughout: each ordering test builds a request that
// violates TWO gates and asserts which refusal came back. A request that violates one
// gate passes under either order, which is why the naive version of these tests proves
// nothing.

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// testDeps is a surface with every plane mounted, so a test that is not about an
// unmounted plane does not accidentally test one.
func testDeps() Deps {
	return Deps{
		Static: fstest.MapFS{
			"index.html":  &fstest.MapFile{Data: []byte("<html>shell</html>")},
			"style.css":   &fstest.MapFile{Data: []byte("body{}")},
			"app.js":      &fstest.MapFile{Data: []byte("// app")},
			"favicon.svg": &fstest.MapFile{Data: []byte("<svg/>")},
		},
		Allowed: func(string) bool { return true },
		SessionFrom: func(token string) *Session {
			if token != "good" {
				return nil
			}
			return &Session{Token: token, CSRFToken: "csrf", Remote: "10.0.0.1"}
		},
		CheckCSRF: func(session *Session, token string) bool {
			return session != nil && token == session.CSRFToken
		},
		CheckStepUp:      func(session *Session) bool { return session != nil },
		Handlers:         map[string]Handler{},
		Version:          "test",
		IngestConfigured: func() bool { return true },
		IngestHeaders:    []string{"X-Remote-Probe-Id"},
	}
}

// serve runs one request and returns the recorder.
func serve(t *testing.T, deps Deps, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	NewServer(deps).ServeHTTP(recorder, request)
	return recorder
}

// get builds a GET with the default remote address.
func get(path string) *http.Request {
	request := httptest.NewRequest("GET", path, nil)
	request.RemoteAddr = "10.0.0.1:5000"
	return request
}

// post builds a POST with the default remote address.
func post(path string, body io.Reader) *http.Request {
	request := httptest.NewRequest("POST", path, body)
	request.RemoteAddr = "10.0.0.1:5000"
	request.Header.Set("Content-Type", "application/json")
	return request
}

// authed adds a valid session cookie and CSRF token.
func authed(request *http.Request) *http.Request {
	request.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "good"})
	request.Header.Set("X-CSRF-Token", "csrf")
	return request
}

// errorField reads the `error` field of a JSON refusal.
func errorField(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body is not JSON: %q", recorder.Body.String())
	}
	value, _ := payload["error"].(string)
	return value
}

// -- ordering -----------------------------------------------------------------------

// TestFramingRunsBeforeTheWhitelist pins the single most important ordering fact.
//
// The request violates BOTH gates: its Content-Length is not a number AND its source
// is not whitelisted. Under the correct order the framing refusal wins, because the
// body length is not trusted and the connection must not be reused -- answering 403
// first would leave the server unable to find the next request's start.
func TestFramingRunsBeforeTheWhitelist(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	request := post("/api/v1/login", strings.NewReader("{}"))
	request.Header.Set("Content-Length", "abc")
	request.RemoteAddr = "203.0.113.9:5000"

	recorder := serve(t, deps, request)
	if recorder.Code != 400 {
		t.Fatalf("status = %d, want the framing refusal (400), not the whitelist (403)",
			recorder.Code)
	}
	if got := errorField(t, recorder); got != MessageMalformedLength {
		t.Fatalf("error = %q, want %q", got, MessageMalformedLength)
	}
}

// TestFramingRunsBeforeTheRecoveryExemption pins the same ordering against the one
// gate that sits BEFORE the whitelist. A recovery POST with a bad length must still be
// refused for framing, or the exemption becomes a framing bypass.
func TestFramingRunsBeforeTheRecoveryExemption(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	request := post("/api/v1/recovery", strings.NewReader("{}"))
	request.Header.Set("Content-Length", "abc")

	recorder := serve(t, deps, request)
	if recorder.Code != 400 {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
	if got := errorField(t, recorder); got != MessageMalformedLength {
		t.Fatalf("error = %q", got)
	}
}

// TestRecoveryRunsBeforeTheWhitelist pins that a locked-out operator can still load
// the shell. The request is refused by the whitelist and must nevertheless be served,
// because that is the entire purpose of the exemption.
func TestRecoveryRunsBeforeTheWhitelist(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	recorder := serve(t, deps, get("/recovery"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d, want 200 for the recovery shell", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "shell") {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}

// TestRecoveryExemptionIsExact pins that the exemption does not spread. Every path
// adjacent to it must still be refused by the whitelist.
func TestRecoveryExemptionIsExact(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	for _, path := range []string{
		"/", "/recovery/x", "/api/v1/snapshot", "/api/v1/session",
		"/static/other.css", "/api/v1/recovery",
	} {
		recorder := serve(t, deps, get(path))
		if recorder.Code != 403 {
			t.Fatalf("%s status = %d, want 403 behind the whitelist",
				path, recorder.Code)
		}
	}
}

// TestWhitelistRunsBeforeDispatch pins that an unlisted source learns nothing about
// the route table: a real route and a non-existent one both answer 403.
func TestWhitelistRunsBeforeDispatch(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	for _, path := range []string{"/api/v1/snapshot", "/api/v1/nope"} {
		recorder := serve(t, deps, get(path))
		if recorder.Code != 403 {
			t.Fatalf("%s status = %d, want 403", path, recorder.Code)
		}
	}
}

// TestMethodClosureRunsBeforeTheSessionGate pins that a 405 does not require a
// session. The method error is a fact about the route, not about the caller, and
// asking for a credential first would make the closure answer depend on identity.
func TestMethodClosureRunsBeforeTheSessionGate(t *testing.T) {
	recorder := serve(t, testDeps(), get("/api/v1/clients/export"))
	if recorder.Code != 405 {
		t.Fatalf("status = %d, want 405", recorder.Code)
	}
	if allow := recorder.Header().Get("Allow"); allow != "POST" {
		t.Fatalf("Allow = %q, want POST", allow)
	}
}

// TestUnimplementedVerbAnswersAllowForBothVerbs pins the uniform 405 for a verb the
// dashboard does not implement, on a path that is not a route either.
func TestUnimplementedVerbAnswersAllowForBothVerbs(t *testing.T) {
	request := httptest.NewRequest("DELETE", "/api/v1/nope", nil)
	request.RemoteAddr = "10.0.0.1:5000"
	recorder := serve(t, testDeps(), request)
	if recorder.Code != 405 {
		t.Fatalf("status = %d, want 405", recorder.Code)
	}
	if allow := recorder.Header().Get("Allow"); allow != SupportedMethods {
		t.Fatalf("Allow = %q, want %q", allow, SupportedMethods)
	}
}

// TestCrossOriginRunsBeforeTheSessionGate pins that a foreign-origin login is refused
// for its origin, not for a missing session. Login has no session, so a session-first
// order would answer 401 and hide the cross-site attempt.
func TestCrossOriginRunsBeforeTheSessionGate(t *testing.T) {
	request := post("/api/v1/login", strings.NewReader("{}"))
	request.Host = "monitor.example:9191"
	request.Header.Set("Origin", "https://evil.example")

	recorder := serve(t, testDeps(), request)
	if recorder.Code != 403 {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	if got := errorField(t, recorder); got != "cross-origin request rejected" {
		t.Fatalf("error = %q", got)
	}
}

// TestIngestSkipsTheCrossOriginGate pins the machine-auth exception. A probe sends no
// Origin, and a foreign Origin must not matter here: the route is authenticated by a
// signature, and applying the browser spine would refuse every sample.
func TestIngestSkipsTheCrossOriginGate(t *testing.T) {
	deps := testDeps()
	deps.Handlers[HandlerKey(Gated{Family: FamilyIngest, Operation: "remote.ingest"})] =
		func(*Inbound, Gated) Response {
			return Response{Status: 200, Payload: map[string]any{"result": "accepted"}}
		}
	request := post(RemoteIngestPath, strings.NewReader(`{"v":1}`))
	request.Header.Set("Origin", "https://evil.example")
	request.Header.Set("Content-Length", "7")

	recorder := serve(t, deps, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s), want 200: the ingest route has no origin",
			recorder.Code, recorder.Body.String())
	}
}

// TestSessionRunsBeforeCSRF pins that an unauthenticated POST answers 401, not 403.
// The distinction is what tells a browser to show the login page rather than a
// permission error.
func TestSessionRunsBeforeCSRF(t *testing.T) {
	request := post("/api/v1/clients/delete", strings.NewReader("{}"))
	recorder := serve(t, testDeps(), request)
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
}

// TestCSRFRunsBeforeStepUp pins that a missing CSRF token answers 403 "missing or
// invalid CSRF token" even though step-up would also fail. The CSRF token is the cheaper check
// and the one whose absence means the request did not come from the page at all.
func TestCSRFRunsBeforeStepUp(t *testing.T) {
	deps := testDeps()
	deps.CheckStepUp = func(*Session) bool { return false }
	request := post("/api/v1/clients/delete", strings.NewReader("{}"))
	request.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "good"})

	recorder := serve(t, deps, request)
	if recorder.Code != 403 {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	if got := errorField(t, recorder); got != "missing or invalid CSRF token" {
		t.Fatalf("error = %q, want the CSRF refusal", got)
	}
}

// TestStepUpRunsLast pins that a valid session and CSRF still cannot reach a
// step-up route without the assertion.
func TestStepUpRunsLast(t *testing.T) {
	deps := testDeps()
	deps.CheckStepUp = func(*Session) bool { return false }
	recorder := serve(t, deps, authed(post("/api/v1/clients/delete",
		strings.NewReader("{}"))))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401 (the oracle sends the caller back to login)", recorder.Code)
	}
	if got := errorField(t, recorder); got != "reauth_required" {
		t.Fatalf("error = %q, want the step-up refusal", got)
	}
}

// TestClientAddNeedsNoStepUp pins the product contract at the pipeline level: a valid
// session plus CSRF reaches the handler even when step-up would refuse.
func TestClientAddNeedsNoStepUp(t *testing.T) {
	deps := testDeps()
	deps.CheckStepUp = func(*Session) bool { return false }
	deps.Handlers[HandlerKey(Gated{Family: FamilyMutation, Operation: "client.add"})] =
		func(*Inbound, Gated) Response {
			return Response{Status: 200, Payload: map[string]any{"name": "x"}}
		}
	recorder := serve(t, deps, authed(post("/api/v1/clients/add",
		strings.NewReader(`{"name":"x"}`))))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s), want 200", recorder.Code, recorder.Body.String())
	}
}

// -- response discipline ------------------------------------------------------------

// TestEveryResponseCarriesTheSecurityHeaders pins the headers on a 200, a 403 and a
// 404. A refusal body is still a document a browser renders, so "only success
// responses need CSP" is the wrong rule.
func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	deps := testDeps()
	deps.Handlers[HandlerKey(Gated{Family: FamilyRead, Session: true})] =
		func(*Inbound, Gated) Response {
			return Response{Status: 200, Payload: map[string]any{"ok": true}}
		}
	closed := testDeps()
	closed.Allowed = func(string) bool { return false }

	cases := map[string]*httptest.ResponseRecorder{
		"ok":        serve(t, deps, authed(get("/api/v1/snapshot"))),
		"forbidden": serve(t, closed, get("/api/v1/snapshot")),
		"not found": serve(t, testDeps(), get("/nope")),
		"method":    serve(t, testDeps(), get("/api/v1/clients/export")),
		"static":    serve(t, testDeps(), get("/")),
	}
	for name, recorder := range cases {
		for _, pair := range SecurityHeaders {
			if got := recorder.Header().Get(pair[0]); got != pair[1] {
				t.Fatalf("%s: %s = %q, want %q", name, pair[0], got, pair[1])
			}
		}
		if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s: Cache-Control = %q", name, got)
		}
	}
}

// TestStaticServingUsesTheClosedTypeMap pins the content types, including that an
// unnamed extension is served as octets rather than guessed. A guessed type is how a
// served file becomes executable.
func TestStaticServingUsesTheClosedTypeMap(t *testing.T) {
	cases := map[string]string{
		"/":                 "text/html; charset=utf-8",
		"/static/style.css": "text/css; charset=utf-8",
		"/static/app.js":    "application/javascript; charset=utf-8",
		"/favicon.svg":      "image/svg+xml",
	}
	for path, want := range cases {
		recorder := serve(t, testDeps(), get(path))
		if recorder.Code != 200 {
			t.Fatalf("%s status = %d", path, recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); got != want {
			t.Fatalf("%s Content-Type = %q, want %q", path, got, want)
		}
	}
}

// TestUnknownExtensionIsServedAsOctets pins the branch the route table cannot reach.
//
// Every asset in StaticRoutes has a known extension, so this case is unreachable
// through a request -- which is exactly why it needs a direct test. The deployment
// that hits it is the one where someone adds a route for, say, `app.wasm` and does not
// add a content type; the correct outcome is that the browser downloads the file
// rather than executing it as whatever the extension looks like.
func TestUnknownExtensionIsServedAsOctets(t *testing.T) {
	deps := testDeps()
	deps.Static = fstest.MapFS{
		"payload.bin": &fstest.MapFile{Data: []byte{0x00, 0x01, 0x02}},
		"noext":       &fstest.MapFile{Data: []byte("x")},
	}
	server := NewServer(deps)
	for _, name := range []string{"payload.bin", "noext"} {
		recorder := httptest.NewRecorder()
		server.serveStatic(recorder, name)
		if recorder.Code != 200 {
			t.Fatalf("%s status = %d", name, recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("%s Content-Type = %q, want application/octet-stream", name, got)
		}
	}
}

// TestStaticMissIsNotFound pins that a packaging defect is a 404, not a 500. The name
// came from the closed map, so a miss says "this deployment is missing an asset".
func TestStaticMissIsNotFound(t *testing.T) {
	deps := testDeps()
	deps.Static = fstest.MapFS{} // every asset missing
	recorder := serve(t, deps, get("/"))
	if recorder.Code != 404 {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
}

// TestNoStaticDirectoryAnswers404 pins the honest answer for a binary started without
// a static directory: the shell is absent, which is a fact, not a server fault.
func TestNoStaticDirectoryAnswers404(t *testing.T) {
	deps := testDeps()
	deps.Static = nil
	recorder := serve(t, deps, get("/"))
	if recorder.Code != 404 {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
}

// TestUnmountedPlaneAnswers503 pins that a reviewed route whose handler is not wired
// says "not available" rather than "not found". A 404 would make a missing wiring
// indistinguishable from a missing endpoint.
func TestUnmountedPlaneAnswers503(t *testing.T) {
	recorder := serve(t, testDeps(), authed(get("/api/v1/snapshot")))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if got := errorField(t, recorder); got != "not available" {
		t.Fatalf("error = %q", got)
	}
}

// TestMissingAuthPlaneAnswersLoginRequired pins the oracle shape for a monitor with no
// auth plane: the session gate still answers 401 "login required", because there is no
// credential that would work and the login page is the only place that can say so. 503
// is reserved for a route whose PLANE is not mounted.
func TestMissingAuthPlaneAnswersLoginRequired(t *testing.T) {
	deps := testDeps()
	deps.SessionFrom = nil
	recorder := serve(t, deps, authed(get("/api/v1/snapshot")))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if got := errorField(t, recorder); got != "login required" {
		t.Fatalf("error = %q", got)
	}
}

// TestExpiredSessionClearsTheCookie pins that a token the server will never accept
// again is cleared, so the browser stops presenting it.
func TestExpiredSessionClearsTheCookie(t *testing.T) {
	deps := testDeps()
	deps.SessionFrom = func(string) *Session { return nil }
	recorder := serve(t, deps, authed(get("/api/v1/snapshot")))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	cleared := false
	for _, header := range recorder.Header().Values("Set-Cookie") {
		if strings.Contains(header, SessionCookieName+"=;") &&
			strings.Contains(header, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("the session cookie was not cleared: %v",
			recorder.Header().Values("Set-Cookie"))
	}
}

// TestDefaultWhitelistDeniesEverything pins the fail-closed default. A Deps with no
// Allowed function must not mean "everyone".
func TestDefaultWhitelistDeniesEverything(t *testing.T) {
	deps := testDeps()
	deps.Allowed = nil
	recorder := serve(t, deps, get("/api/v1/snapshot"))
	if recorder.Code != 403 {
		t.Fatalf("status = %d, want 403 with no whitelist configured", recorder.Code)
	}
}

// TestIngestAppliesItsOwnFraming pins that the ingest route's narrower gate runs even
// though the global gate passed. A 32 KiB body is legal for a browser route and must
// be refused here.
func TestIngestAppliesItsOwnFraming(t *testing.T) {
	deps := testDeps()
	deps.Handlers[HandlerKey(Gated{Family: FamilyIngest, Operation: "remote.ingest"})] =
		func(*Inbound, Gated) Response {
			return Response{Status: 200, Payload: map[string]any{"result": "accepted"}}
		}
	body := strings.Repeat("x", IngestMaxBody+1)
	request := post(RemoteIngestPath, strings.NewReader(body))
	request.Header.Set("Content-Length", strconv.Itoa(len(body)))

	recorder := serve(t, deps, request)
	if recorder.Code != 413 {
		t.Fatalf("status = %d, want 413", recorder.Code)
	}
	if got := errorField(t, recorder); got != ErrPayloadTooLarge {
		t.Fatalf("error = %q, want the ingest token", got)
	}
}

// TestIngestRefusesANonJSONContentType pins the exact media type at the pipeline
// level, including that the answer is the ingest token rather than the browser
// sentence.
func TestIngestRefusesANonJSONContentType(t *testing.T) {
	request := post(RemoteIngestPath, strings.NewReader(`{"v":1}`))
	request.Header.Set("Content-Length", "7")
	request.Header.Set("Content-Type", "text/plain")

	recorder := serve(t, testDeps(), request)
	if recorder.Code != 400 {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
	if got := errorField(t, recorder); got != ErrUnsupportedMedia {
		t.Fatalf("error = %q, want %q", got, ErrUnsupportedMedia)
	}
}

// TestHandlerSeesTheParsedIncidentID pins that the id reaches the handler as a number
// and that the handler is chosen by family. A handler that had to re-parse the path
// would be a second opinion about what the id is.
func TestHandlerSeesTheParsedIncidentID(t *testing.T) {
	deps := testDeps()
	var seen int64
	deps.Handlers[HandlerKey(Gated{Family: FamilyRead, Session: true})] =
		func(_ *Inbound, gate Gated) Response {
			seen = gate.IncidentID
			return Response{Status: 200, Payload: map[string]any{"ok": true}}
		}
	recorder := serve(t, deps, authed(get("/api/v1/incidents/42")))
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if seen != 42 {
		t.Fatalf("handler saw id %d, want 42", seen)
	}
}

// TestHandlerCannotSeeARefusedSession pins that a handler is never invoked with a
// session the pipeline refused. It is the property that makes the gate order
// meaningful: a handler that could run anyway would make every gate advisory.
func TestHandlerCannotSeeARefusedSession(t *testing.T) {
	deps := testDeps()
	called := false
	deps.Handlers[HandlerKey(Gated{Family: FamilyRead, Session: true})] =
		func(*Inbound, Gated) Response {
			called = true
			return Response{Status: 200, Payload: map[string]any{"ok": true}}
		}
	// No cookie: the session gate refuses.
	recorder := serve(t, deps, get("/api/v1/snapshot"))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if called {
		t.Fatal("the handler ran for a request whose session gate refused")
	}
}

// -- the recovery API exemption -----------------------------------------------------

// TestRecoveryAPIRunsBeforeTheWhitelist pins the second half of the exemption: a
// locked-out operator can SUBMIT the key, not only load the shell. The handler sees the
// socket peer address, because the recovery flow adds exactly that address and no
// caller-supplied one.
func TestRecoveryAPIRunsBeforeTheWhitelist(t *testing.T) {
	deps := testDeps()
	deps.Allowed = func(string) bool { return false }
	var seenRemote string
	var seenBody []byte
	deps.Recovery = func(inbound *Inbound, gate Gated) Response {
		seenRemote = inbound.Remote
		seenBody = inbound.Body
		if gate.Operation != "recovery.add" {
			t.Errorf("operation = %q", gate.Operation)
		}
		return Response{Status: 200, Payload: map[string]string{"status": "ok"}}
	}
	request := post(RecoveryPath, strings.NewReader(`{"key":"k"}`))
	request.RemoteAddr = "203.0.113.9:5000"

	recorder := serve(t, deps, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if seenRemote != "203.0.113.9" {
		t.Fatalf("handler saw remote %q", seenRemote)
	}
	if string(seenBody) != `{"key":"k"}` {
		t.Fatalf("handler saw body %q", seenBody)
	}
}

// TestRecoveryAPIWithoutHandlerAnswers503 pins the honest answer for a monitor that
// does not mount the recovery plane: "not available", not a 404 that reads like a
// missing endpoint.
func TestRecoveryAPIWithoutHandlerAnswers503(t *testing.T) {
	recorder := serve(t, testDeps(), post(RecoveryPath, strings.NewReader(`{}`)))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if got := errorField(t, recorder); got != "not available" {
		t.Fatalf("error = %q", got)
	}
}

// TestRecoveryAPIBodyIsBounded pins that the exemption does not lift the framing bound.
func TestRecoveryAPIBodyIsBounded(t *testing.T) {
	deps := testDeps()
	deps.Recovery = func(*Inbound, Gated) Response {
		t.Error("the handler ran for an oversized body")
		return Response{Status: 200}
	}
	request := post(RecoveryPath, strings.NewReader(strings.Repeat("x", MaxBodyBytes+1)))
	recorder := serve(t, deps, request)
	if recorder.Code != 413 {
		t.Fatalf("status = %d, want 413", recorder.Code)
	}
	if got := errorField(t, recorder); got != MessageBodyTooLarge {
		t.Fatalf("error = %q", got)
	}
}

// -- the cookie contract ------------------------------------------------------------

// TestSessionCookieIsLoopbackSafe pins the mode-scoped Secure flag. A Secure cookie over
// plain http://localhost is rejected by some browsers, and the loopback canary must work
// in all of them; a remote listener must always carry the flag.
func TestSessionCookieIsLoopbackSafe(t *testing.T) {
	loopback := SessionCookie("tok", 28800, false)
	for _, attribute := range []string{"monitor_session=tok", "Path=/", "Max-Age=28800",
		"HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(loopback, attribute) {
			t.Fatalf("cookie %q is missing %q", loopback, attribute)
		}
	}
	if strings.Contains(loopback, "Secure") {
		t.Fatalf("a loopback cookie carries Secure: %q", loopback)
	}
	remote := SessionCookie("tok", 28800, true)
	if !strings.HasSuffix(remote, "; Secure") {
		t.Fatalf("a remote cookie does not carry Secure: %q", remote)
	}
}

// TestTLSRequestMarksTheCookieSecure pins that the flag follows the TRANSPORT, not only
// the deployment mode: a loopback listener serving TLS is still HTTPS to the browser.
func TestTLSRequestMarksTheCookieSecure(t *testing.T) {
	deps := testDeps()
	deps.Handlers[HandlerKey(Gated{Family: FamilyAuth, Operation: "login"})] =
		func(inbound *Inbound, _ Gated) Response {
			if !inbound.Secure {
				t.Fatal("the pipeline reported a TLS request as insecure")
			}
			return Response{Status: 200, Payload: map[string]string{"status": "ok"}}
		}
	request := post("/api/v1/login", strings.NewReader(`{}`))
	request.TLS = &tls.ConnectionState{}
	recorder := serve(t, deps, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
}

// TestExpiredCookieIsCleared pins the clearing header's own discipline.
func TestExpiredCookieIsCleared(t *testing.T) {
	deps := testDeps()
	deps.SessionFrom = func(string) *Session { return nil }
	recorder := serve(t, deps, authed(get("/api/v1/snapshot")))
	header := recorder.Header().Get("Set-Cookie")
	for _, attribute := range []string{"monitor_session=;", "Max-Age=0", "HttpOnly",
		"SameSite=Strict"} {
		if !strings.Contains(header, attribute) {
			t.Fatalf("clearing cookie %q is missing %q", header, attribute)
		}
	}
}

// -- the SSE stream -----------------------------------------------------------------

// TestStreamRouteReachesTheWriter pins that the stream is handed to the dedicated
// writer after the session gate, with the session it must revalidate.
func TestStreamRouteReachesTheWriter(t *testing.T) {
	deps := testDeps()
	called := false
	deps.Stream = func(writer http.ResponseWriter, request *http.Request,
		session *Session) {
		called = true
		if session == nil || session.Token != "good" {
			t.Errorf("stream got session %+v", session)
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(200)
		_, _ = io.WriteString(writer, "retry: 3000\n\n")
	}
	recorder := serve(t, deps, authed(get(StreamPath)))
	if !called {
		t.Fatal("the stream writer was not called")
	}
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if recorder.Body.String() != "retry: 3000\n\n" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}

// TestStreamRequiresTheSessionGate pins that the stream is not a way around the
// session: the pipeline refuses before the writer runs.
func TestStreamRequiresTheSessionGate(t *testing.T) {
	deps := testDeps()
	deps.Stream = func(http.ResponseWriter, *http.Request, *Session) {
		t.Error("the stream writer ran for an anonymous request")
	}
	recorder := serve(t, deps, get(StreamPath))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
}

// TestStreamWithoutAWriterAnswers503 pins the unmounted answer.
func TestStreamWithoutAWriterAnswers503(t *testing.T) {
	recorder := serve(t, testDeps(), authed(get(StreamPath)))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if got := errorField(t, recorder); got != "not available" {
		t.Fatalf("error = %q", got)
	}
}

// TestRawResponseCarriesBytesAndKeepsSecurityHeaders pins the attachment path: the
// handler's bytes are written verbatim, the security headers still apply, and the
// handler may STRENGTHEN Cache-Control without losing no-store.
func TestRawResponseCarriesBytesAndKeepsSecurityHeaders(t *testing.T) {
	deps := testDeps()
	deps.Handlers[HandlerKey(Gated{Family: FamilyMutation, Operation: "client.export"})] =
		func(*Inbound, Gated) Response {
			return Response{
				Status:      200,
				Raw:         []byte("proxies: []\n"),
				ContentType: "application/x-yaml; charset=utf-8",
				Headers: [][2]string{
					{"Content-Disposition", `attachment; filename="phone-mihomo.yaml"`},
					{"Cache-Control", "no-store, no-cache, must-revalidate"},
				},
			}
		}
	request := authed(post("/api/v1/clients/export", strings.NewReader(`{"name":"phone"}`)))
	request.Header.Set("Idempotency-Key", "")
	recorder := serve(t, deps, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if recorder.Body.String() != "proxies: []\n" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-yaml; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatal("the attachment lost the security headers")
	}
}
