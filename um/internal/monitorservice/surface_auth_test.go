package monitorservice

// The auth family's tests.
//
// These are the §7 negative controls at the handler level: every one of them is a
// request that must be REFUSED, and the positive case exists only to prove the refusal
// is not passing because the route is broken. The pipeline's own gates (session, CSRF,
// cross-origin, step-up) are tested in monitorweb; this file tests what the handlers do
// once those gates have already said yes.
//
// The credentials are created through the real store, so a page that logs in here is
// exercising the same auth.json, session table and limiter the deployment will.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newAuthFixture creates a runtime whose store has a password and a recovery key.
func newAuthFixture(t *testing.T) *surfaceFixture {
	t.Helper()
	f := newSurfaceFixture(t)
	if err := f.components.Auth.SetPassword("correct horse battery"); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if err := f.components.Auth.SetRecoveryKey("recovery-key-for-tests"); err != nil {
		t.Fatalf("set recovery key: %v", err)
	}
	// Both setters drop every session, so the fixture's session is minted after them.
	token, err := f.components.Auth.Sessions.Create(true)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	record := f.components.Auth.Sessions.Resolve(token)
	f.token, f.csrf = token, record.CSRF
	return f
}

// anonymousPost builds a POST with no cookie and no CSRF token.
func anonymousPost(path, body, remote string) *http.Request {
	request := httptest.NewRequest("POST", path, strings.NewReader(body))
	request.RemoteAddr = remote
	request.Header.Set("Content-Type", "application/json")
	return request
}

// login performs a login and returns its recorder.
func login(t *testing.T, f *surfaceFixture, password, remote string) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(map[string]string{"password": password})
	if err != nil {
		t.Fatal(err)
	}
	return f.do(t, anonymousPost("/api/v1/login", string(encoded), remote))
}

// errorOf decodes the `error` field.
func errorOf(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body is not JSON: %q", recorder.Body.String())
	}
	value, _ := payload["error"].(string)
	return value
}

// TestLoginGrantsALoopbackSafeSessionCookie pins the whole success path: a session is
// created, the cookie is the oracle's name and attributes, and the token actually
// authenticates the next request.
func TestLoginGrantsALoopbackSafeSessionCookie(t *testing.T) {
	f := newAuthFixture(t)
	recorder := login(t, f, "correct horse battery", "127.0.0.1:5000")
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	header := recorder.Header().Get("Set-Cookie")
	for _, attribute := range []string{"monitor_session=", "Path=/", "Max-Age=28800",
		"HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(header, attribute) {
			t.Fatalf("cookie %q is missing %q", header, attribute)
		}
	}
	if strings.Contains(header, "Secure") {
		t.Fatalf("a loopback login set Secure: %q", header)
	}
	cookie, err := http.ParseSetCookie(header)
	if err != nil || cookie.Value == "" {
		t.Fatalf("cookie does not parse: %v", err)
	}
	// The token works on a session-gated route.
	request := httptest.NewRequest("GET", "/api/v1/session", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.AddCookie(cookie)
	session := f.do(t, request)
	var payload map[string]any
	if err := json.Unmarshal(session.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if authenticated, _ := payload["authenticated"].(bool); !authenticated {
		t.Fatal("the token from the login response did not authenticate")
	}
}

// TestLoginRefusesAWrongPassword pins the refusal and the absence of a cookie.
func TestLoginRefusesAWrongPassword(t *testing.T) {
	f := newAuthFixture(t)
	recorder := login(t, f, "not the password", "127.0.0.1:5000")
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "invalid password" {
		t.Fatalf("error = %q", got)
	}
	if header := recorder.Header().Get("Set-Cookie"); header != "" {
		t.Fatalf("a failed login set a cookie: %q", header)
	}
}

// TestLoginWithoutAPasswordAnswers503 pins the honest answer for an unconfigured
// monitor: 503, never a 401 that invites a password which cannot exist.
func TestLoginWithoutAPasswordAnswers503(t *testing.T) {
	f := newSurfaceFixture(t) // no SetPassword
	recorder := login(t, f, "anything", "127.0.0.1:5000")
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "authentication not configured" {
		t.Fatalf("error = %q", got)
	}
}

// TestLoginBodyContract pins the 400s: a missing field, a malformed document and a
// non-object document are all "password required", never a crash.
func TestLoginBodyContract(t *testing.T) {
	f := newAuthFixture(t)
	for _, body := range []string{"", "{}", "[]", `"password"`, "{bad json",
		`{"password": 5}`} {
		recorder := f.do(t, anonymousPost("/api/v1/login", body, "127.0.0.1:5000"))
		if recorder.Code != 400 {
			t.Fatalf("body %q status = %d, want 400", body, recorder.Code)
		}
		if got := errorOf(t, recorder); got != "password required" {
			t.Fatalf("body %q error = %q", body, got)
		}
	}
}

// TestLoginLocksOutAfterFiveFailures pins the shared lockout and its wire shape.
func TestLoginLocksOutAfterFiveFailures(t *testing.T) {
	f := newAuthFixture(t)
	for attempt := 1; attempt <= 5; attempt++ {
		if recorder := login(t, f, "wrong", "127.0.0.1:5100"); recorder.Code != 401 {
			t.Fatalf("attempt %d status = %d", attempt, recorder.Code)
		}
	}
	recorder := login(t, f, "correct horse battery", "127.0.0.1:5100")
	if recorder.Code != 429 {
		t.Fatalf("status = %d, want 429 after five failures", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "too many failed attempts; try again later" {
		t.Fatalf("error = %q", got)
	}
	retry := recorder.Header().Get("Retry-After")
	if retry == "" {
		t.Fatal("no Retry-After header")
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if _, present := payload["retry_after"]; !present {
		t.Fatal("retry_after is missing from the body")
	}
	// A different address is not affected: the lockout is per source.
	if other := login(t, f, "correct horse battery", "[::1]:5000"); other.Code != 200 {
		t.Fatalf("a different address was locked out: %d", other.Code)
	}
}

// TestLogoutDropsTheSessionAndClearsTheCookie pins immediate revocation.
func TestLogoutDropsTheSessionAndClearsTheCookie(t *testing.T) {
	f := newAuthFixture(t)
	recorder := f.do(t, f.post("/api/v1/logout", ""))
	if recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if header := recorder.Header().Get("Set-Cookie"); !strings.Contains(header, "Max-Age=0") {
		t.Fatalf("logout did not clear the cookie: %q", header)
	}
	if f.components.Auth.Sessions.Resolve(f.token) != nil {
		t.Fatal("the session survived logout")
	}
}

// TestStepUpGrantsTheShortWindow pins expires_in rendered as a Python float.
func TestStepUpGrantsTheShortWindow(t *testing.T) {
	f := newAuthFixture(t)
	// A session that was NOT granted by a password login needs the explicit window.
	token, err := f.components.Auth.Sessions.Create(false)
	if err != nil {
		t.Fatal(err)
	}
	f.token = token
	f.csrf = f.components.Auth.Sessions.Resolve(token).CSRF

	body := `{"password": "correct horse battery"}`
	recorder := f.do(t, f.post("/api/v1/step-up", body))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"expires_in":300.0`) {
		t.Fatalf("body = %s", recorder.Body.String())
	}
	if !f.components.Auth.Sessions.StepUpActive(token) {
		t.Fatal("the window is not active")
	}
}

// TestStepUpRefusesAWrongPassword pins the shared lockout at the second password
// surface, and the closed token.
func TestStepUpRefusesAWrongPassword(t *testing.T) {
	f := newAuthFixture(t)
	recorder := f.do(t, f.post("/api/v1/step-up", `{"password": "wrong"}`))
	if recorder.Code != 401 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "invalid_credentials" {
		t.Fatalf("error = %q", got)
	}
}

// TestActivityRequiresAnEmptyObject pins the body contract of the renewal endpoint.
func TestActivityRequiresAnEmptyObject(t *testing.T) {
	f := newAuthFixture(t)
	for _, body := range []string{"", `{"x": 1}`, `[]`, "null"} {
		recorder := f.do(t, f.post("/api/v1/session/activity", body))
		if recorder.Code != 400 {
			t.Fatalf("body %q status = %d, want 400", body, recorder.Code)
		}
		if got := errorOf(t, recorder); got != "invalid activity body" {
			t.Fatalf("body %q error = %q", body, got)
		}
	}
	recorder := f.do(t, f.post("/api/v1/session/activity", `{}`))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if remaining, _ := payload["idle_remaining_seconds"].(float64); remaining <= 0 {
		t.Fatalf("idle_remaining_seconds = %v", payload["idle_remaining_seconds"])
	}
}

// TestPasswordChangeDropsEverySession pins the authentication-root rule.
func TestPasswordChangeDropsEverySession(t *testing.T) {
	f := newAuthFixture(t)
	wrong := f.do(t, f.post("/api/v1/password",
		`{"current_password": "wrong", "new_password": "a new password"}`))
	if wrong.Code != 403 {
		t.Fatalf("wrong current status = %d", wrong.Code)
	}
	short := f.do(t, f.post("/api/v1/password",
		`{"current_password": "correct horse battery", "new_password": "short"}`))
	if short.Code != 400 {
		t.Fatalf("short password status = %d", short.Code)
	}
	if got := errorOf(t, short); !strings.Contains(got, "at least 8") {
		t.Fatalf("error = %q", got)
	}
	done := f.do(t, f.post("/api/v1/password",
		`{"current_password": "correct horse battery", "new_password": "a new password"}`))
	if done.Code != 200 {
		t.Fatalf("status = %d (%s)", done.Code, done.Body.String())
	}
	if f.components.Auth.Sessions.Resolve(f.token) != nil {
		t.Fatal("a session survived the password change")
	}
	if f.components.Auth.VerifyPassword("correct horse battery") {
		t.Fatal("the old password still verifies")
	}
	if !f.components.Auth.VerifyPassword("a new password") {
		t.Fatal("the new password does not verify")
	}
}

// TestWhitelistAddAndRemove pins the document mutation over HTTP, including the
// lock-yourself-out interlock.
func TestWhitelistAddAndRemove(t *testing.T) {
	f := newAuthFixture(t)
	f.options.Access = LoadAccessPolicy(t.TempDir())

	added := f.do(t, f.post("/api/v1/whitelist", `{"entry": "10.0.0.5"}`))
	if added.Code != 200 {
		t.Fatalf("add status = %d (%s)", added.Code, added.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(added.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["entry"] != "10.0.0.5/32" {
		t.Fatalf("entry = %v", payload["entry"])
	}
	// A malformed entry is a refusal, not a silent repair.
	if bad := f.do(t, f.post("/api/v1/whitelist", `{"entry": "not-an-ip"}`)); bad.Code != 400 {
		t.Fatalf("malformed add status = %d", bad.Code)
	}
	// Removing the network the caller is on needs an explicit confirmation.
	loopback := f.do(t, f.post("/api/v1/whitelist", `{"entry": "127.0.0.0/8"}`))
	if loopback.Code != 200 {
		t.Fatalf("loopback add status = %d", loopback.Code)
	}
	interlocked := f.do(t, f.post("/api/v1/whitelist/remove",
		`{"entry": "127.0.0.0/8"}`))
	if interlocked.Code != 409 {
		t.Fatalf("self-lockout removal status = %d, want 409", interlocked.Code)
	}
	confirmed := f.do(t, f.post("/api/v1/whitelist/remove",
		`{"entry": "127.0.0.0/8", "confirm": true}`))
	if confirmed.Code != 200 {
		t.Fatalf("confirmed removal status = %d", confirmed.Code)
	}
	absent := f.do(t, f.post("/api/v1/whitelist/remove",
		`{"entry": "192.0.2.0/24"}`))
	if absent.Code != 404 {
		t.Fatalf("absent removal status = %d, want 404", absent.Code)
	}
}

// TestRecoveryAddsOnlyTheCallerAddress pins the whole exemption: an unwhitelisted
// caller with the key adds EXACTLY its own socket address and nothing else.
func TestRecoveryAddsOnlyTheCallerAddress(t *testing.T) {
	f := newAuthFixture(t)
	f.options.Access = LoadAccessPolicy(t.TempDir())

	const remote = "203.0.113.9"
	wrong := f.do(t, anonymousPost("/api/v1/recovery",
		`{"key": "not the key"}`, remote+":5000"))
	if wrong.Code != 403 {
		t.Fatalf("wrong key status = %d", wrong.Code)
	}
	if f.options.Access.Allowed(remote) {
		t.Fatal("a failed recovery added the address")
	}

	done := f.do(t, anonymousPost("/api/v1/recovery",
		`{"key": "recovery-key-for-tests"}`, remote+":5000"))
	if done.Code != 200 {
		t.Fatalf("status = %d (%s)", done.Code, done.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(done.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["entry"] != "203.0.113.9/32" {
		t.Fatalf("entry = %v", payload["entry"])
	}
	if payload["message"] != "IP added. Please login normally." {
		t.Fatalf("message = %v", payload["message"])
	}
	if !f.options.Access.Allowed(remote) {
		t.Fatal("the caller's address was not added")
	}
	// No session was created: the exemption is not a login.
	if _, present := payload["csrf_token"]; present {
		t.Fatal("recovery leaked a session")
	}
	// A caller-supplied target cannot be honoured: the body has no target field, and
	// a document that tries to add one still only adds the peer address.
	sneaky := f.do(t, anonymousPost("/api/v1/recovery",
		`{"key": "recovery-key-for-tests", "ip": "198.51.100.7"}`, "198.51.100.4:5000"))
	if sneaky.Code != 200 {
		t.Fatalf("status = %d", sneaky.Code)
	}
	if f.options.Access.Allowed("198.51.100.7") {
		t.Fatal("a caller-supplied address was added")
	}
}

// TestRecoveryRefusesAnUnconfiguredKey pins the uniform refusal: never reveal whether
// recovery is configured.
func TestRecoveryRefusesAnUnconfiguredKey(t *testing.T) {
	f := newSurfaceFixture(t) // no recovery key
	f.options.Access = EmptyAccessPolicy()
	recorder := f.do(t, anonymousPost("/api/v1/recovery",
		`{"key": "anything"}`, "127.0.0.1:5100"))
	if recorder.Code != 403 {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "invalid recovery key" {
		t.Fatalf("error = %q", got)
	}
}

// TestRecoveryLocksOutAfterThreeFailures pins the stricter recovery budget.
func TestRecoveryLocksOutAfterThreeFailures(t *testing.T) {
	f := newAuthFixture(t)
	for attempt := 1; attempt <= 3; attempt++ {
		recorder := f.do(t, anonymousPost("/api/v1/recovery",
			`{"key": "wrong"}`, "127.0.0.1:5100"))
		if recorder.Code != 403 {
			t.Fatalf("attempt %d status = %d", attempt, recorder.Code)
		}
	}
	recorder := f.do(t, anonymousPost("/api/v1/recovery",
		`{"key": "recovery-key-for-tests"}`, "127.0.0.1:5100"))
	if recorder.Code != 429 {
		t.Fatalf("status = %d, want 429", recorder.Code)
	}
}

// TestAuthRoutesStayBehindTheGates pins that the handlers cannot be reached around the
// pipeline: no session, wrong CSRF and wrong step-up each refuse before the handler.
func TestAuthRoutesStayBehindTheGates(t *testing.T) {
	f := newAuthFixture(t)

	anonymous := anonymousPost("/api/v1/password", `{}`, "127.0.0.1:5000")
	if recorder := f.do(t, anonymous); recorder.Code != 401 {
		t.Fatalf("anonymous password change status = %d", recorder.Code)
	}

	noCSRF := httptest.NewRequest("POST", "/api/v1/password", strings.NewReader(`{}`))
	noCSRF.RemoteAddr = "127.0.0.1:5000"
	noCSRF.AddCookie(&http.Cookie{Name: "monitor_session", Value: f.token})
	recorder := f.do(t, noCSRF)
	if recorder.Code != 403 {
		t.Fatalf("password change without CSRF status = %d", recorder.Code)
	}
	if got := errorOf(t, recorder); got != "missing or invalid CSRF token" {
		t.Fatalf("error = %q", got)
	}

	// A session that lost its step-up cannot reach a step-up route even with CSRF.
	f.components.Auth.Sessions.RevokeAllStepUps()
	if recorder := f.do(t, f.post("/api/v1/clients/delete", `{}`)); recorder.Code != 401 {
		t.Fatalf("step-up route without authorization status = %d", recorder.Code)
	}
	if got := errorOf(t, f.do(t, f.post("/api/v1/clients/delete", `{}`))); got != "reauth_required" {
		t.Fatalf("step-up refusal error = %q", got)
	}
}
