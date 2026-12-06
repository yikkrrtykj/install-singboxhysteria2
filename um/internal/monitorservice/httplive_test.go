package monitorservice

// End-to-end HTTP tests over a REAL socket.
//
// The handler tests drive httptest.NewRecorder, which exercises the handler but not the
// transport: cookie attributes, redirect-free status lines and the cross-origin header
// only mean something once a real client parses them. These tests start the surface on
// a loopback listener, log in with a cookie jar, and then assert the session behaves
// like a browser's would.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// liveSurface starts the runtime plus surface on a real loopback listener.
func liveSurface(t *testing.T) (*Components, *httptest.Server) {
	t.Helper()
	f := newAuthFixture(t)
	handler := BuildSurface(f.components, f.options)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return f.components, server
}

// clientWithJar is a browser-like client: it keeps cookies and sends them back.
func clientWithJar(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

// doJSON performs one request and decodes the JSON body.
func doJSON(t *testing.T, client *http.Client, method, url string,
	body string, headers map[string]string) (int, map[string]any, *http.Response) {

	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s %s body is not JSON: %q", method, url, raw)
		}
	}
	return response.StatusCode, payload, response
}

// TestLiveLoginSessionAndPasswordFlow pins the whole browser path over TCP: login sets
// a parseable cookie, the cookie carries a session, the session exposes its CSRF token,
// and a password change with that token is refused for the wrong current password.
func TestLiveLoginSessionAndPasswordFlow(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)

	status, payload, response := doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`, nil)
	if status != 200 {
		t.Fatalf("login status = %d (%v)", status, payload)
	}
	if payload["status"] != "ok" {
		t.Fatalf("login payload = %v", payload)
	}
	if len(response.Cookies()) == 0 {
		t.Fatal("login set no cookie")
	}

	status, session, _ := doJSON(t, client, "GET", server.URL+"/api/v1/session", "", nil)
	if status != 200 {
		t.Fatalf("session status = %d", status)
	}
	if authenticated, _ := session["authenticated"].(bool); !authenticated {
		t.Fatalf("the cookie jar did not authenticate: %v", session)
	}
	csrf, _ := session["csrf_token"].(string)
	if csrf == "" {
		t.Fatal("no csrf token")
	}
	if password, _ := session["password_configured"].(bool); !password {
		t.Fatal("password_configured is false after a password login")
	}

	// A session-gated read is reachable: 200 once the broker published, 503 while it
	// has not. What must NOT happen is 401 -- that would mean the cookie was lost.
	status, _, _ = doJSON(t, client, "GET", server.URL+"/api/v1/snapshot", "", nil)
	if status != 200 && status != 503 {
		t.Fatalf("snapshot status = %d, want 200 or 503 with a valid session", status)
	}

	// CSRF from the session makes the mutation reachable; the wrong current password
	// is what refuses it.
	status, payload, _ = doJSON(t, client, "POST", server.URL+"/api/v1/password",
		`{"current_password": "wrong", "new_password": "another password"}`,
		map[string]string{"X-CSRF-Token": csrf})
	if status != 403 {
		t.Fatalf("password status = %d (%v)", status, payload)
	}
	if payload["error"] != "current password is wrong" {
		t.Fatalf("error = %v", payload["error"])
	}
}

// TestLiveAnonymousAndCrossOriginRefusals pins the two refusals a browser must see:
// no cookie is 401, and a foreign Origin is 403 before any credential is examined.
func TestLiveAnonymousAndCrossOriginRefusals(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)

	status, payload, _ := doJSON(t, client, "GET", server.URL+"/api/v1/snapshot", "", nil)
	if status != 401 {
		t.Fatalf("anonymous status = %d", status)
	}
	if payload["error"] != "login required" {
		t.Fatalf("error = %v", payload["error"])
	}

	status, payload, _ = doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`,
		map[string]string{"Origin": "https://evil.example"})
	if status != 403 {
		t.Fatalf("cross-origin status = %d", status)
	}
	if payload["error"] != "cross-origin request rejected" {
		t.Fatalf("error = %v", payload["error"])
	}

	// The same login without an Origin succeeds: command-line callers send none.
	status, _, _ = doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`, nil)
	if status != 200 {
		t.Fatalf("login without Origin status = %d", status)
	}
}

// TestLiveLogoutRevokesTheSession pins revocation across the transport: after logout
// the same jar is anonymous again, and the clearing cookie is honoured.
func TestLiveLogoutRevokesTheSession(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)

	if status, _, _ := doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`, nil); status != 200 {
		t.Fatalf("login status = %d", status)
	}
	_, session, _ := doJSON(t, client, "GET", server.URL+"/api/v1/session", "", nil)
	csrf, _ := session["csrf_token"].(string)
	if status, _, _ := doJSON(t, client, "POST", server.URL+"/api/v1/logout", "",
		map[string]string{"X-CSRF-Token": csrf}); status != 200 {
		t.Fatalf("logout status = %d", status)
	}
	status, payload, _ := doJSON(t, client, "GET", server.URL+"/api/v1/snapshot", "", nil)
	if status != 401 || payload["error"] != "login required" {
		t.Fatalf("after logout status = %d (%v)", status, payload)
	}
}

// TestLiveStaticShellIsServed pins that the injected shell reaches a real client with
// the reviewed content type and headers.
func TestLiveStaticShellIsServed(t *testing.T) {
	f := newSurfaceFixture(t)
	options := f.options
	options.Static = mapStatic{files: map[string][]byte{
		"index.html": []byte("<html>shell</html>"),
	}}
	server := httptest.NewServer(BuildSurface(f.components, options))
	defer server.Close()

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(body) != "<html>shell</html>" {
		t.Fatalf("status = %d body = %q", response.StatusCode, body)
	}
	if contentType := response.Header.Get("Content-Type"); !strings.HasPrefix(
		contentType, "text/html") {
		t.Fatalf("Content-Type = %q", contentType)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the shell is cacheable")
	}
}

// TestLiveCookieNameIsTheOracleName pins the cookie name against a real parser: a
// renamed cookie would silently log every existing browser out at cutover.
func TestLiveCookieNameIsTheOracleName(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)
	if status, _, _ := doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`, nil); status != 200 {
		t.Fatalf("login status = %d", status)
	}
	for _, cookie := range client.Jar.Cookies(mustParse(t, server.URL)) {
		if cookie.Name != monitorweb.SessionCookieName {
			t.Fatalf("session cookie name = %q, want %q", cookie.Name,
				monitorweb.SessionCookieName)
		}
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// TestLiveStreamSendsSnapshotEvents pins the SSE contract over a real socket: the
// retry preamble, then one `event: snapshot` frame carrying the broker's exact bytes.
func TestLiveStreamSendsSnapshotEvents(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)
	if status, _, _ := doJSON(t, client, "POST", server.URL+"/api/v1/login",
		`{"password": "correct horse battery"}`, nil); status != 200 {
		t.Fatalf("login status = %d", status)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, "GET",
		server.URL+monitorweb.StreamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("stream status = %d", response.StatusCode)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "text/event-stream" {
		t.Fatalf("Content-Type = %q", contentType)
	}

	reader := bufio.NewReader(response.Body)
	preamble, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if preamble != "retry: 3000\n" {
		t.Fatalf("preamble = %q", preamble)
	}
	// The first frame arrives on the next publication tick.
	event := ""
	for event != "event: snapshot\n" {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for a snapshot frame: %v", err)
		}
		if strings.HasPrefix(line, "event: ") {
			event = line
		}
	}
	data, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(data, "data: {") {
		t.Fatalf("frame data = %q", data)
	}
	if !strings.Contains(data, `"snapshot_version"`) {
		t.Fatalf("frame does not carry the snapshot document: %q", data[:80])
	}
}

// TestLiveAnonymousStreamIsRefused pins that SSE is session-gated like every other
// read: an EventSource reconnect after logout must land on 401, never on a stream.
func TestLiveAnonymousStreamIsRefused(t *testing.T) {
	_, server := liveSurface(t)
	client := clientWithJar(t)
	status, payload, _ := doJSON(t, client, "GET", server.URL+monitorweb.StreamPath, "", nil)
	if status != 401 || payload["error"] != "login required" {
		t.Fatalf("status = %d (%v)", status, payload)
	}
}
