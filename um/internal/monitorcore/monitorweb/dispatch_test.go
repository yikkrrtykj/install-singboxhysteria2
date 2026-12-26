package monitorweb

// The dispatch table is the thing that decides whether a request reaches a handler
// at all, so these tests assert the GATES rather than the answers.
//
// Two classes of assertion matter, and they fail differently:
//
//   - a route resolving to the wrong family serves the wrong thing (a read answered
//     as a mutation, a mutation answered as a read), which is a security defect;
//   - a route resolving to the wrong GATES within the right family serves the right
//     thing to the wrong caller, which is the same defect one layer down and much
//     harder to notice from a passing end-to-end test.
//
// The gate set is therefore asserted field by field, not just the family name.

import (
	"strconv"
	"strings"
	"testing"
)

// gate is one expected Gated value, written out so a failure prints the whole
// difference rather than the first mismatched field.
type gate struct {
	family      string
	session     bool
	csrf        bool
	stepUp      bool
	remote      bool
	crossOrigin bool
	allowed     string
	operation   string
	incident    int64
}

func (g gate) String() string {
	flags := make([]string, 0, 6)
	if g.session {
		flags = append(flags, "session")
	}
	if g.csrf {
		flags = append(flags, "csrf")
	}
	if g.stepUp {
		flags = append(flags, "stepup")
	}
	if g.remote {
		flags = append(flags, "remote")
	}
	if g.crossOrigin {
		flags = append(flags, "crossorigin")
	}
	return g.family + "[" + strings.Join(flags, ",") + "]" +
		" allow=" + g.allowed + " op=" + g.operation + " id=" + idText(g.incident)
}

func idText(value int64) string {
	if value == 0 {
		return "-"
	}
	return strconv.FormatInt(value, 10)
}

func assertGate(t *testing.T, request Request, want gate) {
	t.Helper()
	got := resolve(request)
	gotText := gate{
		family: got.Family, session: got.Session, csrf: got.CSRF,
		stepUp: got.StepUp, remote: got.Remote, crossOrigin: got.CrossOrigin,
		allowed: got.AllowedMethod, operation: got.Operation,
		incident: got.IncidentID,
	}
	if gotText != want {
		t.Fatalf("%s %s\n got  %v\n want %v", request.Method, request.Path, gotText, want)
	}
}

// TestStaticRoutesAreServedOnGet pins the four assets and that each one is
// served WITHOUT a session: they are the shell a locked-out caller has to load
// before they can even reach the login form.
func TestStaticRoutesAreServedOnGet(t *testing.T) {
	for _, path := range []string{"/", "/static/style.css", "/static/app.js",
		"/favicon.svg"} {
		assertGate(t, Request{Method: "GET", Path: path}, gate{family: FamilyStatic})
	}
}

// TestStaticSetIsExactlyTheShell pins the asset inventory. A fifth entry would be a
// file the dispatcher can serve that nobody reviewed as a public asset, which is how
// a served directory listing or a stray backup file becomes reachable.
func TestStaticSetIsExactlyTheShell(t *testing.T) {
	// The expected mapping is explicit: comparing to a computed value (an
	// extension suffix) would pass for a route mapped to an unreviewed file name
	// with the same suffix, and the looping assertion this replaced asserted
	// nothing at all.
	expected := map[string]string{
		"/":                 "index.html",
		"/static/style.css": "style.css",
		"/static/app.js":    "app.js",
		"/favicon.svg":      "favicon.svg",
	}
	if len(StaticRoutes) != len(expected) {
		t.Fatalf("static routes = %d, want exactly %d", len(StaticRoutes),
			len(expected))
	}
	for path, name := range expected {
		if actual, present := StaticRoutes[path]; !present || actual != name {
			t.Fatalf("StaticRoutes[%q] = %q (present=%v), want %q",
				path, actual, present, name)
		}
	}
	for path := range StaticRoutes {
		if _, reviewed := expected[path]; !reviewed {
			t.Fatalf("unreviewed static route served: %q", path)
		}
	}
}

// TestSessionProbeNeedsNoSession pins the one API route that is deliberately
// session-free. Requiring a session to ask "do I have a session" would make the
// login page unable to decide whether to redirect.
func TestSessionProbeNeedsNoSession(t *testing.T) {
	assertGate(t, Request{Method: "GET", Path: "/api/v1/session"},
		gate{family: FamilySession})
}

// TestReadFamilyIsSessionGated pins every GET read route. Each is asserted
// individually rather than by iterating a list built from the dispatcher, because a
// list derived from the code under test cannot notice a route the code dropped.
func TestReadFamilyIsSessionGated(t *testing.T) {
	plain := []string{
		"/api/v1/snapshot",
		"/api/v1/stream",
		"/api/v1/whitelist",
		"/api/v1/management/status",
		"/api/v1/clients",
		"/api/v1/evidence",
		"/api/v1/markers",
		"/api/v1/incidents",
	}
	for _, path := range plain {
		assertGate(t, Request{Method: "GET", Path: path},
			gate{family: FamilyRead, session: true})
	}
	// The incident-id forms carry the parsed id, which is why they cannot be part of
	// the loop above: an assertion that ignored the id would pass on a dispatcher
	// that parsed it wrong.
	assertGate(t, Request{Method: "GET", Path: "/api/v1/incidents/7"},
		gate{family: FamilyRead, session: true, incident: 7})
	assertGate(t, Request{Method: "GET", Path: "/api/v1/incidents/7/host-evidence"},
		gate{family: FamilyRead, session: true, incident: 7})
	assertGate(t, Request{Method: "GET", Path: "/api/v1/incidents/7/remote-probes"},
		gate{family: FamilyRead, session: true, incident: 7})
}

// TestIncidentIDsAreBoundedAndCanonical pins the id grammar. Every rejection here is
// a NOT FOUND rather than a read with a normalised id, because the route must never
// confirm whether an arbitrary number names a row -- and must never treat "007" as
// 7, which would make two different URLs name the same incident.
func TestIncidentIDsAreBoundedAndCanonical(t *testing.T) {
	accepted := map[string]int64{
		"/api/v1/incidents/1":                       1,
		"/api/v1/incidents/7":                       7,
		"/api/v1/incidents/123456789":               123456789,
		"/api/v1/incidents/123456789/host-evidence": 123456789,
		"/api/v1/incidents/42/remote-probes":        42,
	}
	for path, want := range accepted {
		got := resolve(Request{Method: "GET", Path: path})
		if got.Family != FamilyRead || got.IncidentID != want {
			t.Fatalf("%s resolved to %q id=%d, want read id=%d",
				path, got.Family, got.IncidentID, want)
		}
	}

	refused := []string{
		"/api/v1/incidents/0",  // zero is not a row
		"/api/v1/incidents/00", // leading zeros are a different spelling
		"/api/v1/incidents/007",
		"/api/v1/incidents/+7", // no sign
		"/api/v1/incidents/-7",
		"/api/v1/incidents/%207",
		"/api/v1/incidents/1%207",
		"/api/v1/incidents/1234567890", // ten digits exceeds the bound
		"/api/v1/incidents/nope",
		"/api/v1/incidents/7/rearm", // not a per-incident route
		"/api/v1/incidents/7/host-evidence-x",
		"/api/v1/incidents/0/host-evidence",
	}
	for _, path := range refused {
		got := resolve(Request{Method: "GET", Path: path})
		if got.Family != FamilyNotFound {
			t.Fatalf("%s resolved to %q, want not_found", path, got.Family)
		}
	}
}

// TestIncidentSubRoutesKeepTheirSuffixBoundaries pins that the suffix split is exact.
// A substring match on "host-evidence" would also accept "/host-evidence-x", and a
// substring match on "rearm" would accept "/7/rearm" -- both of which would route a
// caller to a handler for a path the surface does not define.
func TestIncidentSubRoutesKeepTheirSuffixBoundaries(t *testing.T) {
	assertGate(t, Request{Method: "GET", Path: "/api/v1/incidents/7/host-evidence"},
		gate{family: FamilyRead, session: true, incident: 7})
	assertGate(t, Request{Method: "GET", Path: "/api/v1/incidents/7/remote-probes"},
		gate{family: FamilyRead, session: true, incident: 7})
}

// TestPostOnlyRoutesAnswerMethodErrorOnGet pins the closure for every route that
// exists but is not a GET. The answer is 405-with-Allow, never 404: a 404 would make
// a live endpoint look absent to anything probing the surface.
func TestPostOnlyRoutesAnswerMethodErrorOnGet(t *testing.T) {
	postOnly := []string{
		"/api/v1/clients/export",
		"/api/v1/session/activity",
		"/api/v1/incidents/rearm",
	}
	for _, path := range postOnly {
		assertGate(t, Request{Method: "GET", Path: path},
			gate{family: FamilyMethodError, allowed: "POST"})
	}
	// Every P6 route is POST-only.
	for path := range P6Routes {
		assertGate(t, Request{Method: "GET", Path: path},
			gate{family: FamilyMethodError, allowed: "POST"})
	}
}

// TestIngestOnGetIsNotFoundRatherThanMethodError pins the ONE exception to the rule
// above, and it is the oracle's own behaviour: the ingest path is never mentioned in
// the GET dispatch, so a GET on it answers the generic not-found.
//
// The asymmetry is worth stating rather than "fixing". The machine-ingest route is
// reached by exact-path dispatch inside the POST path; a browser GET on it never
// matches anything, and answering 405 there would tell an unauthenticated caller that
// the path exists and that its method is POST -- which is a small piece of the
// topology the ingest plane does not hand out.
func TestIngestOnGetIsNotFoundRatherThanMethodError(t *testing.T) {
	assertGate(t, Request{Method: "GET", Path: RemoteIngestPath}, gate{family: FamilyNotFound})
}

// TestGetOnlyRoutesAnswerMethodErrorOnPost pins the mirror direction, and it is the
// one that matters for security: a POST accepted on a read route would give the
// route mutation-looking semantics it was designed not to have.
func TestGetOnlyRoutesAnswerMethodErrorOnPost(t *testing.T) {
	getOnly := []string{
		"/api/v1/clients/convergence",
		"/api/v1/diagnostics/timeline",
		"/api/v1/evidence",
		"/api/v1/incidents",
		"/api/v1/incidents/7",
		"/api/v1/incidents/7/host-evidence",
		"/api/v1/incidents/7/remote-probes",
	}
	for _, path := range getOnly {
		assertGate(t, Request{Method: "POST", Path: path},
			gate{family: FamilyMethodError, allowed: "GET"})
	}
}

// TestIngestIsTheOnlyPostWithoutTheBrowserSpine pins the single machine-auth
// exception. It asserts the negative too: every OTHER POST must carry the browser
// gates, so the exemption cannot spread by being copied onto a new route.
func TestIngestIsTheOnlyPostWithoutTheBrowserSpine(t *testing.T) {
	ingest := resolve(Request{Method: "POST", Path: RemoteIngestPath})
	if ingest.Family != FamilyIngest {
		t.Fatalf("ingest family = %q, want %q", ingest.Family, FamilyIngest)
	}
	// Framing and whitelist apply; none of the browser spine may.
	if ingest.Session || ingest.CSRF || ingest.StepUp || ingest.CrossOrigin {
		t.Fatalf("ingest carries a browser gate: %+v", ingest)
	}

	allPOST := []string{
		"/api/v1/login", "/api/v1/logout", "/api/v1/password",
		"/api/v1/whitelist", "/api/v1/whitelist/remove",
		"/api/v1/recovery/rotate", "/api/v1/session/activity", "/api/v1/step-up",
		"/api/v1/clients/export", "/api/v1/markers", "/api/v1/incidents/rearm",
	}
	for path := range MutationRoutes {
		allPOST = append(allPOST, path)
	}
	for path := range P6Routes {
		allPOST = append(allPOST, path)
	}
	for _, path := range allPOST {
		got := resolve(Request{Method: "POST", Path: path})
		if !got.CrossOrigin {
			t.Fatalf("%s does not carry the cross-origin gate", path)
		}
	}
}

// TestClientAddIsTheOnlyMutationWithoutStepUp pins the product contract. client.add
// is session + CSRF by design; delete, activate and deactivate retain step-up. A
// rule that derived step-up from "is a mutation" would silently drop it from the
// three that need it, and a rule that derived it from "is destructive" would be one
// refactor away from the same failure.
func TestClientAddIsTheOnlyMutationWithoutStepUp(t *testing.T) {
	assertGate(t, Request{Method: "POST", Path: "/api/v1/clients/add"},
		gate{family: FamilyMutation, session: true, csrf: true, crossOrigin: true,
			operation: "client.add"})

	for _, path := range []string{
		"/api/v1/clients/delete",
		"/api/v1/management/activate",
		"/api/v1/management/deactivate",
	} {
		assertGate(t, Request{Method: "POST", Path: path},
			gate{family: FamilyMutation, session: true, csrf: true, stepUp: true,
				crossOrigin: true, operation: MutationRoutes[path]})
	}
}

// TestProbeListIsTheOnlyP6WithoutStepUp pins the same distinction on the delivery
// family: probe.list is a read of enrolled probes, the other seven change state.
func TestProbeListIsTheOnlyP6WithoutStepUp(t *testing.T) {
	assertGate(t, Request{Method: "POST", Path: "/api/v1/clients/probes/list"},
		gate{family: FamilyP6, session: true, csrf: true, crossOrigin: true,
			operation: "probe.list"})

	for path, operation := range P6Routes {
		if operation == "probe.list" {
			continue
		}
		assertGate(t, Request{Method: "POST", Path: path},
			gate{family: FamilyP6, session: true, csrf: true, stepUp: true,
				crossOrigin: true, operation: operation})
	}
}

// TestLoginIsCrossOriginGatedButSessionFree pins login's position: it is behind the
// origin gate because a cross-site login POST is a login-CSRF vector, and outside
// the session/CSRF gates because neither a session nor a token exists yet.
func TestLoginIsCrossOriginGatedButSessionFree(t *testing.T) {
	assertGate(t, Request{Method: "POST", Path: "/api/v1/login"},
		gate{family: FamilyAuth, crossOrigin: true, operation: "login"})
}

// TestWhitelistAndPasswordTakeTheCallerAddress pins the Remote flag. Those two
// routes need the caller's address to decide what to change; a gate set that dropped
// the flag would hand them an empty address and change the wrong entry.
func TestWhitelistAndPasswordTakeTheCallerAddress(t *testing.T) {
	for _, path := range []string{
		"/api/v1/whitelist", "/api/v1/whitelist/remove", "/api/v1/password"} {
		got := resolve(Request{Method: "POST", Path: path})
		if !got.Remote {
			t.Fatalf("%s does not carry the remote flag", path)
		}
	}
}

// TestRecoveryIsTheOnlyWhitelistException pins the exact allowlist. It is expressed
// as a positive list of four paths plus a negative assertion on everything adjacent,
// because the failure mode is a prefix match that admits the whole tree.
func TestRecoveryIsTheOnlyWhitelistException(t *testing.T) {
	// The four recovery paths resolve as static: the WHITELIST exemption happens in
	// the pipeline before resolve, so the router's only knowledge of them is that
	// they are assets.
	for _, path := range []string{"/recovery", "/static/style.css",
		"/static/app.js", "/favicon.svg"} {
		assertGate(t, Request{Method: "GET", Path: path}, gate{family: FamilyStatic})
	}
	// The recovery API is POST, and a GET on it is a MISS rather than a method
	// error: the recovery surface has no GET API at all.
	assertGate(t, Request{Method: "GET", Path: "/api/v1/recovery"},
		gate{family: FamilyNotFound})

	// Everything adjacent to the exemption stays behind the whitelist.
	assertGate(t, Request{Method: "GET", Path: "/recovery/x"},
		gate{family: FamilyNotFound})
	assertGate(t, Request{Method: "GET", Path: "/static/other.css"},
		gate{family: FamilyNotFound})
	assertGate(t, Request{Method: "GET", Path: "/api/v1/snapshot"},
		gate{family: FamilyRead, session: true})
}

// TestRecoveryStaticSetIsASecondExplicitAllowlist pins that the recovery assets are
// their own map rather than a filter over StaticRoutes. Sharing one map would make
// the whitelist exemption invisible in the code: removing the exemption layer would
// change nothing observable, which is precisely the failure that would hide.
func TestRecoveryStaticSetIsASecondExplicitAllowlist(t *testing.T) {
	if len(RecoveryStaticRoutes) != 4 {
		t.Fatalf("recovery static routes = %d, want exactly 4",
			len(RecoveryStaticRoutes))
	}
	// The recovery shell is index.html; it must NOT gain a route of its own under a
	// different name, or the exemption would serve a file nobody listed.
	for path, name := range RecoveryStaticRoutes {
		if path == "/recovery" {
			if name != "index.html" {
				t.Fatalf("/recovery serves %q", name)
			}
			continue
		}
		if StaticRoutes[path] != name {
			t.Fatalf("%s serves %q but the static set says %q",
				path, name, StaticRoutes[path])
		}
	}
}

// TestNormalizePathIsTotal pins the normalisation the router matches on: the query
// string never participates in routing, and one trailing slash is not a different
// route.
func TestNormalizePathIsTotal(t *testing.T) {
	cases := map[string]string{
		"/api/v1/snapshot":     "/api/v1/snapshot",
		"/api/v1/snapshot?x=1": "/api/v1/snapshot",
		"/api/v1/snapshot/":    "/api/v1/snapshot",
		"/api/v1/snapshot//":   "/api/v1/snapshot",
		"/":                    "/",
		"/?x=1":                "/",
		// A trailing slash on the root must NOT become the empty string, or the
		// static set misses and the shell 404s.
		"/favicon.svg?a=b": "/favicon.svg",
	}
	for raw, want := range cases {
		if got := NormalizePath(raw); got != want {
			t.Fatalf("NormalizePath(%q) = %q, want %q", raw, got, want)
		}
	}
}

// TestResolveNormalisesTheTarget pins that resolve APPLIES the normalisation rather
// than trusting the caller to. This is a separate assertion from the one above
// because every other test in this file passes a path that is already normalised --
// so a resolve that matched the raw target would still satisfy them, and a query
// string would silently become part of the route key.
func TestResolveNormalisesTheTarget(t *testing.T) {
	already := gate{family: FamilyRead, session: true}
	assertGate(t, Request{Method: "GET", Path: "/api/v1/snapshot?limit=1"}, already)
	assertGate(t, Request{Method: "GET", Path: "/api/v1/snapshot/"}, already)
	assertGate(t, Request{Method: "GET", Path: "/api/v1/snapshot//"}, already)
	// The root keeps its slash, so the shell route still matches through resolve.
	assertGate(t, Request{Method: "GET", Path: "/?x=1"}, gate{family: FamilyStatic})
}

// TestUnknownRoutesAreNotFound pins the fallthrough for the two implemented
// methods, including paths that merely resemble a real family. Unknown VERBS are a
// different answer -- see TestUnimplementedVerbsAnswerMethodErrorNotNotFound -- so
// they are deliberately absent from this table.
func TestUnknownRoutesAreNotFound(t *testing.T) {
	for _, request := range []Request{
		{Method: "GET", Path: "/nope"},
		{Method: "GET", Path: "/api/v1"},
		{Method: "GET", Path: "/api/v1/nope"},
		{Method: "GET", Path: "/api/v1/clients/nope"},
		{Method: "GET", Path: "/api/v1/incidents/nope"},
		{Method: "POST", Path: "/api/v1/nope"},
		{Method: "POST", Path: "/api/v1/clients"},
	} {
		got := resolve(request)
		if got.Family != FamilyNotFound {
			t.Fatalf("%s %s resolved to %q, want not_found",
				request.Method, request.Path, got.Family)
		}
	}
}

// TestUnimplementedVerbsAnswerMethodErrorNotNotFound pins the oracle's actual shape:
// every verb the dashboard does not implement aliases to one handler answering
// 405 + `Allow: GET, POST`, for EVERY path including ones that are not routes.
//
// The uniform answer is the security property, not a convenience. If some paths
// answered 404 and others 405, the verb would become a route-table probe: a caller
// could map the surface by watching which verb errors were "route-shaped". One
// answer for everything says only what the surface does implement.
func TestUnimplementedVerbsAnswerMethodErrorNotNotFound(t *testing.T) {
	for _, method := range []string{"PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
		"TRACE", "CONNECT", ""} {
		for _, path := range []string{"/", "/recovery", "/api/v1/snapshot",
			"/api/v1/clients", "/api/v1/clients/add", "/api/v1/login",
			RemoteIngestPath, "/api/v1/incidents/7", "/nope", "/api/v1/nope"} {
			assertGate(t, Request{Method: method, Path: path},
				gate{family: FamilyMethodError, allowed: SupportedMethods})
		}
	}
}

// TestAllowHeaderIsTheTwoImplementedVerbs pins the constant itself. It is asserted
// here rather than only through the route table because it also appears on the
// GET-only and POST-only closures, where a narrowed Allow would wrongly tell a
// browser that GET is the only verb the whole surface supports.
func TestAllowHeaderIsTheTwoImplementedVerbs(t *testing.T) {
	if SupportedMethods != "GET, POST" {
		t.Fatalf("SupportedMethods = %q, want %q", SupportedMethods, "GET, POST")
	}
}

// TestRouteInventoriesAreClosed pins the counts. They are the numbers a reviewer
// checks against `monitor-v2/web/server.py`, so they are asserted here rather than
// left to be re-counted by hand.
func TestRouteInventoriesAreClosed(t *testing.T) {
	if len(MutationRoutes) != 4 {
		t.Fatalf("mutation routes = %d, want 4", len(MutationRoutes))
	}
	if len(P6Routes) != 8 {
		t.Fatalf("P6 routes = %d, want 8", len(P6Routes))
	}
	if len(StaticRoutes) != 4 {
		t.Fatalf("static routes = %d, want 4", len(StaticRoutes))
	}
	if len(ContentTypes) != 4 {
		t.Fatalf("content types = %d, want 4", len(ContentTypes))
	}
}

// TestNoRouteAppearsInTwoInventories pins that the closed sets do not overlap. An
// overlap would make the answer depend on which map was consulted first, which is
// exactly the kind of ambiguity that turns a gate into a coin flip.
func TestNoRouteAppearsInTwoInventories(t *testing.T) {
	seen := map[string]string{}
	record := func(name string, paths []string) {
		for _, path := range paths {
			if previous, ok := seen[path]; ok {
				t.Fatalf("%s appears in both %s and %s", path, previous, name)
			}
			seen[path] = name
		}
	}
	keys := func(m map[string]string) []string {
		out := make([]string, 0, len(m))
		for key := range m {
			out = append(out, key)
		}
		return out
	}
	record("mutation", keys(MutationRoutes))
	record("p6", keys(P6Routes))
	record("static", keys(StaticRoutes))

	// The ingest path and the mutation set must also stay disjoint: the ingest
	// route's machine-auth exemption is keyed on the path being absent from every
	// browser family.
	if _, ok := MutationRoutes[RemoteIngestPath]; ok {
		t.Fatalf("the ingest path is a mutation route")
	}
	if _, ok := P6Routes[RemoteIngestPath]; ok {
		t.Fatalf("the ingest path is a P6 route")
	}
}

// TestSecurityHeadersAreTheReviewedSet pins the header list. A response without
// CSP or nosniff is a document the browser will happily interpret, including a
// refusal body.
func TestSecurityHeadersAreTheReviewedSet(t *testing.T) {
	want := map[string]string{
		"Content-Security-Policy": "default-src 'self'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
	}
	if len(SecurityHeaders) != len(want) {
		t.Fatalf("security headers = %d, want %d", len(SecurityHeaders), len(want))
	}
	for _, pair := range SecurityHeaders {
		expected, ok := want[pair[0]]
		if !ok {
			t.Fatalf("unexpected security header %q", pair[0])
		}
		if pair[1] != expected {
			t.Fatalf("%s = %q, want %q", pair[0], pair[1], expected)
		}
	}
}

// TestMethodNotAllowedBodyIsTheOracleShape pins the 405 body verbatim. It is a
// literal rather than a marshalled struct because the oracle compares bodies
// byte for byte, and a struct would drift the moment a field is added.
func TestMethodNotAllowedBodyIsTheOracleShape(t *testing.T) {
	if methodNotAllowedBody != `{"error": "method not allowed"}` {
		t.Fatalf("body = %s", methodNotAllowedBody)
	}
}
