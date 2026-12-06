package monitorweb

// The dispatch table.
//
// This file is the whole route inventory expressed as code, and it is written as a
// table rather than as nested conditionals for one reason: the inventory is the thing
// that has to be reviewable against `monitor-v2/web/server.py`, and a reader can
// diff a table against a list of `if path == ...` lines far more reliably than
// against an if-tree.
//
// The table is consulted AFTER the gates the caller cannot skip -- framing, the
// recovery exemption and the source whitelist -- and BEFORE any per-route gate. That
// split is why `resolve` returns a `Gated` rather than performing the checks: the
// order in which gates run is a property of the request pipeline, not of the route.

import "strings"

// Request is what the dispatcher needs to know about a request. It is a small
// value type rather than an *http.Request so the dispatcher has no opinion about
// a transport, and so a test can assert dispatch without constructing one.
type Request struct {
	Method string
	// Path is the RAW request target. NormalizePath is applied here rather than by
	// the caller, so a route can never be matched against an unnormalised path.
	Path string
}

// resolve maps a request to the gate set that answers it.
//
// Order inside resolve matters and mirrors the oracle's _route_get / _route_post:
// the static set is checked before anything else, then the closed read family, then
// the method-closure answers for POST-only routes, then the two mutation families.
// A path that is a member of P6Routes is checked after MUTATION_ROUTES so a route
// accidentally listed in both resolves to the mutation family -- which demands the
// stronger gate -- rather than to whatever the map iteration reached first.
//
// A method the surface routes nowhere answers METHOD ERROR with `Allow: GET, POST`,
// for every path -- including paths that are not routes at all. That is the oracle's
// shape (`do_PUT` and every other verb alias straight to `_method_not_allowed`), and
// the uniform answer is the point: a caller who used a verb the dashboard does not
// implement learns the two verbs it does implement, and learns nothing about which
// paths exist. Answering 404 for some of those and 405 for others would make the verb
// error a probe for the route table.
func resolve(request Request) Gated {
	path := NormalizePath(request.Path)
	switch request.Method {
	case "GET":
		return resolveGet(path)
	case "POST":
		return resolvePost(path)
	}
	return Gated{Family: FamilyMethodError, AllowedMethod: SupportedMethods}
}

func resolveGet(path string) Gated {
	if _, ok := StaticRoutes[path]; ok {
		return Gated{Family: FamilyStatic}
	}
	// The recovery shell's assets resolve as static too. The WHITELIST exemption is
	// the pipeline's business, not the router's: by the time a request is resolved,
	// the exemption has already been applied or refused.
	if _, ok := RecoveryStaticRoutes[path]; ok {
		return Gated{Family: FamilyStatic}
	}

	switch path {
	case "/api/v1/session":
		// The session probe is the one API route with no session gate: it exists to
		// tell an unauthenticated caller who they are (usually "nobody"), and
		// requiring a session to ask would make it useless to the login page.
		return Gated{Family: FamilySession}
	case "/api/v1/snapshot":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/stream":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/whitelist":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/management/status":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/clients":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/evidence":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/markers":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/incidents":
		return Gated{Family: FamilyRead, Session: true}
	case "/api/v1/clients/convergence", "/api/v1/diagnostics/timeline":
		// Both are READ routes whose POST form is the method error. Listing them
		// here as well as in the POST-only switch below is the whole asymmetry: the
		// method, not the path, decides which answer is correct.
		return Gated{Family: FamilyRead, Session: true}
	}

	// The method-closure answers for POST-only routes.
	switch path {
	case "/api/v1/clients/export", "/api/v1/session/activity", "/api/v1/incidents/rearm":
		return Gated{Family: FamilyMethodError, AllowedMethod: "POST"}
	}
	if _, ok := P6Routes[path]; ok {
		return Gated{Family: FamilyMethodError, AllowedMethod: "POST"}
	}

	// The incident sub-family. Each suffix is checked with its EXACT spelling, and
	// the bare-id form is tried last so `/api/v1/incidents/rearm` is never parsed as
	// an id (it is a method error, handled above) and `/api/v1/incidents/7/rearm` is
	// not a route at all.
	//
	// A suffix that is not a canonical positive id answers NOT FOUND, not a read:
	// invalid SYNTAX and a valid-but-missing id deliberately share the same closed
	// answer, because the route must never confirm whether an arbitrary number
	// names a row.
	if rest, ok := strings.CutPrefix(path, "/api/v1/incidents/"); ok {
		if rest == "rearm" {
			return Gated{Family: FamilyMethodError, AllowedMethod: "POST"}
		}
		switch {
		case strings.HasSuffix(rest, "/host-evidence"):
			if id, ok := ParsePositiveID(strings.TrimSuffix(rest, "/host-evidence")); ok {
				return Gated{Family: FamilyRead, Session: true, IncidentID: id}
			}
			return Gated{Family: FamilyNotFound}
		case strings.HasSuffix(rest, "/remote-probes"):
			if id, ok := ParsePositiveID(strings.TrimSuffix(rest, "/remote-probes")); ok {
				return Gated{Family: FamilyRead, Session: true, IncidentID: id}
			}
			return Gated{Family: FamilyNotFound}
		}
		if id, ok := ParsePositiveID(rest); ok {
			return Gated{Family: FamilyRead, Session: true, IncidentID: id}
		}
		return Gated{Family: FamilyNotFound}
	}

	return Gated{Family: FamilyNotFound}
}

func resolvePost(path string) Gated {
	// The machine-ingest route is dispatched FIRST, before the browser spine. It is
	// the only POST with a machine-auth exception, and it is recognised by exact
	// path so nothing can acquire the exemption by resembling it.
	if path == RemoteIngestPath {
		return Gated{Family: FamilyIngest, Operation: "remote.ingest"}
	}

	switch path {
	case "/api/v1/login":
		// Login is cross-origin gated but session-free: there is no session to
		// authenticate against, and requiring CSRF here would demand a token the
		// login page has not been issued yet.
		return Gated{Family: FamilyAuth, CrossOrigin: true, Operation: "login"}
	case "/api/v1/logout":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Operation: "logout"}
	case "/api/v1/password":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Remote: true, Operation: "password"}
	case "/api/v1/whitelist":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Remote: true, Operation: "whitelist.add"}
	case "/api/v1/whitelist/remove":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Remote: true, Operation: "whitelist.remove"}
	case "/api/v1/recovery/rotate":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Operation: "recovery.rotate"}
	case "/api/v1/session/activity":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Operation: "session.activity"}
	case "/api/v1/step-up":
		return Gated{Family: FamilyAuth, Session: true, CSRF: true, CrossOrigin: true,
			Operation: "step-up"}
	}

	// The mutation family. client.add is the ONE operation that is not step-up:
	// that is a product contract, not an oversight, and it is expressed here as an
	// explicit carve-out rather than as a default, so adding a route cannot inherit
	// the weaker gate by omission.
	if operation, ok := MutationRoutes[path]; ok {
		if operation == "client.add" {
			return Gated{Family: FamilyMutation, Session: true, CSRF: true,
				CrossOrigin: true, Operation: operation}
		}
		return Gated{Family: FamilyMutation, Session: true, CSRF: true, StepUp: true,
			CrossOrigin: true, Operation: operation}
	}

	if path == "/api/v1/clients/export" {
		return Gated{Family: FamilyMutation, Session: true, CSRF: true, StepUp: true,
			CrossOrigin: true, Operation: "client.export"}
	}

	if operation, ok := P6Routes[path]; ok {
		if operation == "probe.list" {
			return Gated{Family: FamilyP6, Session: true, CSRF: true,
				CrossOrigin: true, Operation: operation}
		}
		return Gated{Family: FamilyP6, Session: true, CSRF: true, StepUp: true,
			CrossOrigin: true, Operation: operation}
	}

	// The two operator mutations added with the incidents surface. Both take the
	// full step-up chain.
	switch path {
	case "/api/v1/markers":
		return Gated{Family: FamilyMutation, Session: true, CSRF: true, StepUp: true,
			CrossOrigin: true, Operation: "marker.add"}
	case "/api/v1/incidents/rearm":
		return Gated{Family: FamilyMutation, Session: true, CSRF: true, StepUp: true,
			CrossOrigin: true, Operation: "incident.rearm"}
	}

	// Method-closure for the GET-only read family: a POST on one of these is a
	// method error, never a silent 404, and never a mutation-shaped answer.
	switch path {
	case "/api/v1/clients/convergence", "/api/v1/diagnostics/timeline",
		"/api/v1/evidence":
		return Gated{Family: FamilyMethodError, AllowedMethod: "GET"}
	}
	if path == "/api/v1/incidents" || strings.HasPrefix(path, "/api/v1/incidents/") {
		return Gated{Family: FamilyMethodError, AllowedMethod: "GET"}
	}

	return Gated{Family: FamilyNotFound}
}
