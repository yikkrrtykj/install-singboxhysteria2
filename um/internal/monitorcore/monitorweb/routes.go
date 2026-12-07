// Package monitorweb is the VPS-local Monitor's HTTP surface.
//
// It is the Go counterpart of `monitor-v2/web/server.py`. The package is
// deliberately narrow: it decides WHICH handler answers, in WHAT order the gates
// run, and what a request that matches nothing gets. The handlers themselves are
// thin projections over the runtime, because everything worth testing about this
// surface is dispatch, not rendering.
//
// Three ordering facts are load-bearing here, and each one is a fact that looks
// like an implementation detail until it is wrong:
//
//  1. POST body framing runs BEFORE every other gate -- before the recovery
//     exemption, before the source whitelist, before the session check. A request
//     whose declared body is untrusted cannot be allowed to reach a gate that
//     would otherwise return an answer, because the answer would be written to a
//     connection whose remaining bytes are not where the server thinks they are.
//
//  2. The recovery flow is the SINGLE whitelist exception, and it is an EXACT
//     allowlist rather than a prefix. Everything else -- including GET / and the
//     whole /api/v1 family -- answers 403 to a locked-out caller, because a
//     wildcard recovery exception is how a lockout becomes a bypass.
//
//  3. The machine-ingest route sits after framing and whitelist but BEFORE the
//     browser cross-origin / session / CSRF spine. It is the only POST route with
//     a machine-auth exception, and it is reached by exact-path dispatch rather
//     than by falling through the browser gates: a probe has no cookie, no CSRF
//     token and no origin, and asking it for one would refuse every sample.
//
// A route that exists but is called with the wrong method answers 405 with the
// allowed method, never 404. The distinction matters to anything probing the
// surface: 404 says "there is no such endpoint", 405 says "there is, and you used
// it wrong". Answering 404 for the method error would make a live endpoint look
// absent, which is how a deployment gets debugged in the wrong direction.
package monitorweb

import (
	"net/url"
	"strconv"
	"strings"
)

// Body ceilings. The global ceiling and the ingest ceiling are DIFFERENT
// numbers on purpose: 64 KiB is the framing bound for every route, 16 KiB is the
// machine-ingest contract the agent enforces on its own encoded body. A single
// shared constant would let a browser POST claim four times the payload the probe
// wire accepts, or would silently tighten the browser routes to the probe's bound.
const (
	// MaxBodyBytes is the framing bound for every POST route.
	MaxBodyBytes = 65536
	// IngestMaxBody is the machine-ingest route's own cap (exactly 16 KiB).
	IngestMaxBody = 16 * 1024
)

// RemoteIngestPath is the single machine-ingest route. It is one frozen
// definition rather than a literal repeated in the dispatcher and the handler.
const RemoteIngestPath = "/api/v1/remote-probes/ingest"

// IngestOperation is the dispatcher operation of the machine-ingest route.
//
// The handler is stored under HandlerKey(Gated{Family: FamilyIngest, Operation:
// IngestOperation}), so the dispatcher and the mount MUST use this one constant.
// They disagreed once: the dispatcher keyed the route as "ingest:remote.ingest"
// while the surface mounted "ingest", and every CONFIGURED ingest answered 503
// "not available" (the DARK path hid it behind the pipeline's 404). It is exported
// so the surface and its tests cannot spell the key independently again.
const IngestOperation = "remote.ingest"

// RecoveryPath is the recovery API's single route.
//
// It is the second half of the SINGLE whitelist exception: a locked-out operator has
// to be able to reach the recovery shell AND submit the recovery key without already
// being on the whitelist. Everything else -- including the rest of `/api/v1` -- stays
// behind the whitelist gate.
const RecoveryPath = "/api/v1/recovery"

// StreamPath is the dashboard's server-sent-events route.
//
// It is a read route whose answer is a stream rather than a document, so it is handed
// to the pipeline's stream writer after the session gate instead of to a handler that
// returns a Response.
const StreamPath = "/api/v1/stream"

// The closed error tokens the INGEST route answers with. The probe wire's response
// vocabulary is published and one-token answers are what it documents.
const (
	ErrBadFraming       = "invalid_framing"
	ErrPayloadTooLarge  = "payload_too_large"
	ErrUnsupportedMedia = "unsupported_media_type"
)

// The BROWSER framing gate's answer texts.
//
// These are sentences, and that is the oracle's shape rather than an oversight: the
// browser framing gate predates the machine-ingest contract and answers in the same
// human-readable style as the rest of the browser surface, while the ingest route
// answers in the probe wire's closed token vocabulary. The two vocabularies are kept
// apart on purpose -- unifying them would change what an existing caller sees, and a
// wire response is not a place to improve consistency.
//
// They are also not free text: each is a CONSTANT, so a refusal can never carry a
// header value, a length or exception detail into the response.
const (
	MessageChunkedUnsupported = "Transfer-Encoding is not supported"
	MessageMalformedLength    = "malformed Content-Length"
	MessageBodyTooLarge       = "request body too large"
)

// MutationRoute names one of the four privileged mutation operations of rev5 §7.
//
// The route-to-operation map is a closed set: an operation that is not a key in it
// cannot be dispatched, which is what keeps the management surface from growing a
// route nobody reviewed.
var MutationRoutes = map[string]string{
	"/api/v1/management/activate":   "management.activate",
	"/api/v1/management/deactivate": "management.deactivate",
	"/api/v1/clients/add":           "client.add",
	"/api/v1/clients/delete":        "client.delete",
}

// P6Routes names the eight client-delivery operations.
var P6Routes = map[string]string{
	"/api/v1/clients/probes/list":    "probe.list",
	"/api/v1/clients/probes/enroll":  "probe.enroll",
	"/api/v1/clients/probes/revoke":  "probe.revoke",
	"/api/v1/clients/probes/resume":  "probe.resume",
	"/api/v1/clients/bundle":         "client.bundle",
	"/api/v1/clients/windows":        "windows.download",
	"/api/v1/clients/windows-bundle": "windows.bundle",
	"/api/v1/clients/quality-bundle": "quality.bundle",
}

// StaticRoutes is the closed asset set the dashboard shell needs.
var StaticRoutes = map[string]string{
	"/":                 "index.html",
	"/static/style.css": "style.css",
	"/static/app.js":    "app.js",
	"/favicon.svg":      "favicon.svg",
}

// RecoveryStaticRoutes is the recovery shell's own asset set.
//
// It is a SEPARATE map from StaticRoutes on purpose. The recovery shell is the one
// surface that answers a caller the whitelist has already refused, so its reachable
// assets are a distinct security decision and must not be read as "the static set
// happens to be served to everyone". Folding `/recovery` into StaticRoutes would make
// the exemption look like an ordinary asset route, and the day the exemption layer
// is removed nothing would change -- which is exactly the failure that would hide.
//
// `/recovery` maps to index.html by name rather than by path join: the served file
// name never derives from the request.
var RecoveryStaticRoutes = map[string]string{
	"/recovery":         "index.html",
	"/static/style.css": "style.css",
	"/static/app.js":    "app.js",
	"/favicon.svg":      "favicon.svg",
}

// MaxRouteIDDigits bounds the incident route id. Nine digits is far beyond any rowid
// this surface can produce, and the bound is what keeps a caller from making the
// server parse an arbitrarily long number.
const MaxRouteIDDigits = 9

// ParsePositiveID is the bounded ASCII-decimal positive id, or ok=false.
//
// It is TOTAL: no input reaches an error path, because malformed user input must
// never arrive at the internal-error handler. Four rules, all of them refusals:
// only ASCII 0-9 (so "١٢٣" and " 7" and "+7" are not ids), at most nine digits, a
// positive value, and a round trip -- the value's own decimal rendering must be the
// input itself.
//
// The round trip is what rejects "007" and "00" rather than quietly normalising
// them. Without it, two different URLs would name the same incident row, which makes
// access logs, referrers and caches disagree about which resource was touched. It is
// also the oracle's exact test (`id_text == str(incident_id)`), and it composes with
// the digit bound instead of duplicating it: a leading zero is a spelling defect, and
// the length bound is a parse bound, so each rule keeps its own job.
func ParsePositiveID(raw string) (int64, bool) {
	if raw == "" || len(raw) > MaxRouteIDDigits {
		return 0, false
	}
	var value int64
	for index := 0; index < len(raw); index++ {
		character := raw[index]
		if character < '0' || character > '9' {
			return 0, false
		}
		value = value*10 + int64(character-'0')
	}
	if value < 1 {
		return 0, false
	}
	if strconv.FormatInt(value, 10) != raw {
		// Non-canonical: leading zeros. Refused rather than normalised.
		return 0, false
	}
	return value, true
}

// ContentTypes is the closed extension-to-type map. An extension that is not a key
// here is never served: a static handler that guesses a media type from a file name
// is how a file becomes an XSS vector.
var ContentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".js":   "application/javascript; charset=utf-8",
	".svg":  "image/svg+xml",
}

// SecurityHeaders are sent on every response, including refusals. A refusal that
// omits them is still a document the browser may render.
var SecurityHeaders = [][2]string{
	{"Content-Security-Policy", "default-src 'self'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"X-Frame-Options", "DENY"},
}

// NormalizePath reduces a request target to the path the router matches on.
//
// The query string is dropped rather than matched, because every route in this
// surface is addressed by path alone and a query parameter that could change which
// handler runs would be a second, unreviewed routing table. A single trailing slash
// is removed so `/favicon.svg/` and `/favicon.svg` are one route; the root stays
// `/` rather than becoming empty.
func NormalizePath(rawPath string) string {
	path := rawPath
	if parsed, err := url.Parse(rawPath); err == nil {
		path = parsed.Path
	}
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
		if path == "" {
			path = "/"
		}
	}
	return path
}

// SupportedMethods is the exact `Allow` value for every method-closure answer,
// including the verbs the dashboard does not implement at all.
//
// It is one constant rather than a per-route string for the two places it is used:
// a POST on a GET-only route, and a PUT/DELETE/PATCH/HEAD/OPTIONS/TRACE/CONNECT on
// anything. The oracle expresses the second case by aliasing every unimplemented verb
// to one handler, which keeps the answer from drifting per verb; this constant is
// what makes that shape expressible in a table-driven router.
const SupportedMethods = "GET, POST"

// methodNotAllowedBody is the 405 body. It is the oracle's exact single-key
// document: the allowed method travels in the `Allow` header, not in the body, so a
// caller that reads either one gets the same answer and neither one drifts.
const methodNotAllowedBody = `{"error": "method not allowed"}`

// Route family names, used by the dispatch table and by the tests that assert the
// gate order. They are strings rather than an enum so a failed assertion prints
// something a reader can act on.
const (
	FamilyStatic      = "static"
	FamilyRecovery    = "recovery"
	FamilySession     = "session"
	FamilyRead        = "read"
	FamilyIngest      = "ingest"
	FamilyAuth        = "auth"
	FamilyMutation    = "mutation"
	FamilyP6          = "p6"
	FamilyMethodError = "method_error"
	FamilyNotFound    = "not_found"
)

// Gated is the suffix a request passes through, in order. The dispatcher returns
// one of these so the gate runner knows what to demand; naming them makes the
// order assertable instead of implicit in the shape of an if-chain.
type Gated struct {
	Family string
	// Session is true when the route requires an authenticated session.
	Session bool
	// CSRF is true when the route requires the CSRF token. Every POST that
	// changes state requires it; the login route does not, because there is no
	// session to bind the token to yet.
	CSRF bool
	// StepUp is true when the route requires a fresh step-up assertion. It is
	// never inferred from Session or CSRF: the four mutation routes and the
	// delivery routes differ in exactly this dimension, and a rule that derived
	// one from the others would silently drop step-up from a route that needs it.
	StepUp bool
	// Remote is true when the route additionally requires the caller to be
	// remote-aware (the whitelist and password routes take the caller's address).
	Remote bool
	// CrossOrigin is true when the browser cross-origin gate applies. It is false
	// for the ingest route, which is a machine caller with no origin, and true for
	// every other POST including login.
	CrossOrigin bool
	// AllowedMethod is set for a method-closure answer ("this route exists, and
	// its method is X").
	AllowedMethod string
	// Operation names the closed operation for mutation and P6 families.
	Operation string
	// IncidentID is the parsed route id for the incident read family. It is a
	// parsed INTEGER rather than the raw text so nothing downstream re-parses it: a
	// second parse is a second opinion about what the id is, and the two can
	// disagree.
	IncidentID int64
}

// crossOriginExempt is the single POST route that skips the browser spine.
//
// It is expressed as an explicit check in the dispatcher rather than as a field on
// a route entry, because the exemption is exactly one path and a data-driven
// exception would let the next route added to a table inherit it by accident.
func crossOriginExempt(path string) bool { return path == RemoteIngestPath }
