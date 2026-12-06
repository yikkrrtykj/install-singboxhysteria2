package monitorweb

// The request pipeline.
//
// This is the part that turns a dispatch decision into an answer. It owns the gate
// ORDER, the response discipline (security headers, no-store, closed JSON), and the
// static serving rules. Handlers are injected, so this file has no opinion about what
// a snapshot contains -- only about who is allowed to ask for one.
//
// The order is the oracle's and every step is a refusal that happens before the next:
//
//	1. framing          (POST only; closes the connection on refusal)
//	2. recovery         (the SINGLE whitelist exception)
//	3. whitelist        (source address)
//	4. dispatch         (route table -> gate set)
//	5. method closure   (405 + Allow)
//	6. cross-origin     (POST only, never for ingest)
//	7. session
//	8. CSRF
//	9. step-up
//	10. handler
//
// Steps 6-9 are driven by the Gated value rather than by the path, which is what keeps
// a route from acquiring a weaker gate by being added to a family. The dispatcher says
// what a route NEEDS; this file only says what order to check it in.

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Handler answers one dispatched request.
//
// It receives the resolved gate set so a handler can read the parsed incident id
// without re-parsing the path, and the caller's address because the whitelist and
// password routes need it. It returns a Response rather than writing, which is what
// lets every test assert status and body without a socket.
type Handler func(request *Inbound, gate Gated) Response

// Response is one answer: status, JSON payload, and any extra headers (Set-Cookie,
// Retry-After, Allow).
type Response struct {
	Status  int
	Payload any
	Headers [][2]string
}

// Inbound is what a handler sees of a request. It deliberately does not expose the
// raw *http.Request: a handler that could reach the transport could read a header the
// pipeline already refused, or write a response the pipeline did not sanitise.
type Inbound struct {
	Method string
	Path   string
	Remote string
	// Query is the parsed query string. It is passed through because every handler
	// that takes parameters reads them from here, and a handler that re-parsed the
	// request target would be a second opinion about the URL.
	Query url.Values
	// Body is the request body, already bounded by the framing gate. It is nil for
	// a route that takes none.
	Body []byte
	// Session is the authenticated session, or nil. It is set by the pipeline after
	// the session gate, so a handler cannot see a session the gate refused.
	Session *Session
	// StepUp is true when a fresh step-up assertion was verified for this request.
	StepUp bool
	// CSRF is the token the request presented, kept for the handlers that rotate
	// it. It is empty when the route does not take one.
	CSRF string
}

// Session is the minimum a handler needs from an authenticated session. It is an
// interface-free struct so the pipeline does not depend on the auth package.
type Session struct {
	Token     string
	CSRFToken string
	// Remote is the address the session was created from, when the deployment
	// binds sessions to an address.
	Remote string
}

// Deps is everything the pipeline needs. Every field is a function rather than a
// concrete type, so this package stays free of the auth, history and broker packages
// and a test can supply one-line fakes.
type Deps struct {
	// Static serves the dashboard shell. nil answers 404 for every asset, which is
	// the honest answer for a binary started without a static directory.
	Static fs.FS

	// Allowed reports whether a source address may reach anything at all.
	Allowed func(remote string) bool

	// SessionFrom resolves the session cookie. nil means "no auth plane": every
	// session-gated route answers 503 rather than 401, because a monitor without
	// authentication is misconfigured, not forbidden.
	SessionFrom func(token string) *Session

	// CheckCSRF verifies the presented token against the session.
	CheckCSRF func(session *Session, token string) bool

	// CheckStepUp verifies a fresh step-up assertion for the session.
	CheckStepUp func(session *Session) bool

	// Handlers maps a family+operation to its handler. A missing entry answers 503
	// with a closed token, so an unmounted plane is visible as "not available"
	// rather than as a 404 that reads like a missing route.
	Handlers map[string]Handler

	// Version is echoed by the session endpoint.
	Version string
	// RemoteMode decides the Secure flag on the session cookie.
	RemoteMode bool
}

// Server is the HTTP surface. It is safe for concurrent use: it holds only the
// injected dependencies, which are themselves required to be safe.
type Server struct {
	deps Deps
}

// NewServer builds a surface. A nil Deps.Allowed denies every source, which is the
// fail-closed default: an unconfigured whitelist must not mean "everyone".
func NewServer(deps Deps) *Server {
	if deps.Allowed == nil {
		deps.Allowed = func(string) bool { return false }
	}
	if deps.Handlers == nil {
		deps.Handlers = map[string]Handler{}
	}
	return &Server{deps: deps}
}

// HandlerKey is the lookup key for a dispatched request: family, plus the operation
// when the family has one.
func HandlerKey(gate Gated) string {
	if gate.Operation == "" {
		return gate.Family
	}
	return gate.Family + ":" + gate.Operation
}

// ServeHTTP runs the pipeline.
func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	header := func(name string) (string, bool) {
		values := request.Header.Values(name)
		if len(values) == 0 {
			return "", false
		}
		return values[0], true
	}

	// 1. Framing, before every other gate.
	if refusal := FramingErrorFor(request.Method, header); refusal != nil {
		// The connection is not reusable: the body length was not trusted, so the
		// next bytes on it are not a request line this server can locate.
		writer.Header().Set("Connection", "close")
		s.writeJSON(writer, refusal.Status, map[string]string{"error": refusal.Message})
		return
	}

	path := NormalizePath(request.URL.RequestURI())
	remote := remoteHost(request.RemoteAddr)

	// 2. The recovery exemption, before the whitelist.
	if s.serveRecovery(writer, request, path) {
		return
	}

	// 3. The source whitelist.
	if !s.deps.Allowed(remote) {
		s.writeJSON(writer, 403,
			map[string]string{"error": "forbidden: source address is not whitelisted"})
		return
	}

	// 4. Dispatch.
	gate := resolve(Request{Method: request.Method, Path: path})

	// 5. Method closure. 405 + Allow, and the connection is not reused: the method's
	// semantics were not interpreted, so the body (if any) was not consumed.
	switch gate.Family {
	case FamilyStatic:
		s.serveStatic(writer, StaticRoutes[path])
		return
	case FamilyMethodError:
		writer.Header().Set("Allow", gate.AllowedMethod)
		writer.Header().Set("Connection", "close")
		s.writeRawJSON(writer, 405, methodNotAllowedBody)
		return
	case FamilyNotFound:
		s.writeJSON(writer, 404, map[string]string{"error": "not found"})
		return
	}

	// 6. Cross-origin, for every POST that is not the machine-ingest route.
	if request.Method == "POST" && gate.CrossOrigin && s.foreignOrigin(request) {
		s.writeJSON(writer, 403,
			map[string]string{"error": "cross-origin request rejected"})
		return
	}

	// 7. Session.
	//
	// The lookup runs for EVERY session-family request, including the probe that
	// enforces nothing. That is the one route whose whole answer is "is there a
	// session", so a pipeline that only resolved a session when it was about to
	// demand one would have the probe report every caller as anonymous. The gate
	// below decides what happens when the lookup came back empty.
	inbound := &Inbound{Method: request.Method, Path: path, Remote: remote,
		Query: request.URL.Query()}
	session, presented := s.resolveSession(request)
	inbound.Session = session
	if gate.Session {
		if s.deps.SessionFrom == nil {
			// No auth plane at all. 503, not 401: there is no credential that would
			// work, so inviting the caller to authenticate would be a lie.
			s.writeJSON(writer, 503,
				map[string]string{"error": "authentication not configured"})
			return
		}
		if session == nil {
			if presented {
				// An expired or revoked token. The cookie is cleared so the browser
				// stops presenting a credential the server will never accept again.
				writer.Header().Add("Set-Cookie", s.clearCookie())
			}
			s.writeJSON(writer, 401, map[string]string{"error": "authentication required"})
			return
		}
	}

	// 8. CSRF.
	if gate.CSRF {
		token := request.Header.Get("X-CSRF-Token")
		if inbound.Session == nil || s.deps.CheckCSRF == nil ||
			!s.deps.CheckCSRF(inbound.Session, token) {
			s.writeJSON(writer, 403, map[string]string{"error": "csrf token required"})
			return
		}
		inbound.CSRF = token
	}

	// 9. Step-up.
	if gate.StepUp {
		if s.deps.CheckStepUp == nil || !s.deps.CheckStepUp(inbound.Session) {
			// 403 with a closed token: the caller is authenticated, so 401 would
			// send them back to the login page for a credential they already have.
			s.writeJSON(writer, 403, map[string]string{"error": "step-up required"})
			return
		}
		inbound.StepUp = true
	}

	// The ingest route applies its own narrower framing after the gates it shares
	// with nothing else: a probe is authenticated by its signature, not by a
	// session, so it cannot be checked by steps 6-9.
	if gate.Family == FamilyIngest {
		if refusal := IngestFramingError(request.Proto, header); refusal != nil {
			if refusal.CloseConnection {
				writer.Header().Set("Connection", "close")
			}
			s.writeJSON(writer, refusal.Status,
				map[string]string{"error": refusal.Message})
			return
		}
	}

	// The body is read only after every gate that could refuse it has run, and only
	// up to the length the framing gate authorised.
	body, ok := s.readBody(writer, request, gate)
	if !ok {
		return
	}
	inbound.Body = body

	// 10. The handler.
	handler, found := s.deps.Handlers[HandlerKey(gate)]
	if !found {
		// An unmounted plane. 503 rather than 404: the route exists and was
		// reviewed, and answering "not found" would make a missing wiring look like
		// a missing endpoint.
		s.writeJSON(writer, 503, map[string]string{"error": "not available"})
		return
	}
	response := handler(inbound, gate)
	for _, pair := range response.Headers {
		writer.Header().Add(pair[0], pair[1])
	}
	s.writeJSON(writer, response.Status, response.Payload)
}

// resolveSession resolves the presented cookie without deciding anything.
//
// It answers (session, presented): a presented cookie whose value resolves to nil is
// an expired or revoked credential, which the enforcing gate clears; a request with no
// cookie presents nothing, and clearing a cookie the caller did not send would be a
// response header this server has no business emitting.
//
// The lookup is deliberately shared with the enforcing gate rather than repeated there:
// a token is resolved once per request, so the answer the session probe reports and the
// answer the gate enforces can never be two different reads of a store that is allowed
// to change.
func (s *Server) resolveSession(request *http.Request) (*Session, bool) {
	if s.deps.SessionFrom == nil {
		return nil, false
	}
	cookie, err := request.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	return s.deps.SessionFrom(cookie.Value), true
}

// sessionCookieName is the dashboard's session cookie. It is the __Host- form, so a
// subdomain cannot set it and it cannot be sent over plain http from another host.
const sessionCookieName = "__Host-um_session"

func (s *Server) clearCookie() string {
	parts := []string{sessionCookieName + "=", "Path=/", "Max-Age=0",
		"HttpOnly", "SameSite=Strict"}
	if s.deps.RemoteMode {
		parts = append(parts, "Secure")
	}
	return strings.Join(parts, "; ")
}

// foreignOrigin reports a declared Origin that does not match this host.
//
// A request with NO Origin is not affected: command-line tools send none, and they
// still face the CSRF contract. Only a browser that declared a foreign origin is
// refused here.
func (s *Server) foreignOrigin(request *http.Request) bool {
	origin := request.Header.Get("Origin")
	if origin == "" {
		return false
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	return strings.TrimSuffix(origin, "/") !=
		strings.TrimSuffix(scheme+"://"+request.Host, "/")
}

// readBody reads the request body up to the authorised length.
func (s *Server) readBody(writer http.ResponseWriter, request *http.Request,
	gate Gated) ([]byte, bool) {

	if request.Method != "POST" {
		return nil, true
	}
	limit := int64(MaxBodyBytes)
	if gate.Family == FamilyIngest {
		limit = IngestMaxBody
	}
	if request.ContentLength > 0 {
		body, err := io.ReadAll(io.LimitReader(request.Body, limit))
		if err != nil {
			// A read failure is the client's connection, not a server fault. The
			// answer is still a closed token.
			s.writeJSON(writer, 400, map[string]string{"error": "invalid_framing"})
			return nil, false
		}
		return body, true
	}
	return nil, true
}

// serveRecovery answers the single whitelist exception, and reports whether it did.
//
// It is an EXACT allowlist rather than a prefix, and it is checked before the
// whitelist because that is the whole point: a locked-out operator has to be able to
// load the shell that lets them recover.
func (s *Server) serveRecovery(writer http.ResponseWriter, request *http.Request,
	path string) bool {

	name, ok := RecoveryStaticRoutes[path]
	if !ok {
		return false
	}
	if request.Method != "GET" {
		return false
	}
	s.serveStatic(writer, name)
	return true
}

// serveStatic serves one asset from the closed name set.
func (s *Server) serveStatic(writer http.ResponseWriter, name string) {
	if s.deps.Static == nil {
		s.writeJSON(writer, 404, map[string]string{"error": "not found"})
		return
	}
	body, err := fs.ReadFile(s.deps.Static, name)
	if err != nil {
		// The name came from the closed map, so a miss is a packaging defect, not
		// a traversal attempt. It still answers 404 rather than 500: the asset is
		// absent, which is a fact about the deployment.
		s.writeJSON(writer, 404, map[string]string{"error": "not found"})
		return
	}
	contentType, ok := ContentTypes[extensionOf(name)]
	if !ok {
		// No guess. An extension the map does not name is served as octets, which
		// a browser will not execute.
		contentType = "application/octet-stream"
	}
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	s.applyCommonHeaders(writer)
	writer.WriteHeader(200)
	_, _ = writer.Write(body)
}

func extensionOf(name string) string {
	if index := strings.LastIndex(name, "."); index >= 0 {
		return name[index:]
	}
	return ""
}

// writeJSON applies the response discipline and writes a marshalled payload.
func (s *Server) writeJSON(writer http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		// A payload that cannot be marshalled is a programming defect. It must not
		// become a 200 with a partial body, and it must not echo the value.
		body = []byte(`{"error": "internal error"}`)
		status = 500
	}
	s.writeRawJSON(writer, status, string(body))
}

// writeRawJSON writes an already-serialised body, used for the one answer whose bytes
// are pinned verbatim.
func (s *Server) writeRawJSON(writer http.ResponseWriter, status int, body string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	s.applyCommonHeaders(writer)
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, body)
}

// applyCommonHeaders sets the reviewed security headers and no-store on EVERY
// response, including refusals. A refusal body is still a document a browser renders.
func (s *Server) applyCommonHeaders(writer http.ResponseWriter) {
	for _, pair := range SecurityHeaders {
		writer.Header().Set(pair[0], pair[1])
	}
	writer.Header().Set("Cache-Control", "no-store")
}

// remoteHost reduces a RemoteAddr to its host.
func remoteHost(addr string) string {
	if addr == "" {
		return ""
	}
	if index := strings.LastIndex(addr, ":"); index > 0 {
		return strings.Trim(addr[:index], "[]")
	}
	return addr
}
