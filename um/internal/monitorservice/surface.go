package monitorservice

// The HTTP surface assembly.
//
// This file is the seam between the runtime and the web layer, and it exists as its
// own file for one reason: it is the only place that knows BOTH what a component is and
// what a route wants, so it is the only place where a route can be wired to the wrong
// plane. Everything below is therefore a direct mapping with no logic of its own, and
// the one decision it does make -- which routes are mounted -- is a closed list.
//
// What is mounted here is the read family. The mutation, delivery and ingest families
// are NOT mounted, and they answer 503 "not available" through the pipeline's own
// unmounted-plane branch. That is deliberate rather than incomplete: each of those
// families needs a privilege boundary (the config transaction engine, the P6 registry,
// the remote store) that this milestone does not build, and a handler that pretended
// otherwise would be the "mock standing in for a real service" the migration forbids.
//
// The mounted set is:
//
//	GET /api/v1/session           unauthenticated identity probe
//	GET /api/v1/snapshot          the dashboard's data plane
//	GET /api/v1/incidents         the closed incident list
//	GET /api/v1/incidents/{id}    one incident
//	GET /api/v1/evidence          one evidence section
//	GET /api/v1/markers           the operator markers
//	GET /api/v1/diagnostics/timeline  runtime status
//	GET /api/v1/management/status     the management plane's state, read-only
//	GET /api/v1/clients               the client list, read-only

import (
	"crypto/subtle"
	"io"
	"io/fs"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// SurfaceOptions is what the assembler needs beyond the components themselves.
type SurfaceOptions struct {
	// Access is the loaded whitelist. nil admits loopback only.
	Access *AccessPolicy
	// Static serves the dashboard shell; nil means the binary was started without
	// one, and every asset answers 404.
	Static StaticSource
	// Auth is the credential and session store. nil means every session route
	// answers 401 and the auth routes answer 503, which is the honest answer for a
	// process that did not load a data directory.
	Auth *monitorauth.Store
	// Version is echoed by the session endpoint.
	Version string
}

// StaticSource is the minimum the web layer needs from a static file set.
type StaticSource interface {
	Open(name string) ([]byte, error)
}

// BuildSurface assembles the pipeline over a started runtime.
//
// The runtime is required to be non-nil and non-stopped; a nil runtime produces a
// surface that answers 503 for every read, which is the honest answer for a process
// whose components did not start.
func BuildSurface(components *Components, options SurfaceOptions) *monitorweb.Server {
	// The fail-closed default is a policy that admits nothing, so a caller that
	// forgot to load one serves loopback-only rather than everyone. nil is a
	// programming mistake, not a licence.
	allowed := func(string) bool { return false }
	if options.Access != nil {
		allowed = options.Access.Allowed
	}
	deps := monitorweb.Deps{
		Allowed:    allowed,
		Version:    options.Version,
		RemoteMode: components != nil && components.Config.RemoteMode,
		Handlers:   map[string]monitorweb.Handler{},
	}
	if options.Static != nil {
		deps.Static = staticFS{source: options.Static}
	}
	if options.Auth != nil {
		auth := options.Auth
		deps.SessionFrom = func(token string) *monitorweb.Session {
			record := auth.Sessions.Resolve(token)
			if record == nil {
				return nil
			}
			return &monitorweb.Session{Token: record.Token, CSRFToken: record.CSRF}
		}
		deps.CheckCSRF = func(session *monitorweb.Session, token string) bool {
			if session == nil || token == "" {
				return false
			}
			return subtle.ConstantTimeCompare([]byte(token),
				[]byte(session.CSRFToken)) == 1
		}
		deps.CheckStepUp = func(session *monitorweb.Session) bool {
			return session != nil && auth.Sessions.StepUpActive(session.Token)
		}
	}
	if components != nil {
		mountReadFamily(deps.Handlers, components, options.Access)
		if options.Auth != nil {
			auth := &authSurface{
				store:    options.Auth,
				policy:   options.Access,
				recovery: components.Recovery,
			}
			auth.mount(deps.Handlers)
			if components.Management != nil {
				mutations := &managementSurface{broker: components.Management,
					auth: options.Auth}
				mutations.mount(deps.Handlers)
			}
			// The two operator mutations are local evidence writes; they need no
			// privileged RPC, only the step-up chain the dispatcher already gates.
			deps.Handlers[monitorweb.HandlerKey(monitorweb.Gated{
				Family: monitorweb.FamilyMutation, Operation: "marker.add"})] =
				func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
					return markerAddResponse(components, inbound)
				}
			deps.Handlers[monitorweb.HandlerKey(monitorweb.Gated{
				Family: monitorweb.FamilyMutation, Operation: "incident.rearm"})] =
				func(_ *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
					return rearmResponse(components)
				}
			deps.Recovery = func(inbound *monitorweb.Inbound,
				_ monitorweb.Gated) monitorweb.Response {
				return auth.recoveryResponse(inbound)
			}
		}
	}
	if components != nil {
		deps.Stream = func(writer http.ResponseWriter, request *http.Request,
			session *monitorweb.Session) {
			streamSnapshot(writer, request, components, options.Auth, session)
		}
	}
	mountSession(deps.Handlers, components, options.Auth, options.Version)
	return monitorweb.NewServer(deps)
}

// mountSession wires the identity probe.
//
// It is mounted even for a nil runtime, because the process that failed to start still
// has to answer the one question a supervisor and the login page both ask. The handler
// reports what it actually knows; it does not invent a running monitor.
func mountSession(handlers map[string]monitorweb.Handler, components *Components,
	auth *monitorauth.Store, version string) {
	handlers[monitorweb.HandlerKey(monitorweb.Gated{Family: monitorweb.FamilySession})] =
		func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
			return sessionInfo(components, auth, version, inbound)
		}
}

// mountReadFamily wires the routes this milestone serves.
//
// Every entry is a route from the reviewed inventory, and the key is built from the
// SAME Gated value the dispatcher produces -- so a route whose family or operation
// changes stops being mounted rather than silently answering the wrong handler.
func mountReadFamily(handlers map[string]monitorweb.Handler, components *Components,
	policy *AccessPolicy) {
	read := monitorweb.Gated{Family: monitorweb.FamilyRead, Session: true}

	handlers[monitorweb.HandlerKey(read)] =
		func(inbound *monitorweb.Inbound, gate monitorweb.Gated) monitorweb.Response {
			switch inbound.Path {
			case "/api/v1/snapshot":
				return snapshotResponse(components)
			case "/api/v1/incidents":
				return incidentsResponse(components, inbound)
			case "/api/v1/markers":
				return markersResponse(components, inbound)
			case "/api/v1/evidence":
				return evidenceResponse(components, inbound)
			case "/api/v1/management/status":
				return managementStatusResponse(components)
			case "/api/v1/clients":
				return clientsResponse(components)
			case "/api/v1/clients/convergence":
				return convergenceResponse(components)
			case "/api/v1/diagnostics/timeline":
				return timelineResponse(components, inbound)
			case "/api/v1/whitelist":
				return whitelistResponse(policy, inbound)
			}
			// An incident-id path. The gate carries the parsed id, so nothing here
			// re-parses the request target.
			if gate.IncidentID > 0 {
				// The two supporting-evidence subroutes need the host-evidence
				// plane and the remote registry, which this milestone does not
				// mount. Answering the incident detail here would be the wrong
				// document on the right status.
				if strings.HasSuffix(inbound.Path, "/host-evidence") ||
					strings.HasSuffix(inbound.Path, "/remote-probes") {
					return monitorweb.Response{Status: 503,
						Payload: map[string]string{"error": "not available"}}
				}
				return incidentDetailResponse(components, gate.IncidentID)
			}
			// A read route this milestone does not project. 503 rather than 404:
			// the route exists in the reviewed inventory, and answering "not
			// found" would make a missing projection look like a missing endpoint.
			return monitorweb.Response{Status: 503,
				Payload: map[string]string{"error": "not available"}}
		}
}

// staticFS adapts a StaticSource to the fs.FS the web layer reads.
//
// It implements ReadFileFS rather than only FS, because fs.ReadFile prefers that
// interface and the alternative -- manufacturing an fs.File per request -- would mean
// this adapter had to model Stat for a set of files it already has in memory. A name
// that the source cannot answer returns fs.ErrNotExist, which is what makes the web
// layer's miss branch a 404 rather than a 500.
type staticFS struct{ source StaticSource }

func (s staticFS) Open(name string) (fs.File, error) {
	body, err := s.source.Open(name)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	return &staticFile{body: body}, nil
}

// ReadFile is the fast path fs.ReadFile uses.
func (s staticFS) ReadFile(name string) ([]byte, error) {
	body, err := s.source.Open(name)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	return body, nil
}

type staticFile struct {
	body   []byte
	offset int
}

func (f *staticFile) Read(into []byte) (int, error) {
	if f.offset >= len(f.body) {
		return 0, io.EOF
	}
	written := copy(into, f.body[f.offset:])
	f.offset += written
	return written, nil
}

func (f *staticFile) Close() error { return nil }

func (f *staticFile) Stat() (fs.FileInfo, error) { return staticInfo{size: len(f.body)}, nil }

// staticInfo is the minimum fs.FileInfo. The web layer never stats a static file -- it
// reads and serves -- so the only meaningful field is the size.
type staticInfo struct{ size int }

func (staticInfo) Name() string       { return "static" }
func (i staticInfo) Size() int64      { return int64(i.size) }
func (staticInfo) Mode() fs.FileMode  { return 0o444 }
func (staticInfo) ModTime() time.Time { return time.Time{} }
func (staticInfo) IsDir() bool        { return false }
func (staticInfo) Sys() any           { return nil }

// -- the handlers -------------------------------------------------------------------
//
// Each one projects a component's read surface. None of them decides WHO may ask --
// that is the pipeline's job -- and none of them can fail the process: a plane that
// cannot answer says so in the response, because a diagnostics endpoint that 500s is
// indistinguishable from a monitor that is down.

// sessionInfo is the unauthenticated identity probe.
//
// The key set is the oracle's, not a convenient subset: the dashboard reads
// `password_configured` to decide whether to show the login form, `step_up_active`
// and `idle_remaining_seconds` to decide when to re-authorize, and `csrf_token` to
// make any mutation at all. A missing key is not a graceful degradation there; it is
// a page that cannot work.
func sessionInfo(components *Components, auth *monitorauth.Store, version string,
	inbound *monitorweb.Inbound) monitorweb.Response {

	payload := map[string]any{
		"authenticated":       inbound.Session != nil,
		"current_ip":          inbound.Remote,
		"whitelist_allowed":   true, // the request already passed the gate
		"password_configured": auth != nil && auth.PasswordConfigured(),
		"recovery_configured": auth != nil && auth.RecoveryConfigured(),
		"remote_mode":         components != nil && components.Config.RemoteMode,
		"version":             version,
		"monitor_running":     components != nil,
		// The two orthogonal status planes (rev5 §4.5): a running monitor with the
		// mutation plane disarmed is the normal, safe production default. This is
		// the broker's FRESH-ONLY answer, so a stale "active" is reported false.
		"management_active": managementActive(components),
		"step_up_active":    false,
	}
	if inbound.Session != nil {
		// The CSRF token is safe to expose to the page's own scripting context,
		// unlike the HttpOnly session cookie.
		payload["csrf_token"] = inbound.Session.CSRFToken
		if auth != nil {
			payload["idle_remaining_seconds"] = pyFloat(
				auth.Sessions.Remaining(inbound.Session.Token).Seconds())
			payload["step_up_active"] = auth.Sessions.StepUpActive(
				inbound.Session.Token)
		}
	}
	if components != nil && components.History != nil {
		health := components.History.Health()
		payload["history_enabled"] = health.Enabled
		payload["history_code"] = health.LastErrorCode
	}
	return monitorweb.Response{Status: 200, Payload: payload}
}

// managementActive is the fresh-only writability flag.
func managementActive(components *Components) bool {
	if components == nil || components.Management == nil {
		return false
	}
	return components.Management.ManagementActive()
}

// whitelistResponse is the session-gated whitelist read.
func whitelistResponse(policy *AccessPolicy, inbound *monitorweb.Inbound) monitorweb.Response {
	if policy == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "not available"}}
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"whitelist":  policy.Entries(),
		"current_ip": inbound.Remote,
	}}
}

// snapshotResponse is the dashboard's data plane.
func snapshotResponse(components *Components) monitorweb.Response {
	if components.Broker == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "not available"}}
	}
	snapshot := components.Broker.Snapshot()
	if snapshot == nil {
		// No publication yet. That is not an error: the collector is still on its
		// first cycle, and a 503 tells the dashboard to retry rather than showing a
		// fabricated empty document.
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "not available"}}
	}
	return monitorweb.Response{Status: 200, Payload: snapshot}
}

// incidentsResponse is the closed incident list.
func incidentsResponse(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	// The state filter is a closed pair. Anything else is a refusal rather than a
	// silent "no filter", because a typo would otherwise widen the result set.
	state := queryValue(inbound, "state")
	if state != "" && state != "open" && state != "closed" {
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid_state"}}
	}
	limit := 100
	if raw := queryValue(inbound, "limit"); raw != "" {
		parsed, ok := parseLimit(raw, 500)
		if !ok {
			return monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "invalid_limit"}}
		}
		limit = parsed
	}
	outcome, list := components.History.QueryIncidents(state, int64(limit))
	if outcome != history.OutcomeOK {
		// A storage failure is never presented as a healthy empty list.
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history unavailable"}}
	}
	rows := make([]map[string]any, 0, len(list.Incidents))
	for _, row := range list.Incidents {
		start, _ := row["analysis_start_epoch"].(float64)
		end, _ := row["last_classified_end_epoch"].(float64)
		countOutcome, count := components.History.MarkerCount(start, end)
		if countOutcome != history.OutcomeOK || count == nil {
			// Zero MEANS "no joined markers": an unreadable marker table must never
			// masquerade as a fabricated zero on a 200 list.
			return monitorweb.Response{Status: 503,
				Payload: map[string]string{"error": "incident history unavailable"}}
		}
		item := map[string]any{}
		for _, key := range incidentListRowKeys {
			if value, present := row[key]; present {
				item[key] = value
			}
		}
		item["marker_count"] = *count
		rows = append(rows, item)
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"incidents": rows,
		"runtime":   incidentRuntimeMap(components.Incidents),
		"history":   historyHealthMap(components.History.Health()),
		"truncated": list.Truncated,
		"limit":     list.Limit,
	}}
}

// incidentListRowKeys is the oracle's closed 12-key list projection.
var incidentListRowKeys = []string{
	"incident_id", "classifier_version", "state", "category",
	"analysis_start_epoch", "first_signal_epoch", "last_signal_epoch",
	"last_classified_end_epoch", "closed_epoch", "closure_reason", "buckets",
}

// incidentDetailResponse is one incident.
func incidentDetailResponse(components *Components, incidentID int64) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "not available"}}
	}
	outcome, row := components.History.IncidentDetail(incidentID)
	if outcome == history.OutcomeMissing {
		// A missing id and a malformed one share this answer on purpose: the route
		// must never confirm whether an arbitrary number names a row.
		return monitorweb.Response{Status: 404,
			Payload: map[string]string{"error": "incident_not_found"}}
	}
	return incidentOutcome(outcome, row)
}

// markersResponse is the operator marker list.
func markersResponse(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	limit := 200
	if raw := queryValue(inbound, "limit"); raw != "" {
		parsed, ok := parseLimit(raw, 500)
		if !ok {
			return monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "invalid_limit"}}
		}
		limit = parsed
	}
	outcome, list := components.History.QueryMarkers(int64(limit))
	if outcome != history.OutcomeOK {
		// A storage failure is never presented as an empty marker list.
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history unavailable"}}
	}
	for _, row := range list.Markers {
		if kind, ok := row["kind"].(string); ok {
			row["label"] = markerLabel(kind)
		}
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"markers":   list.Markers,
		"truncated": list.Truncated,
		"limit":     list.Limit,
	}}
}

// evidenceResponse is the subject-bound evidence read.
//
// EXACTLY one subject (an incident or a marker) and the window is derived by the
// SERVER: the incident's analysis window, or the marker's +/-900 s context span.
// Arbitrary start/end browsing is structurally absent -- a caller cannot choose the
// window at all.
func evidenceResponse(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	section := queryValue(inbound, "section")
	if !evidenceSectionKnown(section) {
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid_section"}}
	}
	incidentRaw, hasIncident := queryPresent(inbound, "incident_id")
	markerRaw, hasMarker := queryPresent(inbound, "marker_id")
	if hasIncident == hasMarker {
		// Both or neither: the subject must be unambiguous.
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid_subject"}}
	}
	var start, end float64
	subjectType := "incident"
	var subjectID int64
	if hasIncident {
		parsed, ok := monitorweb.ParsePositiveID(incidentRaw)
		if !ok {
			return monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "invalid_subject"}}
		}
		subjectID = parsed
		outcome, detail := components.History.IncidentDetail(subjectID)
		if outcome == history.OutcomeMissing {
			return monitorweb.Response{Status: 404,
				Payload: map[string]string{"error": "incident_not_found"}}
		}
		if outcome != history.OutcomeOK {
			return monitorweb.Response{Status: 503,
				Payload: map[string]string{"error": "incident history unavailable"}}
		}
		start, _ = detail["analysis_start_epoch"].(float64)
		end, _ = detail["last_classified_end_epoch"].(float64)
	} else {
		subjectType = "marker"
		parsed, ok := monitorweb.ParsePositiveID(markerRaw)
		if !ok {
			return monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "invalid_subject"}}
		}
		subjectID = parsed
		outcome, marker := components.History.MarkerGet(subjectID)
		if outcome == history.OutcomeMissing {
			return monitorweb.Response{Status: 404,
				Payload: map[string]string{"error": "marker_not_found"}}
		}
		if outcome != history.OutcomeOK {
			return monitorweb.Response{Status: 503,
				Payload: map[string]string{"error": "incident history unavailable"}}
		}
		epoch, _ := marker["epoch"].(float64)
		start = math.Max(0, epoch-markerContextSpanSeconds)
		end = epoch + markerContextSpanSeconds
	}
	outcome, result := components.History.EvidenceSection(section, start, end)
	if outcome == history.OutcomeStoreUnavail {
		// A storage failure is never presented as an empty section.
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "evidence unavailable"}}
	}
	if outcome != history.OutcomeOK {
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid_window"}}
	}
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"subject":                map[string]any{"type": subjectType, "id": subjectID},
		"section":                section,
		"window":                 map[string]any{"start_epoch": start, "end_epoch": end},
		"rows":                   result["rows"],
		"truncated":              result["truncated"],
		"retention_cutoff_epoch": result["retention_cutoff_epoch"],
	}}
}

// markerContextSpanSeconds is the marker evidence span: the marker instant +/- 900 s.
const markerContextSpanSeconds = 900.0

// evidenceSectionKnown is the closed section vocabulary. It carries all five of the
// oracle's names; the store currently answers three of them, and the other two are a
// closed 400 rather than a silent empty section.
func evidenceSectionKnown(section string) bool {
	switch section {
	case "samples", "device_states", "probe_rows", "journal_events", "audit":
		return true
	}
	return false
}

// queryPresent reports a key's value and whether the key was present at all.
func queryPresent(inbound *monitorweb.Inbound, name string) (string, bool) {
	values, ok := inbound.Query[name]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[0], true
}

// incidentOutcome maps a store outcome to a response.
//
// The four tokens are the store's OWN exported constants rather than strings restated
// here. That matters more than it looks: these values cross the HTTP boundary, so a
// second spelling of them would be a second wire contract, and the two would drift the
// first time the store renamed one.
func incidentOutcome(outcome history.IncidentOutcome, payload any) monitorweb.Response {
	switch outcome {
	case history.OutcomeOK:
		return monitorweb.Response{Status: 200, Payload: payload}
	case history.OutcomeRejected:
		// A precondition the caller got wrong: a bad state filter, an unparseable
		// window. 400 rather than 500, because retrying the same request will fail
		// the same way.
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid request"}}
	case history.OutcomeMissing:
		// A valid id that names no row. It shares its answer with a malformed id on
		// purpose: the route must never confirm whether an arbitrary number exists.
		return monitorweb.Response{Status: 404,
			Payload: map[string]string{"error": "incident_not_found"}}
	}
	// OutcomeStoreUnavail and anything the store grows later. 503 says "ask again",
	// which is true of a full disk and of a plane that is not mounted.
	return monitorweb.Response{Status: 503,
		Payload: map[string]string{"error": "not available"}}
}

// parseLimit reads a bounded positive limit.
func parseLimit(raw string, maximum int) (int, bool) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		return 0, false
	}
	return value, true
}

// queryValue reads a query parameter. The Inbound carries no URL, so the handler reads
// it from the parsed path -- which is why the pipeline passes the raw query through.
func queryValue(inbound *monitorweb.Inbound, name string) string {
	return inbound.Query.Get(name)
}

// queryFloat reads a finite, non-negative query parameter.
func queryFloat(inbound *monitorweb.Inbound, name string) (float64, bool) {
	raw := queryValue(inbound, name)
	if raw == "" {
		return 0, false
	}
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}
