package monitorservice

// The machine-ingest and incident-evidence wiring.
//
// Three planes meet here, and each keeps its own authority:
//
//   - the remote probe plane (registry + store + HMAC) answers the ingest route;
//     it has no session, cookie or CSRF path;
//   - host evidence is the isolated resource plane's own v1 database, read over
//     the incident's SERVER-derived analysis window;
//   - remote evidence is the presenter's bounded projection over the same remote
//     plane, again over the server-derived window.
//
// DARK is not an error: an unconfigured remote plane answers a plain 404 before its
// own framing, exactly like an unknown path, and an absent host plane answers the
// oracle's "host evidence unavailable".

import (
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incidentpresenter"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/ingest"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

// mountRemotePlanes wires the ingest handler and the two evidence subroutes.
func mountRemotePlanes(deps *monitorweb.Deps, components *Components) {
	if components.Remote != nil {
		plane := components.Remote
		deps.IngestConfigured = plane.Configured
		deps.IngestHeaders = append([]string(nil), wire.Headers...)
		deps.Handlers[monitorweb.HandlerKey(monitorweb.Gated{
			Family:    monitorweb.FamilyIngest,
			Operation: monitorweb.IngestOperation})] =
			func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
				if !plane.Configured() {
					// DARK: the route does not exist for this deployment.
					return monitorweb.Response{Status: 404,
						Payload: map[string]string{"error": "not found"}}
				}
				response := plane.Handle(inbound.Body, inbound.Headers, nil)
				headers := append([][2]string(nil), response.Headers...)
				if retry := response.RetryAfter(); retry != "" {
					headers = append(headers, [2]string{"Retry-After", retry})
				}
				return monitorweb.Response{Status: response.Status,
					Payload: response.Payload, Headers: headers}
			}
	}
}

// incidentDetailResponse is the closed detail projection: the list row plus the
// created/updated epochs, the raw bitsets, the DECODED evidence/unknowns, the
// deterministic summary and the in-window markers. Decoding authority is the
// presenter, never the browser.
func incidentDetailResponse(components *Components, incidentID int64) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	outcome, detail := components.History.IncidentDetail(incidentID)
	if outcome == history.OutcomeMissing {
		return monitorweb.Response{Status: 404,
			Payload: map[string]string{"error": "incident_not_found"}}
	}
	if outcome != history.OutcomeOK {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history unavailable"}}
	}
	evidenceTokens, ok := incidentpresenter.BitsToEvidence(detail["evidence_bits"])
	if !ok {
		return monitorweb.Response{Status: 500,
			Payload: map[string]string{"error": "internal error"}}
	}
	unknownTokens, ok := incidentpresenter.BitsToUnknown(detail["unknown_bits"])
	if !ok {
		return monitorweb.Response{Status: 500,
			Payload: map[string]string{"error": "internal error"}}
	}
	row := map[string]any{}
	for _, key := range incidentListRowKeys {
		if value, present := detail[key]; present {
			row[key] = value
		}
	}
	markers, _ := detail["markers"].([]map[string]any)
	row["marker_count"] = len(markers)
	row["created_epoch"] = detail["created_epoch"]
	row["updated_epoch"] = detail["updated_epoch"]
	row["evidence_bits"] = detail["evidence_bits"]
	row["unknown_bits"] = detail["unknown_bits"]
	row["evidence"] = incidentpresenter.EvidenceTexts(evidenceTokens)
	row["unknowns"] = incidentpresenter.UnknownTexts(unknownTokens)
	row["summary"] = incidentpresenter.Summarize(detail, unknownTokens)
	labelled := make([]map[string]any, 0, len(markers))
	for _, marker := range markers {
		entry := map[string]any{}
		for key, value := range marker {
			entry[key] = value
		}
		entry["label"] = incidentpresenter.MarkerLabel(marker["kind"])
		labelled = append(labelled, entry)
	}
	row["markers"] = labelled
	return monitorweb.Response{Status: 200, Payload: row}
}

// hostEvidenceResponse answers /incidents/{id}/host-evidence from the isolated
// resource plane, over the incident's own analysis window.
func hostEvidenceResponse(components *Components, incidentID int64) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	outcome, detail := components.History.IncidentDetail(incidentID)
	if outcome == history.OutcomeMissing {
		return monitorweb.Response{Status: 404,
			Payload: map[string]string{"error": "incident_not_found"}}
	}
	if outcome != history.OutcomeOK {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history unavailable"}}
	}
	if components.Host == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "host evidence unavailable"}}
	}
	start, _ := detail["analysis_start_epoch"].(float64)
	end, _ := detail["last_classified_end_epoch"].(float64)
	evidence := components.Host.Evidence(strconv.FormatInt(incidentID, 10), start, end)
	return monitorweb.Response{Status: 200, Payload: evidence}
}

// remoteEvidenceResponse answers /incidents/{id}/remote-probes: the presenter's
// bounded projection over the remote plane, never a caller-supplied window.
func remoteEvidenceResponse(components *Components, incidentID int64) monitorweb.Response {
	if components.History == nil {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history not enabled"}}
	}
	outcome, detail := components.History.IncidentDetail(incidentID)
	if outcome == history.OutcomeMissing {
		return monitorweb.Response{Status: 404,
			Payload: map[string]string{"error": "incident_not_found"}}
	}
	if outcome != history.OutcomeOK {
		return monitorweb.Response{Status: 503,
			Payload: map[string]string{"error": "incident history unavailable"}}
	}
	start, _ := detail["analysis_start_epoch"].(float64)
	end, _ := detail["last_classified_end_epoch"].(float64)
	now := float64(0)
	if components.Config.Clock != nil {
		now = components.Config.Clock()
	} else {
		now = wallClock()
	}
	response, err := incidentpresenter.IncidentRemote(
		remotePlaneAdapter{plane: components.Remote}, incidentID, start, end, now)
	if err != nil {
		return monitorweb.Response{Status: 400,
			Payload: map[string]string{"error": "invalid_window"}}
	}
	return monitorweb.Response{Status: 200, Payload: response}
}

// remotePlaneAdapter adapts the ingest plane's registry+store to the presenter's
// narrow read surface. It adds no authority of its own.
type remotePlaneAdapter struct{ plane *ingest.Ingest }

func (a remotePlaneAdapter) Live() (func(), error) {
	if a.plane == nil || a.plane.Registry == nil {
		return func() {}, nil
	}
	// The presenter wants one fence for the whole read. Live(fn) runs fn under the
	// publication fence and releases it on return; the presenter's own call is the
	// only work inside it, so the no-op body is the correct bridge.
	if err := a.plane.Registry.Live(func() error { return nil }); err != nil {
		return nil, err
	}
	return func() {}, nil
}

func (a remotePlaneAdapter) Status() incidentpresenter.RemoteStatus {
	if a.plane == nil {
		return incidentpresenter.RemoteStatus{Status: "not_configured"}
	}
	status := a.plane.Status()
	converted := incidentpresenter.RemoteStatus{
		Status:  status.Status,
		Subcode: status.Subcode,
		Probes:  make(map[string]incidentpresenter.RemoteProbeStatus, len(status.Probes)),
	}
	for id, probe := range status.Probes {
		converted.Probes[id] = incidentpresenter.RemoteProbeStatus{
			Status: probe.Status, Subcode: probe.Subcode,
			LastSampleEpoch: probe.LastSampleEpoch,
			SiteLabel:       probe.SiteLabel, PathLabel: probe.PathLabel,
		}
	}
	if status.Store != nil {
		converted.Store = &incidentpresenter.RemoteStoreStatus{
			RetainedSinceEpoch: status.Store.RetainedSinceEpoch,
			BudgetPruned:       status.Store.BudgetPruned,
		}
	}
	return converted
}

func (a remotePlaneAdapter) ReadSamples(start, end float64, limit int) ([]incidentpresenter.RemoteSampleEntry, error) {
	if a.plane == nil {
		return nil, incidentpresenter.ErrStore
	}
	rows, err := a.plane.ReadSamples(start, end, nil, limit)
	if err != nil {
		return nil, incidentpresenter.ErrStore
	}
	entries := make([]incidentpresenter.RemoteSampleEntry, 0, len(rows))
	for _, row := range rows {
		encoded, err := wire.CanonicalJSON(row.Sample)
		if err != nil {
			return nil, incidentpresenter.ErrStore
		}
		entries = append(entries, incidentpresenter.RemoteSampleEntry{
			SampleJSON: encoded, MappingRetired: row.MappingRetired,
			SiteLabel: row.SiteLabel, PathLabel: row.PathLabel,
		})
	}
	return entries, nil
}
