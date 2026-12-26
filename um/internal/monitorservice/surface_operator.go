package monitorservice

// The operator mutations that stay INSIDE this process: markers and the incident
// re-arm. They need no privileged RPC, but they do need the same discipline as the
// privileged ones: a closed body, a closed enum, an honest 409 for a stale view and a
// closed 503 for a persistence failure.
//
// Both handlers arrive after the pipeline's step-up gate; the actor is not used here
// because these rows are local evidence, not helper audit records.

import (
	"math"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// markerLabels is the oracle's closed label map. A kind outside it answers null, which
// is what the presenter does rather than inventing a label.
var markerLabels = map[string]string{
	"tt_live_studio_login_failed": "TT Live Studio login failed",
	"operator_event":              "Operator-observed event",
}

// markerLabel renders one closed label, or nil.
func markerLabel(kind string) any {
	if label, ok := markerLabels[kind]; ok {
		return label
	}
	return nil
}

// markerAddResponse is POST /api/v1/markers {kind, epoch?}.
func markerAddResponse(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	if components == nil || components.History == nil {
		return monitorweb.Response{Status: 503, Payload: map[string]string{
			"error": "incident history not enabled"}}
	}
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return monitorweb.Response{Status: 400, Payload: map[string]string{
			"error": "invalid_request_body"}}
	}
	if _, present := body["kind"]; !present {
		return monitorweb.Response{Status: 400, Payload: map[string]string{
			"error": "invalid_request_body"}}
	}
	for key := range body {
		if key != "kind" && key != "epoch" {
			// No free-text field can be smuggled into an append-only evidence log.
			return monitorweb.Response{Status: 400, Payload: map[string]string{
				"error": "invalid_request_body"}}
		}
	}
	kind, ok := body["kind"].(string)
	if !ok {
		return monitorweb.Response{Status: 400, Payload: map[string]string{
			"error": "invalid_marker_kind"}}
	}
	if _, known := history.MarkerKinds[kind]; !known {
		return monitorweb.Response{Status: 400, Payload: map[string]string{
			"error": "invalid_marker_kind"}}
	}

	var epoch *float64
	if raw, present := body["epoch"]; present {
		// PRESENCE is the contract: omission means "now". An explicit value -- null
		// included -- must be EXACTLY a finite, non-negative number inside the
		// retention window. A bool is rejected because JSON booleans decode to Go
		// bool, and a string because type assertion fails.
		number, ok := raw.(float64)
		if !ok || math.IsNaN(number) || math.IsInf(number, 0) || number < 0 {
			return monitorweb.Response{Status: 400, Payload: map[string]string{
				"error": "invalid_marker_epoch"}}
		}
		now := componentClock(components)()
		if number > now || number < now-components.History.RetentionSeconds() {
			return monitorweb.Response{Status: 400, Payload: map[string]string{
				"error": "invalid_marker_epoch"}}
		}
		epoch = &number
	}

	outcome, row := components.History.RecordMarker(kind, epoch)
	switch outcome {
	case history.OutcomeRecorded:
		return monitorweb.Response{Status: 200, Payload: map[string]any{
			"marker_id":     row.MarkerID,
			"epoch":         row.Epoch,
			"kind":          row.Kind,
			"created_epoch": row.CreatedEpoch,
			"label":         markerLabel(kind),
		}}
	case history.OutcomeRejected:
		// The body passed the HTTP time check but crossed the boundary by the time
		// the store checked it: an honest closed 400, never a persistence failure.
		return monitorweb.Response{Status: 400, Payload: map[string]string{
			"error": "invalid_marker_epoch"}}
	default:
		return monitorweb.Response{Status: 503, Payload: map[string]string{
			"error": "marker persistence failed"}}
	}
}

// rearmResponse is POST /api/v1/incidents/rearm.
func rearmResponse(components *Components) monitorweb.Response {
	if components == nil || components.History == nil {
		return monitorweb.Response{Status: 503, Payload: map[string]string{
			"error": "incident history not enabled"}}
	}
	status := components.Incidents
	if status == nil {
		return monitorweb.Response{Status: 409, Payload: map[string]string{
			"error": "incident_runtime_not_rearmable"}}
	}
	current := status.Status()
	if !current.Enabled || !current.Running || current.Phase != "rearm" {
		// The web layer checks the CURRENT projection; the store re-checks the same
		// preconditions atomically, so a stale view can never move a gate.
		return monitorweb.Response{Status: 409, Payload: map[string]string{
			"error": "incident_runtime_not_rearmable"}}
	}
	switch components.History.IncidentRearm() {
	case history.OutcomeRearmed:
		return monitorweb.Response{Status: 200,
			Payload: map[string]string{"status": "ok"}}
	case history.OutcomeStoreUnavail:
		return monitorweb.Response{Status: 503, Payload: map[string]string{
			"error": "incident history unavailable"}}
	default:
		return monitorweb.Response{Status: 409, Payload: map[string]string{
			"error": "incident_runtime_not_rearmable"}}
	}
}

// componentClock is the configured wall clock, or the real one.
func componentClock(components *Components) func() float64 {
	if components != nil && components.Config.Clock != nil {
		return components.Config.Clock
	}
	return wallClock
}
