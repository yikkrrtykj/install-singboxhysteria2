package monitorservice

// GET /api/v1/diagnostics/timeline -- the bounded diagnostics read.
//
// Three persisted projections (samples, device states, probe rows) plus two closed
// STATUS projections (the probe scheduler and the incident scanner). The status maps
// are deny-by-default: only the frozen key sets leave this process, and each value is
// kept inside its own closed domain, so a future scheduler field cannot appear in the
// browser without a review.
//
// Query parameters are the oracle's and no others: unknown keys are IGNORED rather than
// interpreted, `since` must be a finite non-negative epoch, `limit` is an integer of at
// least 1 and is capped at 2000. There is no arbitrary filter, field or SQL surface
// expressible through the URL.

import (
	"math"
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incidentruntime"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

// timelineResponse projects the bounded read.
func timelineResponse(components *Components, inbound *monitorweb.Inbound) monitorweb.Response {
	if components == nil || components.History == nil {
		return monitorweb.Response{Status: 503, Payload: map[string]string{
			"error": "incident history not enabled"}}
	}
	since, limit, refusal := timelineParams(inbound)
	if refusal != nil {
		return *refusal
	}
	timeline := components.History.QueryTimeline(since, limit)
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"history":          historyHealthMap(components.History.Health()),
		"samples":          timeline.Samples,
		"device_states":    timeline.DeviceStates,
		"probe_rows":       timeline.ProbeRows,
		"probes":           probeStatusMap(components.Probes),
		"incident_runtime": incidentRuntimeMap(components.Incidents),
		"truncated":        timeline.Truncated,
		"limit":            timeline.Limit,
	}}
}

// timelineParams validates since/limit, returning the oracle's exact sentences.
func timelineParams(inbound *monitorweb.Inbound) (*float64, int, *monitorweb.Response) {
	var since *float64
	if raw := queryValue(inbound, "since"); raw != "" {
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, 0, &monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "since must be a numeric epoch"}}
		}
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return nil, 0, &monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "since must be a finite non-negative epoch"}}
		}
		since = &value
	}
	limit := history.QueryLimitDefault
	if raw := queryValue(inbound, "limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return nil, 0, &monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "limit must be an integer"}}
		}
		if value < 1 {
			return nil, 0, &monitorweb.Response{Status: 400,
				Payload: map[string]string{"error": "limit must be at least 1"}}
		}
		if value > history.QueryLimitMax {
			value = history.QueryLimitMax
		}
		limit = value
	}
	return since, limit, nil
}

// historyHealthMap is the oracle's health document.
func historyHealthMap(health history.Health) map[string]any {
	var success any
	if health.LastSuccessAt != "" {
		success = health.LastSuccessAt
	}
	var code any
	if health.LastErrorCode != "" {
		code = health.LastErrorCode
	}
	return map[string]any{
		"enabled":         health.Enabled,
		"degraded":        health.Degraded,
		"last_success_at": success,
		"failure_count":   health.FailureCount,
		"last_error_code": code,
		"run_id":          health.RunID,
	}
}

// probeStatusMap projects the scheduler's closed status.
//
// A nil scheduler answers null, which is what the oracle does when the plane is not
// wired: an empty object would claim "configured and dark", a different fact.
func probeStatusMap(scheduler *probe.Scheduler) any {
	if scheduler == nil {
		return nil
	}
	status := scheduler.Status()
	var lastCycle, lastStore any
	if status.LastCycleEpoch != nil {
		lastCycle = *status.LastCycleEpoch
	}
	if status.LastStoreEpoch != nil {
		lastStore = *status.LastStoreEpoch
	}
	return map[string]any{
		"enabled":          status.Enabled,
		"running":          status.Running,
		"target_source":    status.TargetSource,
		"startup_error":    status.StartupError,
		"cadence_seconds":  status.CadenceSeconds,
		"cycles_completed": status.CyclesCompleted,
		"cycles_rejected":  status.CyclesRejected,
		"runtime_failures": status.RuntimeFailures,
		"last_cycle_epoch": lastCycle,
		"last_store_epoch": lastStore,
	}
}

// incidentRuntimeMap projects the scanner's closed status.
func incidentRuntimeMap(scanner *incidentruntime.Scanner) any {
	if scanner == nil {
		return nil
	}
	status := scanner.Status()
	phase := closedIncidentPhase(status.Phase)
	var lastEvaluated any
	if status.LastEvaluatedEnd != nil {
		lastEvaluated = *status.LastEvaluatedEnd
	}
	var code any
	if token := closedIncidentError(status.LastErrorCode); token != "" {
		code = token
	}
	return map[string]any{
		"enabled":                  status.Enabled,
		"running":                  status.Running,
		"phase":                    phase,
		"cycles_completed":         status.CyclesCompleted,
		"runtime_failures":         status.RuntimeFailures,
		"last_error_code":          code,
		"last_evaluated_end_epoch": lastEvaluated,
		"open_incident":            status.OpenIncident,
	}
}

// closedIncidentPhase keeps a lying phase from looking more live than it is.
func closedIncidentPhase(value string) string {
	switch value {
	case "warmup", "idle", "open", "rearm", "degraded":
		return value
	}
	return "warmup"
}

// closedIncidentError keeps exception text or a path out of an error field.
func closedIncidentError(value string) string {
	switch value {
	case "evidence_read_failed", "classify_failed", "persist_failed",
		"runtime_state_corrupt":
		return value
	}
	return ""
}
