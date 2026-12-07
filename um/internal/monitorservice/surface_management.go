package monitorservice

// The management plane's read handlers.
//
// These are projections over the privileged daemon's answer, and the projection is
// DENY-BY-DEFAULT: only the keys in the oracle's whitelist reach the browser, so a
// field the helper grows later is invisible until someone reviews it here. `lock.path`
// in particular names a root-side lock file inside the proxy tree and must never leave
// the process.
//
// Freshness is never synthesized. `transport` (fresh|stale|unavailable) and `as_of`
// describe what THIS process knows; `helper.degraded` inside `data` is only what a real
// management.status answer said. An unreachable helper with no snapshot is a 503, not a
// plausible-looking empty document.

import (
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// E3 error code to HTTP status, transcribed from the oracle's table.
var e3ErrorHTTP = map[string]int{
	"E_SCHEMA": 400, "E_OP_UNKNOWN": 400, "E_PEER_AUTH": 403,
	"E_RESERVED_NAME": 403, "E_LOCK": 423, "E_DUPLICATE_NAME": 409,
	"E_NOT_FOUND": 404, "E_CONFIG_INCONSISTENT": 409,
	"E_IDEMPOTENCY_CONFLICT": 409, "E_RECONCILE_CONFLICT": 409,
	"E_LEDGER_UNAVAILABLE": 503, "E_STATE_UNCERTAIN": 503,
	"E_CANDIDATE_REJECTED": 500, "E_COMMIT_FAILED": 500,
	"E_ROLLED_BACK": 503, "E_MANUAL_INTERVENTION": 500,
	"E_ACTIVATION_STATE": 409, "E_TIMEOUT": 504, "E_INTERNAL": 500,
}

// E3 data whitelists. An op missing here projects nothing at all.
var e3DataWhitelist = map[string][]string{
	"management.status": {"management_state", "management_active", "helper", "lock",
		"last_transaction"},
	"client.list": {"clients", "truncated"},
	"client.add": {"name", "protocols", "mutable", "source", "yaml_available",
		"credential_delivery", "warnings"},
	"client.delete":         {"deleted", "derived_cleanup", "warnings"},
	"management.activate":   {"management_state", "no_op"},
	"management.deactivate": {"management_state", "no_op"},
}

var (
	e3HelperKeys = []string{"degraded", "reconcile"}
	e3LockKeys   = []string{"acquirable"}
	e3LastTxKeys = []string{"generation", "op", "outcome", "ended_at"}
	e3ClientKeys = []string{"name", "protocols", "reserved", "mutable", "source"}
)

// managementStatusResponse is GET /api/v1/management/status.
func managementStatusResponse(components *Components) monitorweb.Response {
	broker := components.Management
	if broker == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	read := broker.Status(false)
	if read.Verdict != nil {
		return e3Verdict(read.Verdict)
	}
	if read.Payload == nil {
		return e3Unavailable("sbox-cm is unreachable (no snapshot)")
	}
	data, _ := read.Payload["data"].(map[string]any)
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"ok":                true,
		"transport":         read.Transport,
		"as_of":             isoUTC(read.AsOf),
		"monitor_running":   true,
		"management_active": broker.ManagementActive(),
		"data":              sanitizeE3Data("management.status", data),
	}}
}

// clientsResponse is GET /api/v1/clients.
func clientsResponse(components *Components) monitorweb.Response {
	broker := components.Management
	if broker == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	read := broker.ListClients(false)
	if read.Verdict != nil {
		return e3Verdict(read.Verdict)
	}
	if read.Payload == nil {
		return e3Unavailable("sbox-cm is unreachable (no snapshot)")
	}
	data, _ := read.Payload["data"].(map[string]any)
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"ok":        true,
		"transport": read.Transport,
		"as_of":     isoUTC(read.AsOf),
		"data":      sanitizeE3Data("client.list", data),
	}}
}

// convergenceResponse is GET /api/v1/clients/convergence.
//
// Success is ALL-OR-NOTHING: the browser gets both fresh snapshots or a 503, never a
// stale half-answer that would let the page keep a view the mutation already changed.
func convergenceResponse(components *Components) monitorweb.Response {
	broker := components.Management
	if broker == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	status := broker.Status(true)
	if status.Verdict != nil {
		return e3Verdict(status.Verdict)
	}
	if status.Payload == nil || status.Transport != e3broker.Fresh {
		return e3Unavailable(
			"no fresh management.status is available; the view stays closed")
	}
	clients := broker.ListClients(true)
	if clients.Verdict != nil {
		return e3Verdict(clients.Verdict)
	}
	if clients.Payload == nil || clients.Transport != e3broker.Fresh {
		return e3Unavailable(
			"no fresh client list is available; the view stays closed")
	}
	statusData, _ := status.Payload["data"].(map[string]any)
	clientData, _ := clients.Payload["data"].(map[string]any)
	return monitorweb.Response{Status: 200, Payload: map[string]any{
		"ok": true,
		"status": map[string]any{
			"ok":                true,
			"transport":         status.Transport,
			"as_of":             isoUTC(status.AsOf),
			"monitor_running":   true,
			"management_active": broker.ManagementActive(),
			"data":              sanitizeE3Data("management.status", statusData),
		},
		"clients": map[string]any{
			"ok":        true,
			"transport": clients.Transport,
			"as_of":     isoUTC(clients.AsOf),
			"data":      sanitizeE3Data("client.list", clientData),
		},
	}}
}

// e3Unavailable is the closed "no adapter / no snapshot" answer.
func e3Unavailable(detail string) monitorweb.Response {
	return monitorweb.Response{Status: 503, Payload: map[string]any{
		"ok":        false,
		"code":      "e3_unavailable",
		"error":     detail,
		"retriable": true,
	}}
}

// e3Verdict maps a helper refusal through the oracle's error table.
func e3Verdict(verdict *e3broker.VerdictError) monitorweb.Response {
	status, ok := e3ErrorHTTP[verdict.Code]
	if !ok {
		status = 500
	}
	return monitorweb.Response{Status: status, Payload: map[string]any{
		"ok":         false,
		"code":       verdict.Code,
		"error":      verdict.Detail,
		"retriable":  verdict.Retriable,
		"stage":      verdict.Stage,
		"request_id": verdict.RequestID,
	}}
}

// sanitizeE3Data applies the deny-by-default whitelist to a helper `data` object.
func sanitizeE3Data(op string, data map[string]any) map[string]any {
	allowed, ok := e3DataWhitelist[op]
	if !ok || data == nil {
		return map[string]any{}
	}
	out := map[string]any{}
	for _, key := range allowed {
		value, present := data[key]
		if !present {
			continue
		}
		switch key {
		case "helper":
			out[key] = projectObject(value, e3HelperKeys)
		case "lock":
			// lock.path names a root-side file: it never leaves this process.
			out[key] = projectObject(value, e3LockKeys)
		case "last_transaction":
			out[key] = projectObject(value, e3LastTxKeys)
		case "clients":
			out[key] = projectClients(value)
		default:
			out[key] = value
		}
	}
	return out
}

func projectObject(value any, keys []string) map[string]any {
	object, ok := value.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	out := map[string]any{}
	for _, key := range keys {
		if field, present := object[key]; present {
			out[key] = field
		}
	}
	return out
}

func projectClients(value any) []any {
	rows, ok := value.([]any)
	if !ok {
		return []any{}
	}
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		object, ok := row.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, projectObject(object, e3ClientKeys))
	}
	return out
}

// isoUTC renders epoch seconds the way the oracle does: ISO-8601 with a Z suffix, and
// null for "never" (as_of 0 means no snapshot was ever fetched).
func isoUTC(epoch float64) any {
	if epoch == 0 {
		return nil
	}
	seconds := int64(epoch)
	nanos := int64((epoch - float64(seconds)) * 1e9)
	return time.Unix(seconds, nanos).UTC().Format("2006-01-02T15:04:05.000000Z")
}
