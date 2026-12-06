package monitorservice

// The privileged mutation handlers.
//
// Everything here happens BEFORE the RPC, and that order is the point: the
// Idempotency-Key shape, the client-name shape, the reserved name and the delete
// target-binding echo are all checked here so a bad request can never start a
// transaction inside the root-owned helper. The helper re-validates in-lock; this layer
// exists to keep obviously-wrong requests out of a privileged process.
//
// Two outcomes are deliberately distinct:
//
//   - a CONNECT failure is 503 e3_unavailable, definitively not dispatched;
//   - anything after the frame was written is 504 result_unknown with uncertain=true,
//     because the helper keeps running the transaction and a retry could double-execute
//     it. The recovery advice is part of the response for that reason.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

const (
	// ReservedName is the client name the lifecycle uses for itself.
	ReservedName = "legacy"
)

var (
	idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	clientNamePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// managementSurface owns the mutation projections over the privileged broker.
//
// The auth store is the SAME one the pipeline gates use: the actor's session
// fingerprint and step-up fingerprint are read from the session that was already
// authorized, never re-resolved here.
type managementSurface struct {
	broker *e3broker.Broker
	auth   *monitorauth.Store
}

// mount registers each mutation by its dispatcher operation.
func (m *managementSurface) mount(handlers map[string]monitorweb.Handler) {
	register := func(operation string, handler func(*monitorweb.Inbound) monitorweb.Response) {
		handlers[monitorweb.HandlerKey(monitorweb.Gated{
			Family: monitorweb.FamilyMutation, Operation: operation})] =
			func(inbound *monitorweb.Inbound, _ monitorweb.Gated) monitorweb.Response {
				return handler(inbound)
			}
	}
	register("client.add", m.clientAdd)
	register("client.delete", m.clientDelete)
	register("management.activate", m.managementToggle)
	register("management.deactivate", m.managementToggle)
	register("client.export", m.clientExport)
}

// clientAdd is POST /api/v1/clients/add {name} + Idempotency-Key.
func (m *managementSurface) clientAdd(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return mutationRefusal("E_SCHEMA", "invalid_request_body",
			"the request body must be a JSON object")
	}
	if _, present := body["idempotency_key"]; present {
		return mutationRefusal("invalid_idempotency_key", "invalid_idempotency_key",
			"the Idempotency-Key must be sent as the request header, never in the body")
	}
	key, refusal := idempotencyKey(inbound)
	if refusal != nil {
		return *refusal
	}
	name, refusal := clientName(body)
	if refusal != nil {
		return *refusal
	}
	return m.dispatch(inbound, "client.add", map[string]any{
		"idempotency_key": key, "name": name}, false)
}

// clientDelete is POST /api/v1/clients/delete {name, confirm} + Idempotency-Key.
//
// A FRESH list preflight runs first. Without one, nothing destructive is dispatched:
// existence and consistency are then the helper's in-lock business, but a delete of a
// name the current list does not have is refused before any privileged work.
func (m *managementSurface) clientDelete(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return mutationRefusal("E_SCHEMA", "invalid_request_body",
			"the request body must be a JSON object")
	}
	if _, present := body["idempotency_key"]; present {
		return mutationRefusal("invalid_idempotency_key", "invalid_idempotency_key",
			"the Idempotency-Key must be sent as the request header, never in the body")
	}
	key, refusal := idempotencyKey(inbound)
	if refusal != nil {
		return *refusal
	}
	name, refusal := clientName(body)
	if refusal != nil {
		return *refusal
	}
	confirm, _ := body["confirm"].(string)
	if confirm != name {
		return mutationRefusal("confirm_mismatch", "confirm_mismatch",
			"confirm must be present and equal the client name exactly")
	}
	fresh := m.broker.ListClients(true)
	if fresh.Verdict != nil {
		return e3Verdict(fresh.Verdict)
	}
	if fresh.Payload == nil || fresh.Transport != e3broker.Fresh {
		return monitorweb.Response{Status: 503, Payload: map[string]any{
			"ok": false, "code": "list_unavailable",
			"error":     "no fresh client list is available; the delete was NOT dispatched",
			"retriable": true,
		}}
	}
	if !listHasClient(fresh.Payload, name) {
		return monitorweb.Response{Status: 404, Payload: map[string]any{
			"ok": false, "code": "E_NOT_FOUND",
			"error":     "the client is not in the fresh list; nothing was deleted",
			"retriable": false,
		}}
	}
	return m.dispatch(inbound, "client.delete", map[string]any{
		"idempotency_key": key, "name": name}, true)
}

// managementToggle is POST /api/v1/management/activate | deactivate.
func (m *managementSurface) managementToggle(inbound *monitorweb.Inbound) monitorweb.Response {
	operation := ""
	switch inbound.Path {
	case "/api/v1/management/activate":
		operation = "management.activate"
	case "/api/v1/management/deactivate":
		operation = "management.deactivate"
	default:
		return mutationRefusal("E_OP_UNKNOWN", "E_OP_UNKNOWN", "unknown operation")
	}
	return m.dispatch(inbound, operation, nil, true)
}

// dispatch sends one mutation and maps its outcome.
func (m *managementSurface) dispatch(inbound *monitorweb.Inbound, op string,
	payload map[string]any, withStepUp bool) monitorweb.Response {

	if m.broker == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	actor := actorFor(inbound.Session, m.auth, withStepUp)
	verdict, err := m.broker.Mutate(context.Background(), op, payload, actor)
	if err != nil {
		var transport *e3rpc.TransportError
		if errors.As(err, &transport) {
			if transport.Stage == e3rpc.StageConnect {
				return e3Unavailable(
					"sbox-cm is unreachable; the mutation was NOT dispatched")
			}
			return unknownOutcome(op)
		}
		var unavailable *e3broker.BrokerUnavailable
		if errors.As(err, &unavailable) {
			return e3Unavailable(
				"the helper breaker is open; the mutation was NOT dispatched")
		}
		return e3Unavailable("the mutation could not be dispatched")
	}
	if verdict["ok"] == true {
		if op == "client.add" || op == "client.delete" {
			// A CONFIRMED terminal success retires the pre-mutation snapshots
			// BEFORE the browser learns about it.
			m.broker.InvalidateAfterClientMutation()
		}
		data, _ := verdict["data"].(map[string]any)
		return monitorweb.Response{Status: 200, Payload: map[string]any{
			"ok":          true,
			"op":          op,
			"request_id":  verdict["request_id"],
			"idempotency": sanitizeIdempotency(verdict["idempotency"]),
			"data":        sanitizeE3Data(op, data),
			"warnings":    sanitizeWarnings(verdict["warnings"]),
		}}
	}
	return e3VerdictFrom(verdict)
}

// exportMaxBytes is the frozen export cap: 48 KiB, mirroring the worker's own.
const exportMaxBytes = 49152

// clientExport is POST /api/v1/clients/export {name} -> the Mihomo YAML attachment.
//
// A read, but still single-dispatch: no automatic retry exists for it either. The body
// contract is exact (one key), and the response is the file itself -- never a JSON
// document, never cached, and the filename comes from the regex-validated NAME rather
// than from helper text, so Content-Disposition cannot be injected.
func (m *managementSurface) clientExport(inbound *monitorweb.Inbound) monitorweb.Response {
	body, ok := decodeObject(inbound.Body)
	if !ok {
		return mutationRefusal("invalid_request_body", "invalid_request_body",
			`the export body must be a JSON object exactly {"name": "..."}`)
	}
	if inbound.IdempotencyKey != "" {
		return mutationRefusal("invalid_idempotency_key", "invalid_idempotency_key",
			"client.export is read-only and accepts no Idempotency-Key")
	}
	if _, present := body["idempotency_key"]; present {
		return mutationRefusal("invalid_idempotency_key", "invalid_idempotency_key",
			"client.export is read-only and accepts no Idempotency-Key")
	}
	if len(body) != 1 {
		return mutationRefusal("invalid_request_body", "invalid_request_body",
			`the export body must contain exactly the key "name" and nothing else`)
	}
	name, refusal := exportClientName(body)
	if refusal != nil {
		return *refusal
	}
	if m.broker == nil {
		return e3Unavailable("the E3 adapter is not wired in this build")
	}
	actor := actorFor(inbound.Session, m.auth, true)
	verdict, err := m.broker.ExportClient(context.Background(), name, actor)
	if err != nil {
		var transport *e3rpc.TransportError
		if errors.As(err, &transport) {
			if transport.Stage == e3rpc.StageConnect {
				return e3Unavailable(
					"sbox-cm is unreachable; the export was NOT dispatched")
			}
			return monitorweb.Response{Status: 504, Payload: map[string]any{
				"ok": false, "code": "result_unknown",
				"error":     "the caller budget expired after dispatch; retry explicitly",
				"retriable": true, "uncertain": true,
			}}
		}
		var unavailable *e3broker.BrokerUnavailable
		if errors.As(err, &unavailable) {
			return e3Unavailable("the fresh management gate is not satisfied; " +
				"the export was NOT dispatched")
		}
		return e3Unavailable("the export could not be dispatched")
	}
	if verdict["ok"] != true {
		return e3VerdictFrom(verdict)
	}
	data, _ := verdict["data"].(map[string]any)
	content, _ := data["content"].(string)
	if data["format"] != "mihomo-yaml" || content == "" {
		return monitorweb.Response{Status: 502, Payload: map[string]any{
			"ok": false, "code": "E_INTERNAL",
			"error":     "the helper returned an unexpected export payload",
			"retriable": false,
		}}
	}
	if len(content) > exportMaxBytes {
		return monitorweb.Response{Status: 502, Payload: map[string]any{
			"ok": false, "code": "E_INTERNAL",
			"error":     "the export exceeded the frozen size cap",
			"retriable": false,
		}}
	}
	return monitorweb.Response{
		Status:      200,
		ContentType: "application/x-yaml; charset=utf-8",
		Raw:         []byte(content),
		Headers: [][2]string{
			{"Content-Disposition", `attachment; filename="` + name + `-mihomo.yaml"`},
			{"Cache-Control", "no-store, no-cache, must-revalidate"},
			{"Pragma", "no-cache"},
			{"Expires", "0"},
		},
	}
}

// -- helpers -----------------------------------------------------------------------

// idempotencyKey validates the header the mutation contract requires.
func idempotencyKey(inbound *monitorweb.Inbound) (string, *monitorweb.Response) {
	key := inbound.IdempotencyKey
	if !idempotencyKeyPattern.MatchString(key) {
		response := mutationRefusal("invalid_idempotency_key",
			"invalid_idempotency_key",
			"Idempotency-Key header missing or invalid "+
				"(16..128 characters of [A-Za-z0-9._:-])")
		return "", &response
	}
	return key, nil
}

// clientName validates the name the UI may create.
func clientName(body map[string]any) (string, *monitorweb.Response) {
	raw, ok := body["name"].(string)
	if !ok || len(raw) > 32 || !clientNamePattern.MatchString(raw) {
		response := mutationRefusal("invalid_name", "invalid_name",
			"name missing or invalid (<=32 chars, [A-Za-z0-9][A-Za-z0-9._-]*)")
		return "", &response
	}
	if raw == ReservedName {
		response := mutationRefusal("E_RESERVED_NAME", "E_RESERVED_NAME",
			"legacy is a reserved name")
		return "", &response
	}
	return raw, nil
}

// exportClientName validates a name the export may render.
//
// Unlike client.add, the lifecycle name `legacy` IS exportable by design: an operator
// exports it to inspect the lifecycle-closure client. Reusing clientName here would
// refuse a request the oracle accepts.
func exportClientName(body map[string]any) (string, *monitorweb.Response) {
	raw, ok := body["name"].(string)
	if !ok || len(raw) > 32 || !clientNamePattern.MatchString(raw) {
		response := mutationRefusal("invalid_name", "invalid_name",
			"name missing or invalid (<=32 chars, [A-Za-z0-9][A-Za-z0-9._-]*)")
		return "", &response
	}
	return raw, nil
}

// mutationRefusal is the closed pre-RPC refusal body.
func mutationRefusal(code, token, detail string) monitorweb.Response {
	return monitorweb.Response{Status: preRPCStatus(token), Payload: map[string]any{
		"ok": false, "code": code, "error": detail, "retriable": false,
	}}
}

func preRPCStatus(token string) int {
	switch token {
	case "invalid_idempotency_key", "invalid_name", "E_SCHEMA",
		"confirm_mismatch":
		return 400
	case "E_RESERVED_NAME":
		return 403
	}
	return 400
}

// unknownOutcome is the honest answer for a post-send failure.
func unknownOutcome(op string) monitorweb.Response {
	response := map[string]any{
		"ok": false, "code": "result_unknown",
		"error": "the caller budget expired after dispatch; the transaction " +
			"keeps running inside sbox-cm",
		"retriable": true, "uncertain": true,
	}
	if op == "management.activate" || op == "management.deactivate" {
		response["recovery"] = "check GET /api/v1/management/status " +
			"(management_state) before doing anything; if a new attempt is " +
			"still needed, confirm it explicitly"
	} else {
		response["recovery"] = "check GET /api/v1/management/status and " +
			"GET /api/v1/clients first; retry ONLY with the SAME " +
			"Idempotency-Key if a retry is still needed"
	}
	return monitorweb.Response{Status: 504, Payload: response}
}

// actorFor freezes the audit attribution at gate time.
func actorFor(session *monitorweb.Session, auth *monitorauth.Store, withStepUp bool) map[string]string {
	actor := map[string]string{}
	if session == nil || session.Token == "" {
		return actor
	}
	sum := sha256.Sum256([]byte(session.Token))
	actor["session_fp"] = hex.EncodeToString(sum[:])[:16]
	if withStepUp && auth != nil {
		if active, fp := auth.Sessions.StepUpCredentials(session.Token); active && fp != "" {
			actor["stepup_fp"] = fp
		}
	}
	return actor
}

// listHasClient walks a fresh list payload for one name.
func listHasClient(payload map[string]any, name string) bool {
	data, _ := payload["data"].(map[string]any)
	clients, _ := data["clients"].([]any)
	for _, row := range clients {
		object, ok := row.(map[string]any)
		if !ok {
			continue
		}
		if object["name"] == name {
			return true
		}
	}
	return false
}

// sanitizeIdempotency keeps the three audit keys the UI uses.
func sanitizeIdempotency(raw any) any {
	object, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for _, key := range []string{"key_fp", "replayed", "generation"} {
		if value, present := object[key]; present {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// sanitizeWarnings is the closed warnings list: a non-list becomes [].
func sanitizeWarnings(raw any) []any {
	if list, ok := raw.([]any); ok {
		return list
	}
	return []any{}
}

// e3VerdictFrom maps a raw failed verdict through the error table.
func e3VerdictFrom(verdict map[string]any) monitorweb.Response {
	errorBody, _ := verdict["error"].(map[string]any)
	code, _ := errorBody["code"].(string)
	if code == "" {
		code = "E_INTERNAL"
	}
	detail, _ := errorBody["detail"].(string)
	if detail == "" {
		detail, _ = errorBody["code"].(string)
	}
	if detail == "" {
		detail = "E_INTERNAL"
	}
	return e3Verdict(&e3broker.VerdictError{
		Code: code, Stage: stringFieldOr(errorBody, "stage"),
		Retriable: boolField(errorBody, "retriable"), Detail: detail,
		RequestID: stringFieldOr(verdict, "request_id"),
	})
}

func stringFieldOr(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return value
}

func boolField(object map[string]any, key string) bool {
	value, _ := object[key].(bool)
	return value
}
