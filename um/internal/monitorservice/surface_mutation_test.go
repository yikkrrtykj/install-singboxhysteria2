package monitorservice

// The mutation layer's tests.
//
// Every refusal here happens BEFORE the privileged RPC, so each test asserts two things:
// the HTTP answer AND the zero dispatch. A mutation handler that answered correctly
// after the helper had already been asked would have started a transaction on a request
// this process knew was invalid.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// mutationFixture wires an authenticated surface over a recording fake plane.
func mutationFixture(t *testing.T, answer func(op string) (map[string]any, error)) (*surfaceFixture, *fakePlane) {
	t.Helper()
	f := newAuthFixture(t)
	plane := &fakePlane{answer: answer}
	f.components.Management = e3broker.New(plane, e3broker.Options{})
	return f, plane
}

// mutationRequest builds a POST with the session cookie, CSRF and Idempotency-Key.
func mutationRequest(f *surfaceFixture, path, body, key string) *http.Request {
	request := f.post(path, body)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	return request
}

// jsonOf decodes a recorder body.
func jsonOf(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("body: %v (%s)", err, recorder.Body.String())
	}
	return payload
}

// addAnswer is a confirmed client.add verdict.
func addAnswer() map[string]any {
	return map[string]any{
		"ok": true, "request_id": "web-1",
		"idempotency": map[string]any{"key_fp": "fp", "replayed": false,
			"generation": 3, "secret": "must-not-leak"},
		"data": map[string]any{"name": "phone", "protocols": []any{"vless"},
			"mutable": true, "source": "external", "warnings": []any{},
			"credential": "must-not-leak"},
		"warnings": []any{"no_ipv6"},
	}
}

// TestClientAddRefusesMissingOrBodyKeyBeforeDispatch pins the header-only contract.
func TestClientAddRefusesMissingOrBodyKeyBeforeDispatch(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return addAnswer(), nil
	})
	missing := f.do(t, f.post("/api/v1/clients/add", `{"name": "phone"}`))
	if missing.Code != 400 || jsonOf(t, missing)["code"] != "invalid_idempotency_key" {
		t.Fatalf("missing key: %d %v", missing.Code, jsonOf(t, missing))
	}
	bodyKey := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone", "idempotency_key": "k"}`,
		"0123456789abcdef"))
	if bodyKey.Code != 400 || jsonOf(t, bodyKey)["code"] != "invalid_idempotency_key" {
		t.Fatalf("body key: %d %v", bodyKey.Code, jsonOf(t, bodyKey))
	}
	short := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone"}`, "short"))
	if short.Code != 400 {
		t.Fatalf("short key status = %d", short.Code)
	}
	if plane.countOf("client.add") != 0 {
		t.Fatal("a refused add reached the helper")
	}
}

// TestClientAddRefusesBadAndReservedNames pins the name shape and the reserved word.
func TestClientAddRefusesBadAndReservedNames(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return addAnswer(), nil
	})
	cases := []struct {
		name   string
		code   string
		status int
	}{
		{"", "invalid_name", 400},
		{"_phone", "invalid_name", 400},
		{"phone/1", "invalid_name", 400},
		{strings.Repeat("a", 33), "invalid_name", 400},
		{"legacy", "E_RESERVED_NAME", 403},
	}
	for _, test := range cases {
		recorder := f.do(t, mutationRequest(f, "/api/v1/clients/add",
			`{"name": "`+test.name+`"}`, "0123456789abcdef"))
		if recorder.Code != test.status {
			t.Fatalf("name %q status = %d (%s)", test.name, recorder.Code,
				recorder.Body.String())
		}
		if got := jsonOf(t, recorder)["code"]; got != test.code {
			t.Fatalf("name %q code = %v", test.name, got)
		}
	}
	if plane.countOf("client.add") != 0 {
		t.Fatal("a refused name reached the helper")
	}
}

// TestClientAddDispatchesOnceAndProjectsTheAnswer pins the success path: the payload the
// helper receives, the frozen actor, and the deny-by-default response projection.
func TestClientAddDispatchesOnceAndProjectsTheAnswer(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return addAnswer(), nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if plane.countOf("client.add") != 1 {
		t.Fatalf("client.add calls = %d", plane.countOf("client.add"))
	}
	payload := plane.lastPayload()
	if payload["name"] != "phone" || payload["idempotency_key"] != "0123456789abcdef" {
		t.Fatalf("payload = %v", payload)
	}
	actor := plane.lastActor()
	if len(actor["session_fp"]) != 16 {
		t.Fatalf("actor = %v", actor)
	}
	if _, present := actor["stepup_fp"]; present {
		t.Fatal("client.add carried a step-up fingerprint; it is not a step-up op")
	}
	body := jsonOf(t, recorder)
	if body["ok"] != true || body["op"] != "client.add" {
		t.Fatalf("body = %v", body)
	}
	data, _ := body["data"].(map[string]any)
	if _, present := data["credential"]; present {
		t.Fatal("a credential crossed the boundary")
	}
	idempotency, _ := body["idempotency"].(map[string]any)
	if _, present := idempotency["secret"]; present {
		t.Fatal("an unreviewed idempotency field crossed the boundary")
	}
	if warnings, _ := body["warnings"].([]any); len(warnings) != 1 {
		t.Fatalf("warnings = %v", body["warnings"])
	}
}

// TestClientDeleteRefusesConfirmMismatch pins the target-binding echo.
func TestClientDeleteRefusesConfirmMismatch(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return addAnswer(), nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/delete",
		`{"name": "phone", "confirm": "other"}`, "0123456789abcdef"))
	if recorder.Code != 400 || jsonOf(t, recorder)["code"] != "confirm_mismatch" {
		t.Fatalf("status = %d %v", recorder.Code, jsonOf(t, recorder))
	}
	if plane.countOf("client.delete") != 0 {
		t.Fatal("a mismatched confirm dispatched a delete")
	}
}

// TestClientDeleteNeedsAFreshList pins that an unavailable preflight blocks the delete.
func TestClientDeleteNeedsAFreshList(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.list" {
			return nil, &e3rpc.TransportError{Stage: e3rpc.StageConnect}
		}
		return addAnswer(), nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/delete",
		`{"name": "phone", "confirm": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 503 || jsonOf(t, recorder)["code"] != "list_unavailable" {
		t.Fatalf("status = %d %v", recorder.Code, jsonOf(t, recorder))
	}
	if plane.countOf("client.delete") != 0 {
		t.Fatal("the delete was dispatched past a failed preflight")
	}
}

// TestClientDeleteRefusesAnAbsentName pins the 404 with the E_NOT_FOUND token and the
// fact that the helper was never asked to delete it.
func TestClientDeleteRefusesAnAbsentName(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.list" {
			return healthyList()
		}
		return addAnswer(), nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/delete",
		`{"name": "absent", "confirm": "absent"}`, "0123456789abcdef"))
	if recorder.Code != 404 || jsonOf(t, recorder)["code"] != "E_NOT_FOUND" {
		t.Fatalf("status = %d %v", recorder.Code, jsonOf(t, recorder))
	}
	if plane.countOf("client.delete") != 0 {
		t.Fatal("an absent name reached the helper")
	}
}

// TestClientDeleteDispatchesWithTheStepUpFingerprint pins the full actor.
func TestClientDeleteDispatchesWithTheStepUpFingerprint(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		switch op {
		case "client.list":
			return healthyList()
		case "client.delete":
			return map[string]any{"ok": true, "request_id": "web-2",
				"data": map[string]any{"deleted": "phone",
					"derived_cleanup": []any{}, "warnings": []any{}}}, nil
		}
		return healthyStatus()
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/delete",
		`{"name": "phone", "confirm": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	actor := plane.lastActor()
	if len(actor["session_fp"]) != 16 || len(actor["stepup_fp"]) != 16 {
		t.Fatalf("actor = %v", actor)
	}
	// The confirmed delete invalidates the caches: the next status read performs a
	// new RPC instead of serving the pre-mutation snapshot.
	before := plane.countOf("management.status")
	f.do(t, f.authed("/api/v1/management/status"))
	if plane.countOf("management.status") != before+1 {
		t.Fatal("the pre-mutation snapshot survived a confirmed delete")
	}
}

// TestManagementActivateIsStepUpAndUncertainOutcome pins the control-plane shape:
// no payload, a step-up actor, and a post-send failure as 504 result_unknown.
func TestManagementActivateIsStepUpAndUncertainOutcome(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "management.activate" {
			return nil, &e3rpc.TransportError{Stage: e3rpc.StageRead}
		}
		return healthyStatus()
	})
	recorder := f.do(t, f.post("/api/v1/management/activate", `{}`))
	if recorder.Code != 504 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	body := jsonOf(t, recorder)
	if body["code"] != "result_unknown" || body["uncertain"] != true ||
		body["retriable"] != true {
		t.Fatalf("body = %v", body)
	}
	if recovery, _ := body["recovery"].(string); !strings.Contains(recovery, "management/status") {
		t.Fatalf("recovery = %v", body["recovery"])
	}
	if plane.lastPayload() != nil {
		t.Fatalf("payload = %v, want none", plane.lastPayload())
	}
	if len(plane.lastActor()["stepup_fp"]) != 16 {
		t.Fatalf("actor = %v", plane.lastActor())
	}
}

// TestMutationConnectFailureIsNotDispatched pins the one retryable outcome and its
// distinct answer from the uncertain one.
func TestMutationConnectFailureIsNotDispatched(t *testing.T) {
	f, _ := mutationFixture(t, func(string) (map[string]any, error) {
		return nil, &e3rpc.TransportError{Stage: e3rpc.StageConnect}
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 503 {
		t.Fatalf("status = %d", recorder.Code)
	}
	// The mutation went through to the fake, which failed at connect: the ANSWER is
	// what distinguishes the two stages.
	body := jsonOf(t, recorder)
	if body["code"] != "e3_unavailable" || body["uncertain"] != nil {
		t.Fatalf("body = %v", body)
	}
}

// TestMutationVerdictMapsThroughTheTable pins a helper refusal on a working transport.
func TestMutationVerdictMapsThroughTheTable(t *testing.T) {
	f, _ := mutationFixture(t, func(string) (map[string]any, error) {
		return map[string]any{"ok": false, "request_id": "web-3",
			"error": map[string]any{"code": "E_DUPLICATE_NAME",
				"stage": "validate", "retriable": false,
				"detail": "name already exists", "backup": "/root/backup"}}, nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 409 {
		t.Fatalf("status = %d", recorder.Code)
	}
	body := jsonOf(t, recorder)
	if body["code"] != "E_DUPLICATE_NAME" || body["request_id"] != "web-3" {
		t.Fatalf("body = %v", body)
	}
	if _, present := body["backup"]; present {
		t.Fatal("a root-side backup path crossed the boundary")
	}
}

// TestMutationWithoutABrokerAnswers503 pins the honest unwired answer.
func TestMutationWithoutABrokerAnswers503(t *testing.T) {
	f := newAuthFixture(t) // no management broker mounted at all
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/add",
		`{"name": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
}

// TestMutationWithoutStepUpIsRefusedByThePipeline pins that the handler cannot be
// reached around the gate.
func TestMutationWithoutStepUpIsRefusedByThePipeline(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return addAnswer(), nil
	})
	f.components.Auth.Sessions.RevokeAllStepUps()
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/delete",
		`{"name": "phone", "confirm": "phone"}`, "0123456789abcdef"))
	if recorder.Code != 401 {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if plane.countOf("client.delete") != 0 {
		t.Fatal("the delete ran without step-up authorization")
	}
}

// TestActorUsesTheSessionTokenFingerprint pins the attribution shape: sha256 of the
// session token, truncated to 16 hex characters, and a step-up fingerprint only when a
// live window exists.
func TestActorUsesTheSessionTokenFingerprint(t *testing.T) {
	f := newAuthFixture(t)
	record := f.components.Auth.Sessions.Resolve(f.token)
	actor := actorFor(&monitorweb.Session{Token: record.Token}, f.components.Auth, true)
	if len(actor["session_fp"]) != 16 {
		t.Fatalf("actor = %v", actor)
	}
	if len(actor["stepup_fp"]) != 16 {
		t.Fatalf("a live step-up window produced no fingerprint: %v", actor)
	}
	f.components.Auth.Sessions.RevokeAllStepUps()
	actor = actorFor(&monitorweb.Session{Token: record.Token}, f.components.Auth, true)
	if _, present := actor["stepup_fp"]; present {
		t.Fatalf("a revoked window left a fingerprint: %v", actor)
	}
	// client.add asks for no step-up fingerprint even when one is live.
	actor = actorFor(&monitorweb.Session{Token: record.Token}, f.components.Auth, false)
	if _, present := actor["stepup_fp"]; present {
		t.Fatalf("client.add actor = %v", actor)
	}
}

// -- client export -----------------------------------------------------------------

// exportAnswer is a well-formed helper export.
func exportAnswer() (map[string]any, error) {
	return map[string]any{"ok": true, "request_id": "web-9",
		"data": map[string]any{"format": "mihomo-yaml",
			"content": "proxies: []\n"}}, nil
}

// TestClientExportServesTheAttachment pins the happy path: the YAML bytes are the
// response, with the oracle's headers, and the filename comes from the validated name.
func TestClientExportServesTheAttachment(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return exportAnswer()
		}
		return healthyStatus()
	})
	request := mutationRequest(f, "/api/v1/clients/export", `{"name": "phone"}`, "")
	recorder := f.do(t, request)
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if recorder.Body.String() != "proxies: []\n" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != "application/x-yaml; charset=utf-8" {
		t.Fatalf("Content-Type = %q", contentType)
	}
	if disposition := recorder.Header().Get("Content-Disposition"); disposition != `attachment; filename="phone-mihomo.yaml"` {
		t.Fatalf("Content-Disposition = %q", disposition)
	}
	if cache := recorder.Header().Get("Cache-Control"); !strings.Contains(cache, "no-cache") {
		t.Fatalf("Cache-Control = %q", cache)
	}
	if plane.countOf("client.export") != 1 {
		t.Fatalf("export calls = %d", plane.countOf("client.export"))
	}
}

// TestClientExportRefusesKeysAndExtraFieldsBeforeDispatch pins the exact body contract.
func TestClientExportRefusesKeysAndExtraFieldsBeforeDispatch(t *testing.T) {
	f, plane := mutationFixture(t, func(string) (map[string]any, error) {
		return exportAnswer()
	})
	cases := []struct {
		body   string
		header string
		code   string
	}{
		{`{"name": "phone"}`, "0123456789abcdef", "invalid_idempotency_key"},
		{`{"name": "phone", "idempotency_key": "k"}`, "", "invalid_idempotency_key"},
		{`{"name": "phone", "extra": 1}`, "", "invalid_request_body"},
		{`[]`, "", "invalid_request_body"},
		{`{"name": "_bad"}`, "", "invalid_name"},
	}
	for _, test := range cases {
		recorder := f.do(t, mutationRequest(f, "/api/v1/clients/export",
			test.body, test.header))
		if recorder.Code != 400 {
			t.Fatalf("body %q status = %d", test.body, recorder.Code)
		}
		if got := jsonOf(t, recorder)["code"]; got != test.code {
			t.Fatalf("body %q code = %v, want %q", test.body, got, test.code)
		}
	}
	if plane.countOf("client.export") != 0 {
		t.Fatal("a refused export reached the helper")
	}
}

// TestClientExportGateRefusalIsA503WithNoDispatch pins the fresh-only gate.
func TestClientExportGateRefusalIsA503WithNoDispatch(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return exportAnswer()
		}
		return map[string]any{"ok": true, "data": map[string]any{
			"management_active": false,
			"helper":            map[string]any{"degraded": false, "reconcile": "clean"},
			"lock":              map[string]any{"acquirable": true}}}, nil
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/export", `{"name": "phone"}`, ""))
	if recorder.Code != 503 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if plane.countOf("client.export") != 0 {
		t.Fatal("the export was dispatched through an unsatisfied gate")
	}
}

// TestClientExportPostSendFailureIsUncertain pins the single-dispatch rule for the read.
func TestClientExportPostSendFailureIsUncertain(t *testing.T) {
	f, _ := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return nil, &e3rpc.TransportError{Stage: e3rpc.StageRead}
		}
		return healthyStatus()
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/export", `{"name": "phone"}`, ""))
	if recorder.Code != 504 {
		t.Fatalf("status = %d", recorder.Code)
	}
	body := jsonOf(t, recorder)
	if body["code"] != "result_unknown" || body["uncertain"] != true {
		t.Fatalf("body = %v", body)
	}
}

// TestClientExportRejectsOversizedAndUnexpectedPayloads pins the two 502s.
func TestClientExportRejectsOversizedAndUnexpectedPayloads(t *testing.T) {
	oversized, _ := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return map[string]any{"ok": true, "data": map[string]any{
				"format":  "mihomo-yaml",
				"content": strings.Repeat("x", exportMaxBytes+1)}}, nil
		}
		return healthyStatus()
	})
	if recorder := oversized.do(t, mutationRequest(oversized,
		"/api/v1/clients/export", `{"name": "phone"}`, "")); recorder.Code != 502 {
		t.Fatalf("oversized status = %d", recorder.Code)
	}
	wrong, _ := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return map[string]any{"ok": true, "data": map[string]any{
				"format": "json", "content": "{}"}}, nil
		}
		return healthyStatus()
	})
	if recorder := wrong.do(t, mutationRequest(wrong,
		"/api/v1/clients/export", `{"name": "phone"}`, "")); recorder.Code != 502 {
		t.Fatalf("unexpected payload status = %d", recorder.Code)
	}
}

// TestClientExportAllowsTheLifecycleName pins the one name rule that differs between
// create and export: `legacy` is RESERVED for creation and EXPORTABLE by design, so an
// operator can inspect the lifecycle-closure client. Reusing the create validator here
// would refuse a request the oracle accepts.
func TestClientExportAllowsTheLifecycleName(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "client.export" {
			return exportAnswer()
		}
		return healthyStatus()
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/export",
		`{"name": "legacy"}`, ""))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if recorder.Body.String() != "proxies: []\n" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
	if disposition := recorder.Header().Get("Content-Disposition"); disposition != `attachment; filename="legacy-mihomo.yaml"` {
		t.Fatalf("Content-Disposition = %q", disposition)
	}
	if plane.countOf("client.export") != 1 {
		t.Fatalf("export calls = %d", plane.countOf("client.export"))
	}
}
