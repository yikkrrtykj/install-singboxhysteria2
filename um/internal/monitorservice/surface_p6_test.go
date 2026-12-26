package monitorservice

// The P6 request-shape gate is the first security boundary on the credential
// surface: a malformed body must never reach the privileged helper. These tests
// pin the closed shape rules and the public-row projection directly.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

func TestP6BodyValidationIsClosed(t *testing.T) {
	valid := map[string]map[string]any{
		"probe.list":     {"name": "alice"},
		"probe.enroll":   {"name": "alice", "device": "laptop", "site_label": "home", "path_label": "ct"},
		"probe.revoke":   {"name": "alice", "device": "laptop", "probe_id": "p-1"},
		"probe.resume":   {"name": "alice", "device": "laptop"},
		"client.bundle":  {"name": "alice", "device": "laptop"},
		"windows.bundle": {"name": "alice", "device": "laptop"},
		"quality.bundle": {"name": "alice", "device": "laptop"},
	}
	refusals := []struct {
		op   string
		body map[string]any
		idem string
	}{
		{"probe.list", map[string]any{}, ""},
		{"probe.list", map[string]any{"name": "alice", "extra": 1}, ""},
		{"probe.list", map[string]any{"name": "alice", "cursor": "BAD CURSOR"}, ""},
		{"probe.enroll", map[string]any{"name": "alice", "device": "x", "site_label": "s", "path_label": "p"}, ""},
		{"probe.enroll", map[string]any{"name": "alice", "device": "x", "site_label": "", "path_label": "p"}, "0123456789abcdef"},
		{"probe.revoke", map[string]any{"name": "alice", "device": "x"}, ""},
		{"probe.revoke", map[string]any{"name": "alice", "device": "x", "probe_id": "p-1"}, "0123456789abcdef"},
		{"probe.resume", map[string]any{"name": "alice", "device": "x"}, "0123456789abcdef"},
		{"client.bundle", map[string]any{"name": "legacy", "device": "x"}, ""},
		{"quality.bundle", map[string]any{"name": "alice", "device": "x", "yaml": "x"}, ""},
	}
	for op, body := range valid {
		inbound := &monitorweb.Inbound{}
		if op == "probe.enroll" {
			inbound.IdempotencyKey = "0123456789abcdef"
		}
		if refusal := validateP6Body(op, body, inbound); refusal != nil {
			t.Fatalf("%s valid body refused: %+v", op, refusal)
		}
	}
	for _, test := range refusals {
		inbound := &monitorweb.Inbound{IdempotencyKey: test.idem}
		if refusal := validateP6Body(test.op, test.body, inbound); refusal == nil {
			t.Fatalf("%s %v must be refused", test.op, test.body)
		}
	}
}

func TestPublicDeviceIsAClosedProjection(t *testing.T) {
	valid := map[string]any{
		"name": "alice", "device": "laptop", "probe_id": "p-1",
		"server_id":          "0123456789abcdef0123456789abcdef",
		"certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"desired":            "active", "verified": "active",
		"verified_epoch": float64(1700000000),
		"ingest_url":     "https://203.0.113.7:9191/api/v1/remote-probes/ingest",
		"site_label":     "home", "path_label": "ct",
	}
	projected, refusal := publicDevice(valid)
	if refusal != nil {
		t.Fatalf("valid row refused: %+v", refusal)
	}
	for _, key := range []string{"name", "device", "probe_id", "server_id",
		"certificate_sha256", "desired", "verified", "verified_epoch",
		"ingest_url", "site_label", "path_label"} {
		if _, present := projected[key]; !present {
			t.Fatalf("projection is missing %q", key)
		}
	}
	for _, mutation := range []func(map[string]any){
		func(row map[string]any) { row["server_id"] = "short" },
		func(row map[string]any) { row["desired"] = "maybe" },
		func(row map[string]any) { row["ingest_url"] = "http://example.com/x" },
		func(row map[string]any) { row["site_label"] = "bad\nlabel" },
	} {
		row := map[string]any{}
		for key, value := range valid {
			row[key] = value
		}
		mutation(row)
		if _, refusal := publicDevice(row); refusal == nil {
			t.Fatalf("malformed row accepted: %v", row)
		}
	}
}

func TestP6SchemaRefusalIs400ThroughHTTP(t *testing.T) {
	f := newAuthFixture(t)
	// probe.list requires {"name"} and allows only cursor; {} is a closed 400.
	recorder := f.do(t, f.post("/api/v1/clients/probes/list", `{}`))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["code"] != "E_P6_SCHEMA" {
		t.Fatalf("code = %v", payload["code"])
	}
}

func TestP6WithoutBrokerAnswersE3Unavailable(t *testing.T) {
	recorder := &recorderStub{}
	_ = recorder
	response := p6Response(&Components{}, &monitorweb.Inbound{Body: []byte(`{"name":"alice"}`)}, "probe.list")
	if response.Status != 503 {
		t.Fatalf("status = %d", response.Status)
	}
}

// recorderStub keeps this file's imports minimal without importing httptest twice.
type recorderStub struct{}

var _ = testing.Short

// TestP6ProbeLifecycleSucceedsThroughTheHelper pins the four probe routes' success
// path: closed schema -> fresh gate -> helper verdict -> PUBLIC projection.
func TestP6ProbeLifecycleSucceedsThroughTheHelper(t *testing.T) {
	public := map[string]any{
		"name": "alice", "device": "laptop", "probe_id": "p-1",
		"server_id":          "0123456789abcdef0123456789abcdef",
		"certificate_sha256": strings.Repeat("ab", 32),
		"desired":            "active", "verified": "active",
		"verified_epoch": float64(1700000000),
		"ingest_url":     "https://203.0.113.7:9191/api/v1/remote-probes/ingest",
		"site_label":     "home", "path_label": "ct",
	}
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		switch op {
		case "management.status":
			return healthyStatus()
		case "probe.list":
			return map[string]any{"ok": true, "data": map[string]any{
				"devices": []any{public}, "next_cursor": nil}}, nil
		case "probe.enroll", "probe.resume":
			return map[string]any{"ok": true, "data": public}, nil
		case "probe.revoke":
			return map[string]any{"ok": true, "data": map[string]any{
				"revoked": true, "count": float64(1)}}, nil
		}
		return nil, fmt.Errorf("unexpected op %s", op)
	})
	list := f.do(t, mutationRequest(f, "/api/v1/clients/probes/list",
		`{"name": "alice"}`, ""))
	if list.Code != 200 {
		t.Fatalf("list status = %d (%s)", list.Code, list.Body.String())
	}
	var listBody map[string]any
	if err := json.Unmarshal(list.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	data, _ := listBody["data"].(map[string]any)
	devices, _ := data["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("devices = %v", data["devices"])
	}
	if _, leaked := listBody["debug"]; leaked {
		t.Fatal("helper debug material leaked")
	}

	enroll := f.do(t, mutationRequest(f, "/api/v1/clients/probes/enroll",
		`{"name": "alice", "device": "laptop", "site_label": "home", "path_label": "ct"}`,
		"0123456789abcdef"))
	if enroll.Code != 200 {
		t.Fatalf("enroll status = %d (%s)", enroll.Code, enroll.Body.String())
	}
	if plane.countOf("probe.enroll") == 0 {
		t.Fatal("probe.enroll was not dispatched")
	}

	revoke := f.do(t, mutationRequest(f, "/api/v1/clients/probes/revoke",
		`{"name": "alice", "device": "laptop", "probe_id": "p-1"}`, ""))
	if revoke.Code != 200 {
		t.Fatalf("revoke status = %d (%s)", revoke.Code, revoke.Body.String())
	}
	var revokeBody map[string]any
	_ = json.Unmarshal(revoke.Body.Bytes(), &revokeBody)
	if data, _ := revokeBody["data"].(map[string]any); data["revoked"] != true {
		t.Fatalf("revoke data = %v", revokeBody["data"])
	}

	resume := f.do(t, mutationRequest(f, "/api/v1/clients/probes/resume",
		`{"name": "alice", "device": "laptop"}`, ""))
	if resume.Code != 200 {
		t.Fatalf("resume status = %d (%s)", resume.Code, resume.Body.String())
	}
}

// TestP6BundleRefusesWithoutTheArtifact pins the read ORDER: with the fresh gate
// satisfied but no artifact installed, the bundle answers the closed artifact code
// and never reaches the credential RPC.
func TestP6BundleRefusesWithoutTheArtifact(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "management.status" {
			return healthyStatus()
		}
		return nil, fmt.Errorf("unexpected op %s", op)
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/bundle",
		`{"name": "alice", "device": "laptop"}`, ""))
	if recorder.Code != 503 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if payload["code"] != "E_P6_ARTIFACT" {
		t.Fatalf("code = %v", payload["code"])
	}
	if plane.countOf("client.bundle") > 0 {
		t.Fatal("client.bundle RPC must not run before the artifact read")
	}
}

// TestP6SlotContentionIs429 pins the one sensitive-delivery slot: a second bundle
// refuses BEFORE any artifact read or RPC.
func TestP6SlotContentionIs429(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "management.status" {
			return healthyStatus()
		}
		return nil, fmt.Errorf("unexpected op %s", op)
	})
	if !f.components.acquireP6Slot() {
		t.Fatal("slot must be free")
	}
	defer f.components.releaseP6Slot()
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/bundle",
		`{"name": "alice", "device": "laptop"}`, ""))
	if recorder.Code != 429 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if payload["code"] != "bundle_busy" {
		t.Fatalf("code = %v", payload["code"])
	}
	if plane.countOf("client.bundle") > 0 {
		t.Fatal("a busy slot must not dispatch")
	}
}

// TestP6PostDispatchTransportFailureIsResultUnknown pins the 504 contract: once the
// helper may have acted, the answer is uncertain and retriable, never a 503.
func TestP6PostDispatchTransportFailureIsResultUnknown(t *testing.T) {
	f, _ := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "management.status" {
			return healthyStatus()
		}
		return nil, &e3rpc.TransportError{Stage: "read", Detail: "connection reset"}
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/probes/list",
		`{"name": "alice"}`, ""))
	if recorder.Code != 504 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if payload["code"] != "result_unknown" || payload["uncertain"] != true {
		t.Fatalf("payload = %v", payload)
	}
}

// TestQualityWithoutAuthorityIsClosed pins the missing-authority answer: the fresh
// gate passes, the recipient cannot be opened, and no credential RPC runs.
func TestQualityWithoutAuthorityIsClosed(t *testing.T) {
	f, plane := mutationFixture(t, func(op string) (map[string]any, error) {
		if op == "management.status" {
			return healthyStatus()
		}
		return nil, fmt.Errorf("unexpected op %s", op)
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/quality-bundle",
		`{"name": "alice", "device": "laptop"}`, ""))
	if recorder.Code != 503 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if payload["code"] != "E_QUALITY_UNAVAILABLE" {
		t.Fatalf("code = %v", payload["code"])
	}
	if plane.countOf("client.bundle") > 0 {
		t.Fatal("quality must not dispatch before holding the recipient")
	}
}

// TestWindowsDownloadRejectsANonEmptyBody pins the empty-body contract of the
// software download.
func TestWindowsDownloadRejectsANonEmptyBody(t *testing.T) {
	f, _ := mutationFixture(t, func(op string) (map[string]any, error) {
		return healthyStatus()
	})
	recorder := f.do(t, mutationRequest(f, "/api/v1/clients/windows",
		`{"name": "alice"}`, ""))
	if recorder.Code != 400 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
}
