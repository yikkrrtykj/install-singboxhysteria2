package monitorservice

// The P6 request-shape gate is the first security boundary on the credential
// surface: a malformed body must never reach the privileged helper. These tests
// pin the closed shape rules and the public-row projection directly.

import (
	"encoding/json"
	"net/http"
	"testing"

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
