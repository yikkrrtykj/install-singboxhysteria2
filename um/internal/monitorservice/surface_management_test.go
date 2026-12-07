package monitorservice

// The management read projections.
//
// The helper is a fake because these tests are about the PROJECTION: which keys reach
// the browser, how an unreachable plane is described, and how a helper verdict maps to
// an HTTP status. The transport itself is tested in e3rpc with a real socket.

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
)

// fakePlane answers the broker and records what was dispatched.
type fakePlane struct {
	mu      sync.Mutex
	answer  func(op string) (map[string]any, error)
	calls   []string
	payload map[string]any
	actor   map[string]string
}

func (f *fakePlane) Call(_ context.Context, op string, payload map[string]any,
	actor map[string]string) (map[string]any, error) {
	f.mu.Lock()
	fn := f.answer
	f.calls = append(f.calls, op)
	f.payload = payload
	f.actor = actor
	f.mu.Unlock()
	return fn(op)
}

func (f *fakePlane) countOf(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, call := range f.calls {
		if call == op {
			total++
		}
	}
	return total
}

func (f *fakePlane) lastPayload() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.payload
}

func (f *fakePlane) lastActor() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.actor
}

func (f *fakePlane) setAnswer(answer func(op string) (map[string]any, error)) {
	f.mu.Lock()
	f.answer = answer
	f.mu.Unlock()
}

// healthyStatus is the daemon's status envelope, with one field the whitelist must drop.
func healthyStatus() (map[string]any, error) {
	return map[string]any{"ok": true, "data": map[string]any{
		"management_state":  "active",
		"management_active": true,
		"helper": map[string]any{"degraded": false, "reconcile": "clean",
			"secret_path": "/root/helper", "build": "unreviewed"},
		"lock": map[string]any{"acquirable": true, "path": "/run/sing-box/config.lock"},
		"last_transaction": map[string]any{"generation": 7, "op": "client.add",
			"outcome": "committed", "ended_at": "2026-12-06T11:00:00Z",
			"actor": "must-not-leak"},
		"debug": "must-not-leak",
	}}, nil
}

// healthyList is the daemon's list envelope.
func healthyList() (map[string]any, error) {
	return map[string]any{"ok": true, "data": map[string]any{
		"clients": []any{map[string]any{
			"name": "phone", "protocols": []any{"vless"}, "reserved": false,
			"mutable": true, "source": "external",
			"credential": "must-not-leak", "uuid": "must-not-leak"}},
		"truncated": false,
	}}, nil
}

// managementFixture installs a broker over a fake plane on a fresh runtime.
func managementFixture(t *testing.T, answer func(op string) (map[string]any, error)) (*surfaceFixture, *fakePlane) {
	t.Helper()
	f := newSurfaceFixture(t)
	plane := &fakePlane{answer: answer}
	f.components.Management = e3broker.New(plane, e3broker.Options{})
	return f, plane
}

// TestManagementStatusProjectsTheWhitelist pins what may cross the boundary: lock.path,
// helper build details and any field the daemon grows later must not appear.
func TestManagementStatusProjectsTheWhitelist(t *testing.T) {
	f, _ := managementFixture(t, func(string) (map[string]any, error) {
		return healthyStatus()
	})
	recorder := f.do(t, f.authed("/api/v1/management/status"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["ok"] != true || payload["transport"] != e3broker.Fresh {
		t.Fatalf("envelope = %v", payload)
	}
	if payload["management_active"] != true || payload["monitor_running"] != true {
		t.Fatalf("flags = %v", payload)
	}
	data, _ := payload["data"].(map[string]any)
	lock, _ := data["lock"].(map[string]any)
	if _, present := lock["path"]; present {
		t.Fatal("lock.path crossed the boundary")
	}
	helper, _ := data["helper"].(map[string]any)
	if _, present := helper["secret_path"]; present {
		t.Fatal("an unreviewed helper field crossed the boundary")
	}
	if _, present := data["debug"]; present {
		t.Fatal("an unreviewed data field crossed the boundary")
	}
	lastTx, _ := data["last_transaction"].(map[string]any)
	if _, present := lastTx["actor"]; present {
		t.Fatal("the actor crossed the boundary")
	}
}

// TestClientsProjectTheWhitelist pins the per-row projection.
func TestClientsProjectTheWhitelist(t *testing.T) {
	f, _ := managementFixture(t, func(op string) (map[string]any, error) {
		if op == "client.list" {
			return healthyList()
		}
		return healthyStatus()
	})
	recorder := f.do(t, f.authed("/api/v1/clients"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data, _ := payload["data"].(map[string]any)
	clients, _ := data["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("clients = %v", data["clients"])
	}
	row, _ := clients[0].(map[string]any)
	if _, present := row["credential"]; present {
		t.Fatal("a credential crossed the boundary")
	}
	if _, present := row["uuid"]; present {
		t.Fatal("an identity field crossed the boundary")
	}
	if row["name"] != "phone" || row["source"] != "external" {
		t.Fatalf("row = %v", row)
	}
}

// TestUnreachableHelperIsA503NotAnEmptyDocument pins the honest failure. A fabricated
// empty list would read as "this deployment has no clients".
func TestUnreachableHelperIsA503NotAnEmptyDocument(t *testing.T) {
	f, _ := managementFixture(t, func(string) (map[string]any, error) {
		return nil, errors.New("dial failed")
	})
	for _, path := range []string{"/api/v1/management/status", "/api/v1/clients"} {
		recorder := f.do(t, f.authed(path))
		if recorder.Code != 503 {
			t.Fatalf("%s status = %d", path, recorder.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload["code"] != "e3_unavailable" || payload["retriable"] != true {
			t.Fatalf("%s payload = %v", path, payload)
		}
		if _, present := payload["data"]; present {
			t.Fatalf("%s fabricated a data document", path)
		}
	}
}

// TestHelperVerdictMapsThroughTheErrorTable pins the code-to-status table and the
// deny-by-default verdict projection.
func TestHelperVerdictMapsThroughTheErrorTable(t *testing.T) {
	f, _ := managementFixture(t, func(string) (map[string]any, error) {
		return map[string]any{"ok": false, "request_id": "web-abc",
			"error": map[string]any{"code": "E_LOCK", "stage": "lock",
				"retriable": true, "detail": "configuration lock held",
				"secret": "must-not-leak"}}, nil
	})
	recorder := f.do(t, f.authed("/api/v1/management/status"))
	if recorder.Code != 423 {
		t.Fatalf("status = %d, want 423 for E_LOCK", recorder.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["code"] != "E_LOCK" || payload["retriable"] != true ||
		payload["request_id"] != "web-abc" || payload["stage"] != "lock" {
		t.Fatalf("payload = %v", payload)
	}
	if _, present := payload["secret"]; present {
		t.Fatal("an unreviewed verdict field crossed the boundary")
	}
}

// TestConvergenceIsAllOrNothing pins the post-mutation read: both snapshots or a 503.
func TestConvergenceIsAllOrNothing(t *testing.T) {
	f, plane := managementFixture(t, func(op string) (map[string]any, error) {
		if op == "client.list" {
			return healthyList()
		}
		return healthyStatus()
	})
	recorder := f.do(t, f.authed("/api/v1/clients/convergence"))
	if recorder.Code != 200 {
		t.Fatalf("status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"status", "clients"} {
		block, ok := payload[key].(map[string]any)
		if !ok || block["transport"] != e3broker.Fresh {
			t.Fatalf("%s block = %v", key, payload[key])
		}
	}

	// The list half failing must close the WHOLE view.
	plane.setAnswer(func(op string) (map[string]any, error) {
		if op == "client.list" {
			return nil, errors.New("list failed")
		}
		return healthyStatus()
	})
	if recorder := f.do(t, f.authed("/api/v1/clients/convergence")); recorder.Code != 503 {
		t.Fatalf("status = %d with a failing list, want 503", recorder.Code)
	}
}

// TestSessionManagementActiveIsFreshOnly pins the session probe's flag: a stale
// "active" is never reported, because the page uses it to decide what to offer.
func TestSessionManagementActiveIsFreshOnly(t *testing.T) {
	clock := &fakeBrokerClock{now: time.Now()}
	f := newSurfaceFixture(t)
	plane := &fakePlane{answer: func(string) (map[string]any, error) {
		return healthyStatus()
	}}
	f.components.Management = e3broker.New(plane,
		e3broker.Options{Clock: func() time.Time { return clock.now }})

	readSession := func() map[string]any {
		recorder := f.do(t, f.authed("/api/v1/session"))
		var payload map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}
	// The probe itself does not refresh the broker; a status read does.
	if active, _ := readSession()["management_active"].(bool); active {
		t.Fatal("management_active is true with no snapshot")
	}
	if recorder := f.do(t, f.authed("/api/v1/management/status")); recorder.Code != 200 {
		t.Fatalf("status = %d", recorder.Code)
	}
	if active, _ := readSession()["management_active"].(bool); !active {
		t.Fatal("a fresh active snapshot was not reflected in the session probe")
	}
	clock.now = clock.now.Add(3 * time.Second)
	if active, _ := readSession()["management_active"].(bool); active {
		t.Fatal("a stale active snapshot was reported as current")
	}
}

// fakeBrokerClock is a movable wall clock for the broker.
type fakeBrokerClock struct{ now time.Time }
