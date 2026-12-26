package e3rpc

// Transport tests over a REAL unix socket.
//
// The framing is the part that cannot be tested with a stub: a length prefix, a
// deadline that covers connect and both reads, and the rule that a post-send failure is
// UNCERTAIN. Each test below names one of those properties and, where it matters, uses
// a request that violates two rules at once so the order is visible.

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startDaemon runs a one-connection unix server. It returns the socket path.
func startDaemon(t *testing.T, answer func(request map[string]any, conn net.Conn)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbox-cm.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("AF_UNIX is unavailable here: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request, err := readRequest(conn)
		if err != nil {
			return
		}
		answer(request, conn)
	}()
	return path
}

func readRequest(conn net.Conn) (map[string]any, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header)
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	var request map[string]any
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, err
	}
	return request, nil
}

func writeFrame(conn net.Conn, verdict map[string]any) {
	body, _ := json.Marshal(verdict)
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	_, _ = conn.Write(frame)
}

// TestCallSendsTheEnvelopeAndReadsTheAnswer pins the wire shape.
func TestCallSendsTheEnvelopeAndReadsTheAnswer(t *testing.T) {
	var seen map[string]any
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		seen = request
		writeFrame(conn, map[string]any{"ok": true, "data": map[string]any{
			"management_active": true}})
	})
	client := NewClient(path)
	verdict, err := client.Call(t.Context(), "management.status", nil, nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if verdict["ok"] != true {
		t.Fatalf("verdict = %v", verdict)
	}
	if seen["v"] != Version || seen["op"] != "management.status" {
		t.Fatalf("request = %v", seen)
	}
	requestID, _ := seen["request_id"].(string)
	if !strings.HasPrefix(requestID, RequestPrefix) || len(requestID) != len(RequestPrefix)+32 {
		t.Fatalf("request_id = %q", requestID)
	}
}

// TestPayloadAndActorAreMergedIntoTheEnvelope pins the mutation shape without
// introducing a second envelope: payload keys travel at the top level and the actor is
// a nested object, exactly as the daemon reads them.
func TestPayloadAndActorAreMergedIntoTheEnvelope(t *testing.T) {
	var seen map[string]any
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		seen = request
		writeFrame(conn, map[string]any{"ok": true})
	})
	client := NewClient(path)
	if _, err := client.Call(t.Context(), "client.add",
		map[string]any{"name": "phone", "idempotency_key": "k1"},
		map[string]string{"session_fp": "abc"}); err != nil {
		t.Fatalf("call: %v", err)
	}
	if seen["name"] != "phone" || seen["idempotency_key"] != "k1" {
		t.Fatalf("payload not merged: %v", seen)
	}
	actor, ok := seen["actor"].(map[string]any)
	if !ok || actor["session_fp"] != "abc" {
		t.Fatalf("actor = %v", seen["actor"])
	}
}

// TestConnectFailureIsDefinitivelyNotDispatched pins the one stage a caller may retry
// safely: nothing reached the daemon.
func TestConnectFailureIsDefinitivelyNotDispatched(t *testing.T) {
	client := NewClient(filepath.Join(t.TempDir(), "absent.sock"))
	_, err := client.Call(t.Context(), "management.status", nil, nil)
	if err == nil {
		t.Fatal("a missing socket produced no error")
	}
	transport, ok := err.(*TransportError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	if transport.Stage != StageConnect {
		t.Fatalf("stage = %q", transport.Stage)
	}
	if transport.Uncertain() {
		t.Fatal("a connect failure was reported as uncertain")
	}
}

// TestPeerCloseAfterDispatchIsUncertain pins the rule that makes the difference
// between "retry" and "never retry": once the frame was written, silence is UNCERTAIN.
func TestPeerCloseAfterDispatchIsUncertain(t *testing.T) {
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		// Read the request and close without answering.
	})
	client := NewClient(path)
	_, err := client.Call(t.Context(), "client.add", nil, nil)
	transport, ok := err.(*TransportError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	if transport.Stage != StageRead {
		t.Fatalf("stage = %q", transport.Stage)
	}
	if !transport.Uncertain() {
		t.Fatal("a post-send failure was reported as definitively failed")
	}
}

// TestInvalidFrameLengthIsUncertain pins that a malformed header is not evidence the
// request failed: something answered, and what it did cannot be proven.
func TestInvalidFrameLengthIsUncertain(t *testing.T) {
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		_, _ = conn.Write([]byte{0, 0, 0, 0})
	})
	client := NewClient(path)
	_, err := client.Call(t.Context(), "management.status", nil, nil)
	transport, ok := err.(*TransportError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	if transport.Stage != StageFrame || !transport.Uncertain() {
		t.Fatalf("stage = %q uncertain = %v", transport.Stage, transport.Uncertain())
	}
}

// TestOversizedRequestIsRefusedBeforeDispatch pins the frame cap on the request side.
func TestOversizedRequestIsRefusedBeforeDispatch(t *testing.T) {
	client := NewClient(filepath.Join(t.TempDir(), "unused.sock"))
	blob := strings.Repeat("x", MaxFrame+1)
	_, err := client.Call(t.Context(), "client.add",
		map[string]any{"name": blob}, nil)
	transport, ok := err.(*TransportError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	if transport.Stage != StageSend || !transport.Uncertain() {
		// The oracle files an oversized request under `send` and therefore under
		// `uncertain`, even though nothing was written: the stage vocabulary is a
		// wire contract, so the parity here is deliberate.
		t.Fatalf("stage = %q uncertain = %v", transport.Stage, transport.Uncertain())
	}
}

// TestBudgetBoundsTheCallerNotTheHelper pins the caller-side deadline: a daemon that
// never answers produces read-uncertain after the budget, not a hang.
func TestBudgetBoundsTheCallerNotTheHelper(t *testing.T) {
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		time.Sleep(500 * time.Millisecond)
	})
	client := NewClient(path)
	client.Budgets = map[string]time.Duration{"management.status": 50 * time.Millisecond}
	started := time.Now()
	_, err := client.Call(t.Context(), "management.status", nil, nil)
	if time.Since(started) > 400*time.Millisecond {
		t.Fatalf("the call ignored its budget: %s", time.Since(started))
	}
	transport, ok := err.(*TransportError)
	if !ok || transport.Stage != StageRead || !transport.Uncertain() {
		t.Fatalf("error = %v", err)
	}
}

// TestHelperVerdictIsNotATransportError pins the distinction the broker depends on: an
// `ok:false` answer means the transport worked, so it must not trip a breaker.
func TestHelperVerdictIsNotATransportError(t *testing.T) {
	path := startDaemon(t, func(request map[string]any, conn net.Conn) {
		writeFrame(conn, map[string]any{"ok": false, "error": map[string]any{
			"code": "E_LOCK", "retriable": true}})
	})
	client := NewClient(path)
	verdict, err := client.Call(t.Context(), "client.add", nil, nil)
	if err != nil {
		t.Fatalf("a helper verdict became a transport error: %v", err)
	}
	if verdict["ok"] != false {
		t.Fatalf("verdict = %v", verdict)
	}
}
