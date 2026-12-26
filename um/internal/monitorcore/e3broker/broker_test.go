package e3broker

// The broker's rules, one test per rule.
//
// The caller is a fake because none of these rules are about the socket: they are about
// what the BROKER is allowed to believe. The real transport is tested in e3rpc.

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeCaller records calls and answers from a queue of outcomes.
type fakeCaller struct {
	mu     sync.Mutex
	calls  []string
	answer func(op string) (map[string]any, error)
	delay  time.Duration
}

func (f *fakeCaller) Call(ctx context.Context, op string, payload map[string]any,
	actor map[string]string) (map[string]any, error) {

	f.mu.Lock()
	f.calls = append(f.calls, op)
	answer := f.answer
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return answer(op)
}

func (f *fakeCaller) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeCaller) countOf(op string) int {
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

// fakeClock is a monotonic clock a test moves by hand.
type fakeClock struct{ now time.Time }

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

// statusAnswer is a healthy management.status envelope.
func statusAnswer(active bool) (map[string]any, error) {
	return map[string]any{"ok": true, "data": map[string]any{
		"management_active": active,
		"management_state":  "active",
		"helper":            map[string]any{"degraded": false, "reconcile": "clean"},
		"lock":              map[string]any{"acquirable": true, "path": "/run/x.lock"},
	}}, nil
}

// listAnswer is a healthy client.list envelope.
func listAnswer() (map[string]any, error) {
	return map[string]any{"ok": true, "data": map[string]any{
		"clients": []any{map[string]any{"name": "phone"}}, "truncated": false}}, nil
}

func newBroker(client Caller, clock *fakeClock) *Broker {
	return New(client, Options{Clock: clock.Now})
}

// TestStatusIsServedFromTheCacheWithinTTL pins the happy path: one RPC, repeated reads
// inside the window.
func TestStatusIsServedFromTheCacheWithinTTL(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return statusAnswer(true)
	}}
	broker := newBroker(caller, clock)
	for attempt := 0; attempt < 3; attempt++ {
		read := broker.Status(false)
		if read.Transport != Fresh {
			t.Fatalf("attempt %d transport = %q", attempt, read.Transport)
		}
	}
	if caller.count() != 1 {
		t.Fatalf("calls = %d, want 1", caller.count())
	}
	if !broker.ManagementActive() {
		t.Fatal("a fresh active snapshot was not reported active")
	}
}

// TestStaleSnapshotIsServedButNotTrustedAsActive pins the split: display may use a
// stale document, writability may not.
func TestStaleSnapshotIsServedButNotTrustedAsActive(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return statusAnswer(true)
	}}
	broker := newBroker(caller, clock)
	broker.Status(false)
	clock.Advance(2*time.Second + time.Millisecond)
	// The attempt throttle is also 2s, so this read refreshes and stays fresh.
	if read := broker.Status(false); read.Transport != Fresh {
		t.Fatalf("transport = %q", read.Transport)
	}
	// Now let the refresh itself fail: the cache ages out.
	failing := &fakeCaller{answer: func(string) (map[string]any, error) {
		return nil, &fakeTransportError{}
	}}
	broker.client = failing
	clock.Advance(2*time.Second + time.Millisecond)
	read := broker.Status(false)
	if read.Transport != Stale || read.Payload == nil {
		t.Fatalf("transport = %q payload nil = %v", read.Transport, read.Payload == nil)
	}
	if broker.ManagementActive() {
		t.Fatal("a stale active snapshot was trusted for writability")
	}
}

// fakeTransportError stands in for e3rpc.TransportError without importing it.
type fakeTransportError struct{}

func (*fakeTransportError) Error() string { return "transport failed" }

// TestAttemptThrottleSharesOneOutcome pins that a second miss inside the window does
// not become a second RPC.
func TestAttemptThrottleSharesOneOutcome(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return nil, &fakeTransportError{}
	}}
	broker := newBroker(caller, clock)
	if read := broker.Status(false); read.Transport != Unavailable {
		t.Fatalf("transport = %q", read.Transport)
	}
	if read := broker.Status(false); read.Transport != Unavailable {
		t.Fatalf("second transport = %q", read.Transport)
	}
	if caller.count() != 1 {
		t.Fatalf("calls = %d, want 1 (the throttle did not hold)", caller.count())
	}
}

// TestBreakerOpensAfterThreeFailuresAndProbesAfterCooldown pins the breaker lifecycle.
func TestBreakerOpensAfterThreeFailuresAndProbesAfterCooldown(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return nil, &fakeTransportError{}
	}}
	broker := newBroker(caller, clock)
	for attempt := 0; attempt < 3; attempt++ {
		broker.Status(false)
		clock.Advance(2*time.Second + time.Millisecond)
	}
	if state := broker.BreakerState(); state != "open" {
		t.Fatalf("state = %q, want open", state)
	}
	// Inside the cooldown: no probe.
	before := caller.count()
	broker.Status(false)
	if caller.count() != before {
		t.Fatal("the breaker dispatched during its cooldown")
	}
	// After the cooldown the next read is THE half-open probe, and success closes it.
	caller.answer = func(string) (map[string]any, error) { return statusAnswer(true) }
	clock.Advance(10*time.Second + time.Millisecond)
	if read := broker.Status(false); read.Transport != Fresh {
		t.Fatalf("transport = %q", read.Transport)
	}
	if state := broker.BreakerState(); state != "closed" {
		t.Fatalf("state = %q after a successful probe", state)
	}
}

// TestHelperVerdictClosesTheBreaker pins the one asymmetry the Python broker documents:
// a semantic refusal proves the transport works, so it ENDS the failure streak.
func TestHelperVerdictClosesTheBreaker(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return nil, &fakeTransportError{}
	}}
	broker := newBroker(caller, clock)
	for attempt := 0; attempt < 3; attempt++ {
		broker.Status(false)
		clock.Advance(2*time.Second + time.Millisecond)
	}
	caller.answer = func(string) (map[string]any, error) {
		return map[string]any{"ok": false, "request_id": "web-1",
			"error": map[string]any{"code": "E_LOCK", "retriable": true}}, nil
	}
	clock.Advance(10*time.Second + time.Millisecond)
	read := broker.Status(false)
	if read.Verdict == nil || read.Verdict.Code != "E_LOCK" {
		t.Fatalf("verdict = %+v", read.Verdict)
	}
	if state := broker.BreakerState(); state != "closed" {
		t.Fatalf("state = %q after a helper verdict", state)
	}
}

// TestSingleFlightCollapsesConcurrentMisses pins one RPC for many readers.
func TestSingleFlightCollapsesConcurrentMisses(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{delay: 30 * time.Millisecond,
		answer: func(string) (map[string]any, error) { return statusAnswer(true) }}
	broker := newBroker(caller, clock)
	var group sync.WaitGroup
	for reader := 0; reader < 10; reader++ {
		group.Add(1)
		go func() {
			defer group.Done()
			broker.Status(false)
		}()
	}
	group.Wait()
	if caller.count() != 1 {
		t.Fatalf("calls = %d, want 1", caller.count())
	}
}

// TestInvalidationRetiresAnInFlightSnapshot pins the epoch rule: a snapshot captured
// before a confirmed mutation may never repopulate the cache.
func TestInvalidationRetiresAnInFlightSnapshot(t *testing.T) {
	clock := newFakeClock()
	release := make(chan struct{})
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		<-release
		return statusAnswer(false)
	}}
	broker := newBroker(caller, clock)
	done := make(chan Result, 1)
	go func() { done <- broker.Status(false) }()
	// Wait until the RPC is in flight, then invalidate.
	deadline := time.Now().Add(2 * time.Second)
	for caller.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	broker.InvalidateAfterClientMutation()
	close(release)
	read := <-done
	if read.Transport != Unavailable || read.Payload != nil {
		t.Fatalf("transport = %q payload = %v", read.Transport, read.Payload)
	}
	// The next read performs its own post-invalidation RPC.
	caller.answer = func(string) (map[string]any, error) { return statusAnswer(true) }
	clock.Advance(time.Millisecond)
	if read := broker.Status(false); read.Transport != Fresh {
		t.Fatalf("post-invalidation transport = %q", read.Transport)
	}
}

// TestListNeedsAClosedBreaker pins that a broken status plane also stops list reads.
func TestListNeedsAClosedBreaker(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(op string) (map[string]any, error) {
		if op == statusOp {
			return nil, &fakeTransportError{}
		}
		return listAnswer()
	}}
	broker := newBroker(caller, clock)
	for attempt := 0; attempt < 3; attempt++ {
		broker.Status(false)
		clock.Advance(2*time.Second + time.Millisecond)
	}
	if read := broker.ListClients(false); read.Transport != Unavailable {
		t.Fatalf("list transport = %q with an open breaker", read.Transport)
	}
	if caller.countOf(listOp) != 0 {
		t.Fatal("the list RPC ran while the breaker was open")
	}
}

// TestExportGateRefusesWithoutAFreshHealthyStatus pins the stricter gate: every
// refusal must dispatch ZERO client.export RPCs.
func TestExportGateRefusesWithoutAFreshHealthyStatus(t *testing.T) {
	cases := []struct {
		name   string
		answer func() (map[string]any, error)
	}{
		{"inactive", func() (map[string]any, error) { return statusAnswer(false) }},
		{"degraded", func() (map[string]any, error) {
			return map[string]any{"ok": true, "data": map[string]any{
				"management_active": true,
				"helper":            map[string]any{"degraded": true, "reconcile": "clean"},
				"lock":              map[string]any{"acquirable": true}}}, nil
		}},
		{"reconcile", func() (map[string]any, error) {
			return map[string]any{"ok": true, "data": map[string]any{
				"management_active": true,
				"helper":            map[string]any{"degraded": false, "reconcile": "dirty"},
				"lock":              map[string]any{"acquirable": true}}}, nil
		}},
		{"locked", func() (map[string]any, error) {
			return map[string]any{"ok": true, "data": map[string]any{
				"management_active": true,
				"helper":            map[string]any{"degraded": false, "reconcile": "clean"},
				"lock":              map[string]any{"acquirable": false}}}, nil
		}},
		{"unreachable", func() (map[string]any, error) { return nil, &fakeTransportError{} }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			clock := newFakeClock()
			var exports atomic.Int32
			caller := &fakeCaller{answer: func(op string) (map[string]any, error) {
				if op == exportOp {
					exports.Add(1)
				}
				return test.answer()
			}}
			broker := newBroker(caller, clock)
			_, err := broker.ExportClient(context.Background(), "phone",
				map[string]string{"session_fp": "abc"})
			var unavailable *BrokerUnavailable
			if !errors.As(err, &unavailable) {
				t.Fatalf("error = %v, want BrokerUnavailable", err)
			}
			if exports.Load() != 0 {
				t.Fatalf("client.export dispatched %d times on a refusal", exports.Load())
			}
		})
	}
}

// TestExportDispatchesExactlyOnceWhenTheGateIsSatisfied pins the success path and the
// fact that the sensitive result is not cached.
func TestExportDispatchesExactlyOnceWhenTheGateIsSatisfied(t *testing.T) {
	clock := newFakeClock()
	var exports atomic.Int32
	caller := &fakeCaller{answer: func(op string) (map[string]any, error) {
		if op == exportOp {
			exports.Add(1)
			return map[string]any{"ok": true, "data": map[string]any{
				"document": "YAML"}}, nil
		}
		return statusAnswer(true)
	}}
	broker := newBroker(caller, clock)
	verdict, err := broker.ExportClient(context.Background(), "phone",
		map[string]string{"session_fp": "abc"})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if verdict["ok"] != true || exports.Load() != 1 {
		t.Fatalf("verdict = %v exports = %d", verdict, exports.Load())
	}
	// A second export runs the gate again and dispatches again: no replay.
	if _, err := broker.ExportClient(context.Background(), "phone", nil); err != nil {
		t.Fatalf("second export: %v", err)
	}
	if exports.Load() != 2 {
		t.Fatalf("exports = %d, want 2", exports.Load())
	}
}

// TestMutationIsRefusedWhileTheBreakerIsOpen pins that no mutation is dispatched by a
// broker that does not trust the plane.
func TestMutationIsRefusedWhileTheBreakerIsOpen(t *testing.T) {
	clock := newFakeClock()
	caller := &fakeCaller{answer: func(string) (map[string]any, error) {
		return nil, &fakeTransportError{}
	}}
	broker := newBroker(caller, clock)
	for attempt := 0; attempt < 3; attempt++ {
		broker.Status(false)
		clock.Advance(2*time.Second + time.Millisecond)
	}
	before := caller.countOf("client.add")
	if _, err := broker.Mutate(context.Background(), "client.add",
		nil, nil); err == nil {
		t.Fatal("a mutation was dispatched with an open breaker")
	}
	if caller.countOf("client.add") != before {
		t.Fatal("the mutation RPC ran")
	}
}
