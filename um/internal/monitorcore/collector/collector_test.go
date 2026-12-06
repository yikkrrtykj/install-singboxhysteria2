package collector

// The rules under test here are the ones that decide whether a quiet monitor
// looks broken: staleness, heartbeat handling, backoff pacing and the promise
// that a transport failure never erases counters that were already observed.
//
// These tests drive the collector through its dial seam with scripted streams.
// That is not a substitute for the real protocol experiment -- it is the unit
// boundary where the reconnect and staleness rules live, and it is exercised
// separately from the framing tests in the wire package.

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/wire"
)

// scriptStep is one thing a scripted stream does.
type scriptStep struct {
	batch     tracker.Batch
	heartbeat bool
	err       error
}

type scriptedStream struct {
	steps  []scriptStep
	closed bool
}

func (s *scriptedStream) Batch(ctx context.Context) (tracker.Batch, bool, error) {
	if len(s.steps) == 0 {
		return tracker.Batch{}, false, errors.New("script exhausted")
	}
	step := s.steps[0]
	s.steps = s.steps[1:]
	if step.err != nil {
		return tracker.Batch{}, false, step.err
	}
	return step.batch, step.heartbeat, nil
}

func (s *scriptedStream) Close() error {
	s.closed = true
	return nil
}

func newTestCollector(t *testing.T, clock func() float64) *Collector {
	t.Helper()
	c, err := New(Config{URL: "http://127.0.0.1:9091", Interval: 2.0, ClosedTTL: 600})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if clock != nil {
		c.clock = clock
	}
	return c
}

func dataBatch(id, user, inbound string) tracker.Batch {
	return tracker.Batch{Events: []tracker.Event{{
		Type: "NEW", ID: id,
		Connection: &tracker.ConnFields{
			ID: id, User: user, Inbound: inbound,
			CreatedAt: 1757000000000, UplinkTotal: 10, DownlinkTotal: 20,
			HasUplinkTotal: true, HasDownlinkTotal: true,
		},
	}}}
}

func TestRefusesNonLoopbackURL(t *testing.T) {
	for _, url := range []string{"http://10.0.0.1:9091", "http://0.0.0.0:9091", "http://example.com"} {
		if _, err := New(Config{URL: url, Interval: 2.0}); err == nil {
			t.Fatalf("%s was accepted; the monitor would send a token off-box", url)
		}
	}
}

func TestStaleLifecycle(t *testing.T) {
	now := 1757000000.0
	c := newTestCollector(t, func() float64 { return now })

	if c.Status().Stale {
		t.Fatal("a fresh collector must not start stale")
	}

	// A data batch is health.
	c.Apply(dataBatch("r1", "vmix-01", "vless-in"), now)
	if c.Status().Stale {
		t.Fatal("data did not clear staleness")
	}
	if got := c.Status().LastSuccessAt; got != now {
		t.Fatalf("last_success_at = %v, want %v", got, now)
	}

	// A failure marks stale but keeps the counters.
	c.fail(errors.New("dial refused"))
	status := c.Status()
	if !status.Stale || status.ConsecutiveFailures != 1 {
		t.Fatalf("failure did not mark stale: %+v", status)
	}
	if !strings.Contains(status.LastError, "dial refused") {
		t.Fatalf("last_error = %q", status.LastError)
	}
	snap := c.Snapshot(now)
	if got := snap.O.Get("active_connections").I; got != 1 {
		t.Fatalf("a transport failure erased counters: active_connections = %d", got)
	}
	if stale := snap.O.Get("stale"); stale == nil || !stale.B {
		t.Fatal("snapshot does not report stale")
	}

	// A heartbeat must NOT clear staleness: silence is not evidence of health.
	c.Apply(tracker.Batch{}, now)
	if !c.Status().Stale {
		t.Fatal("an empty heartbeat cleared staleness")
	}
	if c.Status().ConsecutiveFailures != 1 {
		t.Fatal("a heartbeat reset the failure count")
	}

	// The next real batch does clear it.
	c.Apply(dataBatch("r2", "vmix-01", "hy2-in"), now+1)
	status = c.Status()
	if status.Stale || status.ConsecutiveFailures != 0 || status.LastError != "" {
		t.Fatalf("data did not restore health: %+v", status)
	}
}

func TestSnapshotCarriesHealthFields(t *testing.T) {
	now := 1757000000.0
	c := newTestCollector(t, func() float64 { return now })
	encoded, err := pyval.Encode(c.Snapshot(now), pyval.Compact)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	text := string(encoded)
	// Never observed yet: null, not the epoch.
	if !strings.Contains(text, `"last_success_at":null`) {
		t.Fatalf("last_success_at is not null before any success: %s", text)
	}
	if !strings.Contains(text, `"last_error":null`) {
		t.Fatalf("last_error is not null when there is no error: %s", text)
	}
	if !strings.Contains(text, `"stale":false`) {
		t.Fatalf("stale missing from snapshot: %s", text)
	}
	if !strings.Contains(text, `"generated_at":"`) {
		t.Fatalf("generated_at missing from snapshot: %s", text)
	}
}

func TestSecretIsRedactedFromErrors(t *testing.T) {
	t.Setenv(SecretEnv, "")
	c, err := New(Config{URL: "http://127.0.0.1:9091", Interval: 2.0, Secret: "s3cr3t-token"})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	c.fail(errors.New("handshake failed for Bearer s3cr3t-token"))
	if strings.Contains(c.Status().LastError, "s3cr3t-token") {
		t.Fatalf("the bearer token leaked into last_error: %q", c.Status().LastError)
	}
	if !strings.Contains(c.Status().LastError, "[redacted]") {
		t.Fatalf("last_error was not redacted: %q", c.Status().LastError)
	}

	// The environment copy of the secret is redacted too, so a deployment that
	// exports it instead of passing a flag is not silently exposed.
	os.Setenv(SecretEnv, "env-token-value")
	defer os.Unsetenv(SecretEnv)
	c.fail(errors.New("env-token-value appeared here"))
	if strings.Contains(c.Status().LastError, "env-token-value") {
		t.Fatalf("the environment secret leaked: %q", c.Status().LastError)
	}
}

// blockingStream never yields data: it announces that it was reached and then
// waits for cancellation. It is how a test holds the run loop still without
// polling collector state from another goroutine (which would be a data race).
type blockingStream struct {
	entered chan struct{}
	once    sync.Once
}

func (b *blockingStream) Batch(ctx context.Context) (tracker.Batch, bool, error) {
	b.once.Do(func() { close(b.entered) })
	<-ctx.Done()
	return tracker.Batch{}, false, ctx.Err()
}

func (b *blockingStream) Close() error { return nil }

func TestRunReconnectsAndMarksStale(t *testing.T) {
	now := 1757000000.0
	c := newTestCollector(t, func() float64 { return now })

	var attempts int
	first := &scriptedStream{steps: []scriptStep{
		{batch: dataBatch("r1", "vmix-01", "vless-in")},
		{heartbeat: true},
		{err: errors.New("connection reset by peer")},
	}}
	second := &scriptedStream{steps: []scriptStep{
		{batch: dataBatch("r2", "vmix-01", "hy2-in")},
		{err: errors.New("scripted end")},
	}}
	hold := &blockingStream{entered: make(chan struct{})}

	c.dial = func(ctx context.Context, cfg wire.StreamConfig) (EventStream, error) {
		attempts++
		switch attempts {
		case 1:
			return first, nil
		case 2:
			// A failed connect is staleness, not termination: the loop retries.
			return nil, errors.New("dial tcp: connection refused")
		case 3:
			return second, nil
		}
		return hold, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx)
	}()

	// The fourth stream is reached only after both data batches were applied, so
	// waiting for it is a deterministic "the work is done" signal. Cancelling
	// then ends the loop; every assertion below runs after Run has returned, so
	// the test never reads collector state concurrently with the loop.
	select {
	case <-hold.entered:
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatalf("the collector never reached a fourth connection attempt (attempts=%d)", attempts)
	}
	cancel()
	<-done

	if attempts < 4 {
		t.Fatalf("the collector did not reconnect: attempts = %d", attempts)
	}
	if !first.closed {
		t.Fatal("the failed stream was not closed before reconnecting")
	}
	if got := c.Tracker().BatchCount; got != 2 {
		t.Fatalf("batch_count = %d, want 2 (one data batch per stream, tracker not restarted)", got)
	}
	if got := c.Status().ConsecutiveFailures; got == 0 {
		t.Fatal("the reconnect loop ended without ever recording a failure")
	}
}

func TestBackoffIsCapped(t *testing.T) {
	d := initialBackoff
	want := []time.Duration{
		400 * time.Millisecond, 800 * time.Millisecond, 1600 * time.Millisecond,
		2 * time.Second, 2 * time.Second,
	}
	for i, expected := range want {
		d = nextBackoff(d)
		if d != expected {
			t.Fatalf("step %d: backoff = %s, want %s", i, d, expected)
		}
	}
}
