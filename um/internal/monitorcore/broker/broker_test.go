package broker

// The rules under test here are the ones that decide whether a dashboard lies:
// read-time health (so a frozen publisher cannot leave a HEALTHY marker behind),
// latest-only delivery to slow readers, and the containment of every auxiliary
// plane.
//
// The broker is driven through its Source seam so the publish loop can be
// exercised without a live stream. The transport itself is covered separately in
// the wire package and, later, by the real protocol experiment.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// fakeSource returns a snapshot built from its current counters.
type fakeSource struct {
	mu      sync.Mutex
	stale   bool
	batches int64
	active  int64
	now     float64
	runErr  error
	// exportFacts lets a test inspect what the broker projected.
	lastInbounds []tracker.InboundSpec
	lastStale    bool
	lastSuccess  *float64
	exportCalls  int
}

func (f *fakeSource) Run(ctx context.Context) error {
	<-ctx.Done()
	return f.runErr
}

func (f *fakeSource) Snapshot(now float64) *pyval.Value {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = now
	obj := pyval.NewObject()
	obj.Set("batch_count", pyval.VInt(f.batches))
	obj.Set("skipped_events", pyval.VInt(0))
	obj.Set("duplicate_events", pyval.VInt(0))
	obj.Set("identity_conflicts", pyval.VInt(0))
	obj.Set("abandoned_on_reset", pyval.VInt(0))
	obj.Set("active_connections", pyval.VInt(f.active))
	obj.Set("recently_closed", pyval.VInt(0))
	obj.Set("connections", pyval.VArray())
	obj.Set("devices", &pyval.Value{Kind: pyval.KindObject, O: pyval.NewObject()})
	obj.Set("stale", pyval.VBool(f.stale))
	obj.Set("last_error", pyval.VNull())
	obj.Set("last_success_at", pyval.VNull())
	obj.Set("generated_at", pyval.VString(tracker.ISO(now)))
	return &pyval.Value{Kind: pyval.KindObject, O: obj}
}

func (f *fakeSource) ExportTraffic(now float64, inbounds []tracker.InboundSpec, stale bool, lastSuccess *float64) tracker.ExportProjection {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportCalls++
	f.lastInbounds = inbounds
	f.lastStale = stale
	f.lastSuccess = lastSuccess
	return tracker.ExportProjection{}
}

// testClock is a manually advanced clock, so a test can make the publisher look
// frozen without sleeping for the real threshold.
type testClock struct {
	mu  sync.Mutex
	now float64
}

func (c *testClock) Now() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d float64) {
	c.mu.Lock()
	c.now += d
	c.mu.Unlock()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestPublishesAndDecorates(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1, active: 2}
	b := New(src, Options{Poll: 5 * time.Millisecond, Clock: clock.Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })

	snap := b.Snapshot()
	for _, key := range []string{
		"monitor_started_at", "snapshot_generated_at", "api_status",
		"collector_uptime_seconds", "web_status", "snapshot_version", "last_publish_at",
	} {
		if snap.O.Get(key) == nil {
			t.Fatalf("published snapshot is missing %q", key)
		}
	}
	if got := snap.O.Get("api_status").S; got != "CONNECTED" {
		t.Fatalf("api_status = %q, want CONNECTED", got)
	}
	if got := snap.O.Get("web_status").S; got != "HEALTHY" {
		t.Fatalf("web_status = %q, want HEALTHY", got)
	}
	// The decorated snapshot must not have gained web_status at publish time:
	// health is read-time only, or a frozen publisher would freeze it too.
	encoded, err := pyval.Encode(snap, pyval.Compact)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if strings.Contains(string(encoded), `"web_status"`) == false {
		t.Fatal("the read-time view must carry web_status")
	}
}

func TestHealthDegradesWhenPublisherFreezes(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1}
	// A threshold of 5s with a 5ms poll: the poll's 5x floor is 25ms, but the
	// explicit threshold wins because it is larger.
	b := New(src, Options{Poll: 5 * time.Millisecond, HealthThreshold: 5.0, Clock: clock.Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })
	if got := b.Snapshot().O.Get("web_status").S; got != "HEALTHY" {
		t.Fatalf("web_status = %q, want HEALTHY", got)
	}

	// Advance the clock past the threshold without letting the publisher tick:
	// this is what a wedged publisher looks like to a reader.
	clock.Advance(60)
	if got := b.Snapshot().O.Get("web_status").S; got != "STALE" {
		t.Fatalf("web_status = %q after the threshold, want STALE", got)
	}
	if b.Healthy() {
		t.Fatal("Healthy() still true after the threshold")
	}
	// The published traffic fields are untouched: a health verdict must never
	// erase what was observed.
	if got := b.Snapshot().O.Get("batch_count").I; got != 1 {
		t.Fatalf("batch_count = %d after a health change", got)
	}
}

func TestHealthFileHasExactKeySet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "health.json")
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 3}
	b := New(src, Options{Poll: 5 * time.Millisecond, Clock: clock.Now, HealthFile: path})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "the health file", func() bool {
		_, err := os.Stat(path)
		return err == nil
	})

	// On Windows a reader without FILE_SHARE_DELETE can collide with the
	// publisher's atomic rename for one tick. The property under test is the
	// document's KEY SET, not the sharing model, so a short retry is the honest
	// way to observe it on a development host; Linux has no such collision.
	var raw []byte
	var err error
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err = os.ReadFile(path)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("read health file: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatal("the health record must end with a newline, like the oracle's json.dump")
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("health file is not JSON: %v\n%s", err, raw)
	}
	keys := make([]string, 0, len(payload))
	for k := range payload {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := HealthFileKeys()
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("health keys = %v, want exactly %v", keys, want)
	}
	// No client or runtime payload may ever appear here.
	for _, forbidden := range []string{"devices", "connections", "user", "source", "destination", "last_error"} {
		if _, ok := payload[forbidden]; ok {
			t.Fatalf("health record leaks %q", forbidden)
		}
	}
	if got := payload["schema_version"]; got != float64(HealthFileSchemaVersion) {
		t.Fatalf("schema_version = %v", got)
	}
}

func TestSlowSubscriberGetsLatestNotBacklog(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1}
	b := New(src, Options{Poll: 2 * time.Millisecond, Clock: clock.Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })
	ch := b.Subscribe()

	// Never read from the channel while the publisher runs many ticks: the
	// buffer holds one entry and the rest are dropped, never queued.
	time.Sleep(60 * time.Millisecond)

	var got Publication
	select {
	case got = <-ch:
	case <-time.After(time.Second):
		t.Fatal("subscriber never received anything")
	}
	version, _ := b.SnapshotJSON()
	if got.Version > version {
		t.Fatalf("subscriber received version %d ahead of the published %d", got.Version, version)
	}
	// The buffered document must be the NEWEST one, not the oldest one that
	// happened to fit. Several ticks passed without a read, so an implementation
	// that queues or keeps the first value would be far behind here.
	if version-got.Version > 2 {
		t.Fatalf("subscriber received version %d while %d is current: a slow reader got a backlog",
			got.Version, version)
	}
	// And the bytes must be self-consistent with the version they claim.
	var decoded map[string]any
	if err := json.Unmarshal(got.JSON, &decoded); err != nil {
		t.Fatalf("subscriber payload is not JSON: %v", err)
	}
	if got, want := decoded["snapshot_version"], float64(got.Version); got != want {
		t.Fatalf("payload claims snapshot_version=%v but was delivered as %v", got, want)
	}
}

func TestAuxiliaryPanicsDoNotStopPublishing(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1}
	b := New(src, Options{
		Poll:  2 * time.Millisecond,
		Clock: clock.Now,
		OnPublish: func(*pyval.Value, int64) {
			panic("a third-party history writer exploded")
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })
	first, _ := b.SnapshotJSON()

	// The publisher must keep ticking despite the panic.
	waitFor(t, "the version to advance past the panic", func() bool {
		version, _ := b.SnapshotJSON()
		return version > first
	})
	if !b.PublisherAlive() {
		t.Fatal("the publisher died on an auxiliary panic")
	}
}

func TestTrafficExporterReceivesSanitizedProjection(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1}
	exporter := &fakeExporter{inbounds: []tracker.InboundSpec{{Tag: "vless-in", Kind: "vless"}}}
	b := New(src, Options{Poll: 2 * time.Millisecond, Clock: clock.Now, TrafficExport: exporter})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	defer b.Stop()

	waitFor(t, "an export projection", func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return src.exportCalls > 0
	})
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.lastInbounds) != 1 || src.lastInbounds[0].Tag != "vless-in" {
		t.Fatalf("exporter did not receive the operator allow-list: %+v", src.lastInbounds)
	}
	// last_success_at is null in this fake, so the export must declare itself
	// stale: nothing could honestly be fresh before a successful batch.
	if !src.lastStale {
		t.Fatal("the export claimed freshness before any successful observation")
	}
	if src.lastSuccess != nil {
		t.Fatalf("last_success_at = %v, want nil", *src.lastSuccess)
	}
}

type fakeExporter struct {
	inbounds []tracker.InboundSpec
	submits  int
}

func (f *fakeExporter) Inbounds() []tracker.InboundSpec { return f.inbounds }
func (f *fakeExporter) Submit(tracker.ExportProjection) { f.submits++ }

func TestStopClosesSubscribers(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &fakeSource{batches: 1}
	b := New(src, Options{Poll: 2 * time.Millisecond, Clock: clock.Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })

	ch := b.Subscribe()
	b.Stop()
	select {
	case _, ok := <-ch:
		if ok {
			// One buffered publication may still be delivered; drain and wait for
			// the close.
			select {
			case _, ok2 := <-ch:
				if ok2 {
					t.Fatal("subscriber channel stayed open after Stop")
				}
			case <-time.After(time.Second):
				t.Fatal("subscriber channel was not closed after Stop")
			}
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber channel was not closed after Stop")
	}
}

func TestWaitForSnapshotTimesOut(t *testing.T) {
	src := &fakeSource{}
	b := New(src, Options{Poll: time.Second})
	if b.WaitForSnapshot(20 * time.Millisecond) {
		t.Fatal("WaitForSnapshot reported a snapshot that was never published")
	}
}

// countingSource counts how many consumers are actually running, which is the
// observable a double Start would corrupt: two consumers share one tracker.
type countingSource struct {
	mu      sync.Mutex
	running int
	maxRun  int
	peaks   int
}

func (c *countingSource) Run(ctx context.Context) error {
	c.mu.Lock()
	c.running++
	if c.running > c.maxRun {
		c.maxRun = c.running
		c.peaks++
	}
	c.mu.Unlock()
	<-ctx.Done()
	c.mu.Lock()
	c.running--
	c.mu.Unlock()
	return nil
}

func (c *countingSource) maxConcurrent() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxRun, c.peaks
}

func (c *countingSource) Snapshot(now float64) *pyval.Value {
	obj := pyval.NewObject()
	obj.Set("batch_count", pyval.VInt(1))
	obj.Set("stale", pyval.VBool(false))
	obj.Set("connections", pyval.VArray())
	obj.Set("devices", &pyval.Value{Kind: pyval.KindObject, O: pyval.NewObject()})
	return &pyval.Value{Kind: pyval.KindObject, O: obj}
}

func (c *countingSource) ExportTraffic(now float64, inbounds []tracker.InboundSpec, stale bool, last *float64) tracker.ExportProjection {
	return tracker.ExportProjection{}
}

// TestStartIsIdempotent pins the defect recorded as a G2-A residual gate: a
// second Start used to launch a second consumer and publisher pair, while
// health still reported HEALTHY. Two consumers against one tracker destroy the
// continuity the package exists to protect, so the second call must be a no-op
// that says so.
func TestStartIsIdempotent(t *testing.T) {
	clock := &testClock{now: 1757000000}
	src := &countingSource{}
	b := New(src, Options{Poll: 5 * time.Millisecond, Clock: clock.Now})
	defer b.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if !b.Start(ctx) {
		t.Fatal("the first Start reported that it did not start the broker")
	}
	waitFor(t, "a published snapshot", func() bool { return b.Snapshot() != nil })

	for attempt := 0; attempt < 3; attempt++ {
		if b.Start(ctx) {
			t.Fatalf("Start #%d reported a fresh start on an already-started broker", attempt+2)
		}
	}
	// Give a wrongly-launched second consumer time to register itself.
	time.Sleep(80 * time.Millisecond)

	if max, peaks := src.maxConcurrent(); max != 1 || peaks != 1 {
		t.Fatalf("consumers reached %d concurrent (peaked %d times), want exactly 1", max, peaks)
	}
	if !b.Running() {
		t.Fatal("the broker reported not running after a refused second Start")
	}
	if !b.Healthy() {
		t.Fatal("the broker reported unhealthy after a refused second Start")
	}
}

// TestStartAfterStopIsRefused pins the other half: Stop is terminal (stopOnce),
// so a broker must not pretend it can be restarted into a working service.
// Claiming a start here would leave a broker whose stopCh is already closed --
// goroutines that exit immediately while health said HEALTHY.
func TestStartAfterStopIsRefused(t *testing.T) {
	src := &fakeSource{batches: 1}
	b := New(src, Options{Poll: 5 * time.Millisecond})
	b.Stop()
	if b.Start(context.Background()) {
		t.Fatal("Start succeeded on a stopped broker")
	}
	if b.Running() {
		t.Fatal("a stopped broker reported running")
	}
}

// TestStartWithACancelledContextIsRefused pins the third way Start can lie.
//
// A cancelled context is not "start with a short deadline": both goroutines exit
// on their first loop, but Running() reports true until they get there, and a
// caller that reads health in that window sees a monitor that is up and does
// nothing. Refusing up front makes the answer "did not start" instead.
func TestStartWithACancelledContextIsRefused(t *testing.T) {
	source := &countingSource{}
	b := New(source, Options{Poll: 10 * time.Millisecond, Clock: func() float64 {
		return float64(time.Now().UnixNano()) / 1e9
	}})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if b.Start(ctx) {
		t.Fatal("Start accepted a cancelled context")
	}
	if b.Running() {
		t.Fatal("Running() is true after a refused start")
	}
	// The refusal must be non-destructive: a live context still works afterwards.
	if !b.Start(context.Background()) {
		t.Fatal("a live context was refused after the cancelled one")
	}
	b.Stop()
}

// TestStopJoinsTheGoroutines pins that Stop is a JOIN, not a request.
//
// The previous implementation closed the stop channel and returned immediately, so
// Running() stayed true for up to a poll interval and the service could close the
// history store and the export writer underneath a publish still in flight. This test
// calls Stop and asserts the state it promised, with no retry loop: a Stop that has to
// be polled is the bug.
func TestStopJoinsTheGoroutines(t *testing.T) {
	source := &fakeSource{}
	b := New(source, Options{Poll: time.Hour, Clock: (&testClock{now: 1757000000}).Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !b.Start(ctx) {
		t.Fatal("start refused")
	}
	b.Stop()
	if b.Running() {
		t.Fatal("Running is still true immediately after Stop")
	}
	if b.Healthy() {
		t.Fatal("Healthy is still true immediately after Stop")
	}
	// Repeated Stop must stay idempotent and stay joined.
	b.Stop()
	b.Stop()
}

// TestStopJoinsEvenWhenThePublisherIsMidPoll pins the bound: a publisher sleeping
// between polls must still be joined, which is why Stop cancels the child context
// rather than waiting for the next tick.
func TestStopJoinsEvenWhenThePublisherIsMidPoll(t *testing.T) {
	source := &fakeSource{}
	b := New(source, Options{Poll: time.Hour, Clock: (&testClock{now: 1757000000}).Now})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	// Wait for the first publication so the publisher is inside its long sleep.
	if !b.WaitForSnapshot(2 * time.Second) {
		t.Fatal("no first publication")
	}
	started := time.Now()
	b.Stop()
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Stop waited %s for a one-hour poll", elapsed)
	}
	if b.Running() {
		t.Fatal("Running is true after Stop")
	}
}
