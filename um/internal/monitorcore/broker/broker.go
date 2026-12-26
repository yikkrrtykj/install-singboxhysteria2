// Package broker owns the one long-lived collector and the latest published
// snapshot.
//
// The collector MUST stay a single long-running instance. Continuity -- active
// lifecycles, banked closed totals, the replay guard -- lives in the in-memory
// tracker, so starting a consumer per HTTP request would silently destroy it.
// This broker therefore runs the collector once, for the whole life of the
// process, and lets any number of readers look at the result.
//
// Goroutine model
//
//   - consumer goroutine: runs Collector.Run until the context is cancelled.
//     Stream failures are staleness inside the collector, never termination.
//   - publisher goroutine: builds ONE decorated snapshot per tick, bumps the
//     version, encodes it once and wakes subscribers.
//   - subscribers always receive the LATEST published snapshot. A slow reader
//     skips versions; it never queues them and never blocks the publisher.
//
// # Freeze detection
//
// A dead publisher is invisible at publish time: the last snapshot would keep
// whatever health marker it carried forever. Health is therefore computed at
// READ time from three independent facts -- consumer alive, publisher alive, and
// last_publish_at not older than the health threshold max(5s, 5x poll). Any
// failure degrades web_status to STALE.
//
// # Failure isolation
//
// The auxiliary planes (health file, incident history, restricted traffic
// export) ride the same publisher tick and are contained: a failure in any of
// them can never stop the publisher, delay a reader, or touch the collector.
package broker

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// SubscriberIdleWait bounds how long a subscriber waits for a new version before
// re-checking whether the broker stopped. It is not a publish interval: a slow
// reader still receives the latest version the moment it exists.
const SubscriberIdleWait = 15 * time.Second

// HealthFileSchemaVersion identifies the minimal packaging health record.
const HealthFileSchemaVersion = 1

// healthFileKeys is the COMPLETE key set of that record. It deliberately has no
// client or runtime payload: no devices, no connections, no user, no source, no
// destination, no error text, no credentials. An external probe reads only these
// facts, so anything else here would be a leak with a reader.
var healthFileKeys = []string{
	"collector_stale", "consumer_alive", "published_at",
	"schema_version", "snapshot_version",
}

// HealthFileKeys returns the exact key set of the health record.
func HealthFileKeys() []string {
	out := make([]string, len(healthFileKeys))
	copy(out, healthFileKeys)
	return out
}

// Options configures a Broker. The zero value is usable except for Collector.
type Options struct {
	Poll            time.Duration
	HealthThreshold float64 // seconds; default max(5, 5*poll)
	Clock           func() float64
	// HealthFile, when set, receives the minimal health record on every tick.
	HealthFile string
	// OnPublish, when set, receives the decorated snapshot and its version. It
	// runs on the publisher goroutine and must not block; a panic is contained.
	OnPublish func(snapshot *pyval.Value, version int64)
	// TrafficExport, when set, receives a sanitized projection every tick. A nil
	// exporter means the feature is completely dark: no projection, no I/O.
	TrafficExport TrafficExporter
}

// TrafficExporter is the optional restricted-export plane (UM-LT). It receives
// only the aggregate projection, never the raw snapshot.
type TrafficExporter interface {
	// Inbounds is the operator allow-list.
	Inbounds() []tracker.InboundSpec
	// Submit is non-blocking: a bounded queue drops the older pending document.
	Submit(projection tracker.ExportProjection)
}

// Publication is one published snapshot as a subscriber sees it.
type Publication struct {
	Version int64
	JSON    []byte
}

// Source is everything the broker needs from the consumer. Keeping it an
// interface documents the boundary -- the broker reads and never collects --
// and lets the publish/health rules be tested without a live stream.
type Source interface {
	Run(ctx context.Context) error
	Snapshot(now float64) *pyval.Value
	ExportTraffic(now float64, inbounds []tracker.InboundSpec, monitorStale bool, lastSuccessAt *float64) tracker.ExportProjection
}

// Broker owns the collector goroutine and the latest snapshot.
type Broker struct {
	collector Source
	opts      Options
	clock     func() float64

	mu          sync.Mutex
	version     int64
	published   *pyval.Value
	publishedAt float64
	hasPublish  bool

	consumerAlive  bool
	publisherAlive bool
	// started records that Start already launched the pair, so a second call
	// cannot double them up.
	started bool
	// stopped records that Stop ran; Start is refused afterwards.
	stopped bool

	stopOnce sync.Once
	stopCh   chan struct{}
	// cancel ends the child context handed to both goroutines. Closing stopCh
	// alone leaves the COLLECTOR running until the caller's context ends, so a
	// Stop that only closed the channel would return before the publisher did --
	// and the service would then close the store and the export writer underneath
	// a publish still in flight.
	cancel context.CancelFunc
	// done tracks both goroutines so Stop can JOIN them.
	done sync.WaitGroup
	// firstPublish is closed once, so a reader can wait without polling.
	firstPublish chan struct{}

	startedAt  float64
	startedISO string

	subs map[chan Publication]struct{}
}

// New returns a Broker for one collector.
func New(c Source, opts Options) *Broker {
	if opts.Poll <= 0 {
		opts.Poll = time.Second
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	if opts.HealthThreshold <= 0 {
		opts.HealthThreshold = 5.0
		if poll := opts.Poll.Seconds() * 5.0; poll > opts.HealthThreshold {
			opts.HealthThreshold = poll
		}
	}
	b := &Broker{
		collector:    c,
		opts:         opts,
		clock:        clock,
		stopCh:       make(chan struct{}),
		firstPublish: make(chan struct{}),
		subs:         map[chan Publication]struct{}{},
	}
	b.startedAt = clock()
	b.startedISO = tracker.ISO(b.startedAt)
	return b
}

// Start launches the consumer and publisher goroutines. It returns immediately.
//
// It is IDEMPOTENT: a second call is a no-op that reports false. Without that
// guard a double Start would run two consumers against one tracker (destroying
// the continuity the package header promises to protect) and two publishers
// bumping one version counter, while health still said HEALTHY -- the exact
// failure mode this function must never allow. Callers that need to know
// whether they are the ones who started it use the second return value.
func (b *Broker) Start(ctx context.Context) bool {
	if ctx == nil {
		panic("broker: Start requires a context")
	}
	b.mu.Lock()
	if b.started {
		b.mu.Unlock()
		return false
	}
	// Stop is terminal: stopOnce closes stopCh for good, so goroutines started
	// afterwards would exit on their first loop while health reported "alive".
	// Refusing here keeps Running()/Healthy() honest instead of briefly true.
	if b.stopped {
		b.mu.Unlock()
		return false
	}
	// A cancelled context is the same lie in a different disguise: both
	// goroutines would exit on their first loop, while Running() reported true
	// until they got there. A caller that hands over a dead context is telling us
	// it is shutting down, and the honest answer is "this broker did not start".
	if ctx.Err() != nil {
		b.mu.Unlock()
		return false
	}
	childCtx, cancel := context.WithCancel(ctx)
	b.started = true
	b.cancel = cancel
	b.consumerAlive = true
	b.publisherAlive = true
	b.done.Add(2)
	b.mu.Unlock()

	go func() {
		defer b.done.Done()
		// A panic in the consumer must not take the process down. It ends this
		// goroutine, which is exactly what a dead consumer thread does in the
		// oracle, and read-time health then reports STALE.
		defer func() {
			_ = recover()
			b.mu.Lock()
			b.consumerAlive = false
			b.mu.Unlock()
		}()
		_ = b.collector.Run(childCtx)
	}()

	go func() {
		defer b.done.Done()
		defer func() {
			_ = recover()
			b.mu.Lock()
			b.publisherAlive = false
			b.mu.Unlock()
		}()
		b.publishLoop(childCtx)
	}()
	return true
}

// Stop ends both goroutines and wakes every subscriber. It is terminal: a
// broker that has stopped cannot be started again.
func (b *Broker) Stop() {
	b.stopOnce.Do(func() {
		b.mu.Lock()
		b.stopped = true
		cancel := b.cancel
		b.mu.Unlock()
		close(b.stopCh)
		if cancel != nil {
			cancel()
		}
		b.mu.Lock()
		for ch := range b.subs {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	})
	// Join the goroutines. EVERY call waits, not only the first: a second Stop is
	// how a caller says "I need this to be over now", and returning early would be
	// the same lie the first one refused to tell.
	b.done.Wait()
}

func (b *Broker) stopping() bool {
	select {
	case <-b.stopCh:
		return true
	default:
		return false
	}
}

func (b *Broker) publishLoop(ctx context.Context) {
	for {
		if b.stopping() || ctx.Err() != nil {
			return
		}
		now := b.clock()
		snapshot := b.collector.Snapshot(now)
		b.decorate(snapshot, now)
		publishedAt := b.clock()

		version, payload := b.publish(snapshot, publishedAt)

		// Auxiliary planes: contained, ordered, and never able to delay a reader.
		b.writeHealthFile(snapshot, version)
		b.recordHistory(snapshot, version)
		b.exportTraffic(snapshot)
		_ = payload

		select {
		case <-b.stopCh:
			return
		case <-ctx.Done():
			return
		case <-time.After(b.opts.Poll):
		}
	}
}

// publish installs the snapshot, bumps the version, encodes the read-time view
// ONCE and fans it out. Encoding under the lock is what guarantees the bytes a
// subscriber receives belong to the version it was told about.
func (b *Broker) publish(snapshot *pyval.Value, publishedAt float64) (int64, []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.published = snapshot
	b.publishedAt = publishedAt
	first := !b.hasPublish
	b.hasPublish = true
	b.version++
	version := b.version

	payload := b.encodeViewLocked()

	if first {
		close(b.firstPublish)
	}
	pub := Publication{Version: version, JSON: payload}
	for ch := range b.subs {
		select {
		case ch <- pub:
			continue
		default:
		}
		// The reader is behind. Discard its pending document and put THIS one in
		// its place: a slow reader must receive the latest version, never the
		// oldest queued one. Only the publisher sends on these channels, so the
		// drain cannot steal a newer value.
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- pub:
		default:
		}
	}
	return version, payload
}

// encodeViewLocked builds the read-time view and its bytes. The caller holds mu.
func (b *Broker) encodeViewLocked() []byte {
	if b.published == nil {
		return nil
	}
	view := b.viewLocked()
	encoded, err := pyval.Encode(view, pyval.Spaced)
	if err != nil {
		return nil
	}
	return encoded
}

func (b *Broker) viewLocked() *pyval.Value {
	obj := pyval.NewObject()
	for _, key := range b.published.O.Keys() {
		obj.Set(key, b.published.O.Get(key))
	}
	if b.healthyLocked() {
		obj.Set("web_status", pyval.VString("HEALTHY"))
	} else {
		obj.Set("web_status", pyval.VString("STALE"))
	}
	obj.Set("snapshot_version", pyval.VInt(b.version))
	if b.hasPublish && b.publishedAt != 0 {
		obj.Set("last_publish_at", pyval.VString(tracker.ISO(b.publishedAt)))
	} else {
		obj.Set("last_publish_at", pyval.VNull())
	}
	return &pyval.Value{Kind: pyval.KindObject, O: obj}
}

// decorate adds web-level fields WITHOUT touching a single traffic field.
//
// Deliberately no web_status here: health is computed at read time so a frozen
// publisher cannot leave a stale HEALTHY marker behind.
func (b *Broker) decorate(snapshot *pyval.Value, now float64) {
	obj := snapshot.O
	obj.Set("monitor_started_at", pyval.VString(b.startedISO))
	obj.Set("snapshot_generated_at", obj.Get("generated_at"))
	if boolMember(obj, "stale") {
		obj.Set("api_status", pyval.VString("STALE"))
	} else {
		obj.Set("api_status", pyval.VString("CONNECTED"))
	}
	obj.Set("collector_uptime_seconds", pyval.RoundValue(now-b.startedAt, 3))
}

func boolMember(obj *pyval.Object, key string) bool {
	v := obj.Get(key)
	return v != nil && v.Kind == pyval.KindBool && v.B
}

func (b *Broker) writeHealthFile(snapshot *pyval.Value, version int64) {
	if b.opts.HealthFile == "" {
		return
	}
	payload := pyval.NewObject()
	payload.Set("schema_version", pyval.VInt(HealthFileSchemaVersion))
	payload.Set("snapshot_version", pyval.VInt(version))
	payload.Set("published_at", pyval.VString(tracker.ISO(b.clock())))
	payload.Set("collector_stale", pyval.VBool(boolMember(snapshot.O, "stale")))
	payload.Set("consumer_alive", pyval.VBool(b.ConsumerAlive()))

	encoded, err := pyval.Encode(&pyval.Value{Kind: pyval.KindObject, O: payload}, pyval.Spaced)
	if err != nil {
		return
	}
	encoded = append(encoded, '\n')
	if err := writeFileAtomic(b.opts.HealthFile, encoded, 0o600); err != nil {
		// The external probe observes the file going stale or missing; a failed
		// export must never affect serving.
		return
	}
}

func (b *Broker) recordHistory(snapshot *pyval.Value, version int64) {
	if b.opts.OnPublish == nil {
		return
	}
	defer func() { _ = recover() }() // history never breaks publication
	b.opts.OnPublish(snapshot, version)
}

func (b *Broker) exportTraffic(snapshot *pyval.Value) {
	exporter := b.opts.TrafficExport
	if exporter == nil {
		return
	}
	defer func() { _ = recover() }() // export never breaks publication

	lastSuccess, hasSuccess := parseISOFloat(snapshot.O.Get("last_success_at"))
	stale := boolMember(snapshot.O, "stale")
	// The rev-7 consumer requires a non-stale export to carry a last successful
	// observation timestamp; before the first successful batch nothing could
	// honestly be fresh, so the export declares itself stale.
	monitorStale := stale || !hasSuccess
	var lastSuccessPtr *float64
	if hasSuccess {
		lastSuccessPtr = &lastSuccess
	}
	projection := b.collector.ExportTraffic(b.clock(), exporter.Inbounds(), monitorStale, lastSuccessPtr)
	exporter.Submit(projection)
}

// -- readers ----------------------------------------------------------------

// ConsumerAlive reports whether the consumer goroutine is running.
func (b *Broker) ConsumerAlive() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.consumerAlive
}

// PublisherAlive reports whether the publisher goroutine is running.
func (b *Broker) PublisherAlive() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.publisherAlive
}

// Running reports whether the monitor itself is up (both goroutines alive).
//
// It answers nothing about the management plane: a running monitor is the
// default state with management disabled. An unreachable service.api (stale) is
// still "running", because the collector deliberately keeps retrying.
func (b *Broker) Running() bool { return b.ConsumerAlive() && b.PublisherAlive() }

func (b *Broker) healthyLocked() bool {
	if !b.consumerAlive || !b.publisherAlive {
		return false
	}
	if !b.hasPublish {
		return false
	}
	return b.clock()-b.publishedAt <= b.opts.HealthThreshold
}

// Healthy evaluates the three freeze facts at read time.
func (b *Broker) Healthy() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.healthyLocked()
}

// Snapshot returns a copy of the latest published snapshot with read-time health
// fields, or nil before the first publish.
func (b *Broker) Snapshot() *pyval.Value {
	view, _, _ := b.View()
	return view
}

// SnapshotJSON returns the version and the exact bytes an SSE subscriber
// receives. The layout is json.dumps' default, which is what the oracle sends.
func (b *Broker) SnapshotJSON() (int64, []byte) {
	_, version, payload := b.View()
	return version, payload
}

// View returns the read-time view, its version and its encoded bytes.
func (b *Broker) View() (*pyval.Value, int64, []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.published == nil {
		return nil, b.version, nil
	}
	return b.viewLocked(), b.version, b.encodeViewLocked()
}

// WaitForSnapshot blocks until at least one snapshot has been published, or the
// timeout expires. It reports whether a snapshot is available.
func (b *Broker) WaitForSnapshot(timeout time.Duration) bool {
	if b.hasPublished() {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-b.firstPublish:
		return true
	case <-b.stopCh:
		return false
	case <-timer.C:
		return false
	}
}

func (b *Broker) hasPublished() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hasPublish
}

// Subscribe returns a channel that receives the LATEST published snapshot.
//
// A slow reader skips versions: the broker overwrites the pending wake-up rather
// than queueing, so a browser that stops reading cannot grow memory or block the
// publisher. The channel closes when the broker stops.
func (b *Broker) Subscribe() <-chan Publication {
	ch := make(chan Publication, 1)
	b.mu.Lock()
	if b.stopping() {
		b.mu.Unlock()
		close(ch)
		return ch
	}
	b.subs[ch] = struct{}{}
	// Deliver the current version immediately when one exists, so a subscriber
	// never waits a whole tick for its first frame.
	if b.hasPublish {
		if payload := b.encodeViewLocked(); payload != nil {
			select {
			case ch <- Publication{Version: b.version, JSON: payload}:
			default:
			}
		}
	}
	b.mu.Unlock()
	return ch
}

// -- helpers ----------------------------------------------------------------

// writeFileAtomic writes data to path via a same-directory temp file, fsync,
// chmod and rename. A failed replace leaves the previous complete file in place;
// a reader never sees a partial document.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".health-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// chmod BEFORE the rename so the file appears with its final mode; a reader
	// must never observe a window where the record is world-readable.
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	cleanup = false
	syncDir(dir)
	return nil
}

// syncDir flushes the directory entry so a crash cannot lose the rename. It is
// best effort: not every platform allows opening a directory for fsync.
func syncDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}

// parseISOFloat reads a collector ISO timestamp back into unix seconds. The
// export plane needs the same value the snapshot printed, so it is parsed from
// the printed form rather than kept in a side channel.
func parseISOFloat(v *pyval.Value) (float64, bool) {
	if v == nil || v.Kind != pyval.KindString || v.S == "" {
		return 0, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, v.S)
	if err != nil {
		return 0, false
	}
	return float64(parsed.UnixNano()) / 1e9, true
}
