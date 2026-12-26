package history

// The publication path is where a monitor can quietly lie about its own storage.
// Three ways, all of them cheap to write and hard to notice in production:
//
//   - writing a sample on every publish, so a 1-second publisher produces
//     twelve times the rows the retention budget assumes;
//   - re-writing every device row every tick, which bloats the file until
//     retention starts deleting recent evidence to stay under the ceiling;
//   - reporting healthy storage after a publish that wrote nothing, so an
//     operator trusts a timeline that is not being updated.
//
// The tests below pin each of those against real SQLite, because the throttles
// only mean something if the rows they are supposed to suppress are actually
// countable afterwards.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// testClock lets a test decide what "now" is, so interval rules are exercised
// without sleeping.
type testClock struct{ now float64 }

func (c *testClock) Now() float64 { return c.now }

// openPublishStore opens a store in a fresh directory with a controllable clock.
func openPublishStore(t *testing.T, clock *testClock) *Store {
	t.Helper()
	store, err := Open(Options{
		Dir:            t.TempDir(),
		RunID:          "run-publish",
		MonitorVersion: "test",
		Clock:          clock.Now,
	})
	if err != nil {
		t.Fatalf("open store: %v (%s)", err, store.Health().LastErrorCode)
	}
	t.Cleanup(store.Close)
	return store
}

// snapshotWithDevices builds the decorated shape the broker publishes.
func snapshotWithDevices(active int64, status string) *pyval.Value {
	device := pyval.NewObject()
	device.Set("status", pyval.VString(status))
	device.Set("uplink_rate", pyval.VFloat(1.5))
	device.Set("downlink_rate", pyval.VFloat(2.5))

	proto := pyval.NewObject()
	proto.Set("active_connections", pyval.VInt(active))
	proto.Set("inbound_type", pyval.VString("reality"))
	proto.Set("uplink_rate", pyval.VFloat(1.0))
	proto.Set("downlink_rate", pyval.VFloat(2.0))
	proto.Set("uplink_total", pyval.VInt(100))
	proto.Set("downlink_total", pyval.VInt(200))

	protocols := pyval.NewObject()
	protocols.Set("vless-in", &pyval.Value{Kind: pyval.KindObject, O: proto})
	device.Set("protocols", &pyval.Value{Kind: pyval.KindObject, O: protocols})

	devices := pyval.NewObject()
	devices.Set("laptop", &pyval.Value{Kind: pyval.KindObject, O: device})

	obj := pyval.NewObject()
	obj.Set("stale", pyval.VBool(false))
	obj.Set("api_status", pyval.VString("CONNECTED"))
	obj.Set("active_connections", pyval.VInt(active))
	obj.Set("last_success_at", pyval.VString("2026-12-06T00:00:00Z"))
	obj.Set("generated_at", pyval.VString("2026-12-06T00:00:00Z"))
	obj.Set("collector_uptime_seconds", pyval.VFloat(12.5))
	obj.Set("skipped_events", pyval.VInt(0))
	obj.Set("duplicate_events", pyval.VInt(0))
	obj.Set("identity_conflicts", pyval.VInt(0))
	obj.Set("abandoned_on_reset", pyval.VInt(0))
	obj.Set("devices", &pyval.Value{Kind: pyval.KindObject, O: devices})
	// A per-connection list the projection must never read.
	obj.Set("connections", pyval.VArray(
		pyval.VString("203.0.113.9:443 -> 198.51.100.7:443"),
	))
	return &pyval.Value{Kind: pyval.KindObject, O: obj}
}

// TestOnPublishWritesOneSamplePerInterval pins the sample throttle. A publisher
// running faster than SampleIntervalSeconds must not multiply rows: the
// retention budget is derived from the interval, not from the publish cadence.
func TestOnPublishWritesOneSamplePerInterval(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	// Eight publishes one second apart: only the first and the one at >= 5s.
	for step := 0; step < 8; step++ {
		store.OnPublish(snapshotWithDevices(1, "active"), int64(step+1))
		clock.now += 1.0
	}
	if got := countRows(t, store, "timeline_samples"); got != 2 {
		t.Fatalf("wrote %d samples across 8 publishes at 1s intervals, want 2 "+
			"(one per %v seconds)", got, SampleIntervalSeconds)
	}
	if !store.Health().Enabled {
		t.Fatal("the store reported itself disabled after successful writes")
	}
}

// TestOnPublishWritesDeviceRowOnlyOnChange pins the change detector: a device
// whose count and status are unchanged is re-written only on the heartbeat, not
// on every publish.
func TestOnPublishWritesDeviceRowOnlyOnChange(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	// First publish: first sighting is a change.
	store.OnPublish(snapshotWithDevices(3, "active"), 1)
	if got := countRows(t, store, "device_protocol_states"); got != 1 {
		t.Fatalf("first publish wrote %d device rows, want 1", got)
	}

	// Ten publishes, same count and status, 1s apart: no heartbeat is due yet,
	// so none of them may write a row.
	for step := 0; step < 10; step++ {
		clock.now += 1.0
		store.OnPublish(snapshotWithDevices(3, "active"), int64(step+2))
	}
	if got := countRows(t, store, "device_protocol_states"); got != 1 {
		t.Fatalf("unchanged publishes wrote %d device rows, want 1 (heartbeat is %v s)",
			got, DeviceHeartbeatSeconds)
	}

	// A changed count writes immediately.
	clock.now += 1.0
	store.OnPublish(snapshotWithDevices(4, "active"), 20)
	if got := countRows(t, store, "device_protocol_states"); got != 2 {
		t.Fatalf("a changed connection count wrote %d rows total, want 2", got)
	}

	// A changed status writes immediately too, even with the count unchanged.
	clock.now += 1.0
	store.OnPublish(snapshotWithDevices(4, "idle"), 21)
	if got := countRows(t, store, "device_protocol_states"); got != 3 {
		t.Fatalf("a changed device status wrote %d rows total, want 3", got)
	}

	// Past the heartbeat: one more row even with nothing changed.
	clock.now += DeviceHeartbeatSeconds
	store.OnPublish(snapshotWithDevices(4, "idle"), 22)
	if got := countRows(t, store, "device_protocol_states"); got != 4 {
		t.Fatalf("a heartbeat publish wrote %d rows total, want 4", got)
	}
}

// TestOnPublishRecordsReason pins the reason token, which is the ONLY thing that
// distinguishes a heartbeat row from a change row once it is on disk. Getting it
// backwards would make a quiet system look like it was flapping.
func TestOnPublishRecordsReason(t *testing.T) {
	clock := &testClock{now: 1757000000}
	store := openPublishStore(t, clock)

	store.OnPublish(snapshotWithDevices(1, "active"), 1)
	clock.now += 10
	store.OnPublish(snapshotWithDevices(2, "active"), 2)
	clock.now += DeviceHeartbeatSeconds
	store.OnPublish(snapshotWithDevices(2, "active"), 3)

	rows, err := store.db.Query(
		"SELECT active_connections, reason FROM device_protocol_states ORDER BY epoch")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()

	want := []struct {
		active int64
		reason string
	}{
		{1, ReasonChange},    // first sighting
		{2, ReasonChange},    // count changed
		{2, ReasonHeartbeat}, // nothing changed, heartbeat due
	}
	index := 0
	for rows.Next() {
		var active int64
		var reason string
		if err := rows.Scan(&active, &reason); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if index >= len(want) {
			t.Fatalf("more rows than expected")
		}
		if active != want[index].active || reason != want[index].reason {
			t.Fatalf("row %d = (active %d, %q), want (%d, %q)",
				index, active, reason, want[index].active, want[index].reason)
		}
		index++
	}
	if index != len(want) {
		t.Fatalf("read %d rows, want %d", index, len(want))
	}
}

// TestProjectSampleExcludesConnectionPayload is the privacy half: the projection
// is deny-by-default, so a connection string present in the snapshot must be
// absent from every persisted column.
func TestProjectSampleExcludesConnectionPayload(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	store.OnPublish(snapshotWithDevices(2, "active"), 1)

	// One statement, one cursor: the store opens with SetMaxOpenConns(1), so a
	// second Query issued while the first cursor is still open would block on
	// connection acquisition until the test times out. Scanning SELECT * gives
	// every column in the same pass, which is also what this assertion needs.
	rows, err := store.db.Query("SELECT * FROM timeline_samples")
	if err != nil {
		t.Fatalf("query all: %v", err)
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		t.Fatalf("columns: %v", err)
	}
	if !rows.Next() {
		t.Fatal("no sample row was written")
	}
	values := make([]any, len(names))
	pointers := make([]any, len(names))
	for i := range values {
		pointers[i] = &values[i]
	}
	if err := rows.Scan(pointers...); err != nil {
		t.Fatalf("scan all: %v", err)
	}
	for i, value := range values {
		text, ok := value.(string)
		if !ok {
			continue
		}
		if text == "203.0.113.9:443 -> 198.51.100.7:443" {
			t.Fatalf("column %q persisted the per-connection payload", names[i])
		}
		// A looser net as well: any column echoing an address pair would mean
		// the projection started carrying connection detail it never should.
		if strings.Contains(text, "->") || strings.Contains(text, "203.0.113.9") {
			t.Fatalf("column %q carries connection detail: %q", names[i], text)
		}
	}
	column := func(name string) string {
		for i, candidate := range names {
			if candidate == name {
				if text, ok := values[i].(string); ok {
					return text
				}
			}
		}
		return ""
	}
	if got := column("run_id"); got != "run-publish" {
		t.Fatalf("run_id = %q, want the store's run id", got)
	}
	if got := column("api_status"); got != "CONNECTED" {
		t.Fatalf("api_status = %q, want CONNECTED", got)
	}
	if column("iso_utc") == "" {
		t.Fatal("iso_utc is empty")
	}
}

// TestProjectSampleTotalsByProtocol pins the per-protocol breakdown, which the
// timeline's Reality/Hysteria2 split is computed from. A wrong mapping here
// attributes a device's connections to the wrong protocol without any error
// anywhere.
func TestProjectSampleTotalsByProtocol(t *testing.T) {
	now := 1757000000.0
	snapshot := snapshotWithDevices(3, "active")
	row, ok := ProjectSample(snapshot, "run", 7, now)
	if !ok {
		t.Fatal("projection refused a valid snapshot")
	}
	if row.RealityActiveConnections != 3 {
		t.Fatalf("reality = %d, want 3 (vless-in is Reality)", row.RealityActiveConnections)
	}
	if row.Hysteria2ActiveConns != 0 {
		t.Fatalf("hysteria2 = %d, want 0", row.Hysteria2ActiveConns)
	}
	if row.TotalActiveConnections != 3 {
		t.Fatalf("total = %d, want 3", row.TotalActiveConnections)
	}
	if row.SnapshotVersion != 7 {
		t.Fatalf("snapshot_version = %d, want 7", row.SnapshotVersion)
	}
	if row.ISOUTC != tracker.ISO(now) {
		t.Fatalf("iso_utc = %q, want %q", row.ISOUTC, tracker.ISO(now))
	}
}

// TestProjectSampleUnknownProtocolIsOther pins the classifier's closed
// vocabulary: an unrecognized tag is counted as OTHER, never guessed into
// Reality or Hysteria2, and never dropped.
func TestProjectSampleUnknownProtocolIsOther(t *testing.T) {
	device := pyval.NewObject()
	proto := pyval.NewObject()
	proto.Set("active_connections", pyval.VInt(5))
	// No inbound_type, and a tag that is not in the reviewed table.
	protocols := pyval.NewObject()
	protocols.Set("mystery-in", &pyval.Value{Kind: pyval.KindObject, O: proto})
	device.Set("protocols", &pyval.Value{Kind: pyval.KindObject, O: protocols})
	devices := pyval.NewObject()
	devices.Set("phone", &pyval.Value{Kind: pyval.KindObject, O: device})
	obj := pyval.NewObject()
	obj.Set("devices", &pyval.Value{Kind: pyval.KindObject, O: devices})

	row, ok := ProjectSample(&pyval.Value{Kind: pyval.KindObject, O: obj}, "run", 1, 1757000000)
	if !ok {
		t.Fatal("projection refused a valid snapshot")
	}
	if row.OtherActiveConnections != 5 {
		t.Fatalf("other = %d, want 5", row.OtherActiveConnections)
	}
	if row.RealityActiveConnections != 0 || row.Hysteria2ActiveConns != 0 {
		t.Fatalf("unknown tag was guessed into a named protocol (reality %d, hysteria2 %d)",
			row.RealityActiveConnections, row.Hysteria2ActiveConns)
	}
	if row.TotalActiveConnections != 5 {
		t.Fatalf("total = %d, want the summed 5", row.TotalActiveConnections)
	}
}

// TestOnPublishRefusedWriteIsContained pins the containment boundary: a write
// that fails must flip a sanitized code and must NOT propagate, because the
// caller is the publisher goroutine and a panic there stops the dashboard.
func TestOnPublishRefusedWriteIsContained(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})

	// Drop the table out from under the writer: the next insert must fail.
	if _, err := store.db.Exec("DROP TABLE device_protocol_states"); err != nil {
		t.Fatalf("drop table: %v", err)
	}

	store.OnPublish(snapshotWithDevices(1, "active"), 1) // must not panic

	health := store.Health()
	if !health.Degraded {
		t.Fatal("a refused write left the store reporting healthy")
	}
	if health.LastErrorCode != CodeWriteFailed {
		t.Fatalf("last_error_code = %q, want %q", health.LastErrorCode, CodeWriteFailed)
	}
	if health.FailureCount == 0 {
		t.Fatal("failure_count did not move")
	}
}

// TestOnPublishDrainsJournalEvenWhenNothingIsDue pins the ordering property that
// is easy to lose in a port: journal ingest runs BEFORE the write-nothing early
// return, so a quiet publish still drains the exchange directory. Moving the gate
// after the return would make journal events wait for the next 5-second sample,
// and would stop them entirely on a monitor whose devices never change.
func TestOnPublishDrainsJournalEvenWhenNothingIsDue(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("mkdir out: %v", err)
	}
	store.opts.JournalExchangeDir = outDir

	writeExchange(t, outDir, 1, exchangeEvent("dial_timeout", "Reality", 443, "https443", nil, 3))

	// First publish writes the sample AND drains the journal.
	store.OnPublish(snapshotWithDevices(1, "active"), 1)
	if got := countRows(t, store, "journal_runs"); got != 1 {
		t.Fatalf("journal_runs = %d after the first publish, want 1", got)
	}

	// Second publish on the same tick: nothing is due (no interval elapsed, no
	// device changed), so no sample is written -- but a NEW exchange file must
	// still be consumed.
	writeExchange(t, outDir, 2, exchangeEvent("dns", "OTHER", nil, nil, nil, 1))
	store.lastJournalIngestAt = 0 // pretend the ingest cadence has elapsed
	before := countRows(t, store, "timeline_samples")
	store.OnPublish(snapshotWithDevices(1, "active"), 2)
	if got := countRows(t, store, "timeline_samples"); got != before {
		t.Fatalf("timeline_samples grew from %d to %d on a no-due publish", before, got)
	}
	if got := countRows(t, store, "journal_runs"); got != 2 {
		t.Fatalf("journal_runs = %d, want 2: a no-due publish did not drain", got)
	}
}

// TestOnPublishNeverConsumesTheJournalCadenceWhenUnprovisioned pins the other half:
// a host that never activated the journal reader must not spend the ingest stamp.
//
// Spending it would delay the first real pass by a full interval, and running a
// pass over an absent directory would report the "clean pass" that clears a real
// journal degradation the operator has not fixed.
func TestOnPublishNeverConsumesTheJournalCadenceWhenUnprovisioned(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	// The parent of this path does not exist, which is exactly the "reader never
	// activated here" shape.
	store.opts.JournalExchangeDir = filepath.Join(t.TempDir(), "absent-root", "out")

	store.OnPublish(snapshotWithDevices(1, "active"), 1)
	if store.lastJournalIngestAt != 0 {
		t.Fatalf("ingest cadence was consumed (%v) for an unprovisioned host",
			store.lastJournalIngestAt)
	}
}
