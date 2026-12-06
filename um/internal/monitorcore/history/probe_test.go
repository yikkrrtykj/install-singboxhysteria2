package history

// The probe-sample write path is where a diagnostics plane can quietly become
// useless in two opposite directions, and neither one announces itself:
//
//   - accepting everything, so a replayed cycle or a loopback address reaches a
//     table whose CHECK constraints were supposed to be the last wall;
//   - refusing everything, so the plane looks "safe" while storing nothing, and an
//     operator reads an empty diagnostics view as "no network problems".
//
// The tests below pin both directions against real SQLite, because the CHECK
// constraints are part of the contract and a fake driver would not enforce them.

import (
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

// okProbeResult is a complete cycle where all four slots succeeded, with a
// canonical public egress address.
func okProbeResult(now float64, cycleID, egressIP string) probe.Result {
	latency := int64(12)
	ip := egressIP
	return probe.Result{
		V:       probe.ResultVersion,
		Epoch:   now,
		CycleID: cycleID,
		Slots: map[string]probe.Slot{
			"dns":    {Status: probe.StatusOK, LatencyMS: &latency, ErrorCode: probe.ErrorNone},
			"https":  {Status: probe.StatusOK, LatencyMS: &latency, ErrorCode: probe.ErrorNone},
			"udp":    {Status: probe.StatusOK, LatencyMS: &latency, ErrorCode: probe.ErrorNone},
			"egress": {Status: probe.StatusOK, LatencyMS: &latency, ErrorCode: probe.ErrorNone, IP: &ip},
		},
	}
}

// failedProbeResult is a complete cycle where the network failed everywhere.
// Every slot is a closed failure with NO latency and no address.
func failedProbeResult(now float64, cycleID string) probe.Result {
	return probe.Result{
		V:       probe.ResultVersion,
		Epoch:   now,
		CycleID: cycleID,
		Slots: map[string]probe.Slot{
			"dns":    {Status: probe.StatusFailed, ErrorCode: probe.ErrorTimeout},
			"https":  {Status: probe.StatusFailed, ErrorCode: probe.ErrorConnectFailed},
			"udp":    {Status: probe.StatusFailed, ErrorCode: probe.ErrorDNSFailed},
			"egress": {Status: probe.StatusFailed, ErrorCode: probe.ErrorUnavailable},
		},
	}
}

func countProbeRows(t *testing.T, store *Store) int64 {
	t.Helper()
	var count int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM network_probe_samples").Scan(&count); err != nil {
		t.Fatalf("count probe rows: %v", err)
	}
	return count
}

// TestRecordProbeResultPersistsOneRow is the plain success case: a complete cycle
// lands as exactly one row, and the plane reports itself as healthy afterwards.
func TestRecordProbeResultPersistsOneRow(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})

	if !store.RecordProbeResult(okProbeResult(1757000000, strings.Repeat("a", 32),
		"1.1.1.1"), probe.ChangeUnknown) {
		status := store.ProbeStatus()
		t.Fatalf("record refused: %s", status.LastErrorCode)
	}
	if got := countProbeRows(t, store); got != 1 {
		t.Fatalf("probe rows = %d, want 1", got)
	}
	status := store.ProbeStatus()
	if status.Degraded {
		t.Fatalf("plane degraded after a successful write: %s", status.LastErrorCode)
	}
	if status.PersistedTotal != 1 {
		t.Fatalf("persisted_total = %d, want 1", status.PersistedTotal)
	}
}

// TestRecordProbeResultStoresFailedCycleAsData pins the property that makes the
// probe plane an independent health subsystem: an ordinary cycle full of network
// failures is DATA. It returns true and does NOT degrade the plane. A plane that
// treated "the network is down" as "the database is broken" would hide every real
// outage behind a storage error.
func TestRecordProbeResultStoresFailedCycleAsData(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})

	if !store.RecordProbeResult(failedProbeResult(1757000000, strings.Repeat("b", 32)),
		probe.ChangeUnknown) {
		t.Fatalf("a failed cycle was refused: %s", store.ProbeStatus().LastErrorCode)
	}
	if got := countProbeRows(t, store); got != 1 {
		t.Fatalf("probe rows = %d, want 1", got)
	}
	if store.ProbeStatus().Degraded {
		t.Fatal("plane degraded over a network failure, which is data")
	}
}

// TestRecordProbeResultRefusesReplayedCycle pins the replay rule. One row per
// cycle_id is the documented identity; a re-delivered cycle must not double-count
// a sample nor move the egress baseline twice.
func TestRecordProbeResultRefusesReplayedCycle(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	cycle := strings.Repeat("c", 32)

	if !store.RecordProbeResult(okProbeResult(1757000000, cycle, "1.1.1.1"),
		probe.ChangeUnknown) {
		t.Fatal("first delivery was refused")
	}
	if store.RecordProbeResult(okProbeResult(1757000000, cycle, "1.1.1.1"),
		probe.ChangeUnknown) {
		t.Fatal("replayed cycle was accepted; a re-delivery would double-count")
	}
	if got := countProbeRows(t, store); got != 1 {
		t.Fatalf("probe rows = %d, want 1 after a replay", got)
	}
	if store.ProbeStatus().RejectedTotal != 1 {
		t.Fatalf("rejected_total = %d, want 1", store.ProbeStatus().RejectedTotal)
	}
}

// TestRecordProbeResultRefusesNonPublicEgress pins the address gate. The schema
// has a shape CHECK, but "is this a public unicast host address" is not
// expressible in SQLite, so it must be enforced before the INSERT -- otherwise a
// loopback or private literal would be stored and later read back as a baseline.
func TestRecordProbeResultRefusesNonPublicEgress(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1",     // loopback
		"10.1.2.3",      // private
		"100.64.0.1",    // CGNAT, RFC 6598: not a public egress answer
		"169.254.1.1",   // link-local
		"224.0.0.1",     // multicast group: a destination, never a host's address
		"::1",           // IPv6 loopback
		"fe80::1",       // IPv6 link-local
		"198.51.100.7 ", // trailing space: not canonical, so byte identity fails
		"0198.51.100.7", // leading zero: not canonical
	} {
		t.Run(address, func(t *testing.T) {
			store := openPublishStore(t, &testClock{now: 1757000000})
			result := okProbeResult(1757000000, strings.Repeat("d", 32), address)
			if store.RecordProbeResult(result, probe.ChangeUnknown) {
				t.Fatalf("accepted non-canonical/non-public egress %q", address)
			}
			if got := countProbeRows(t, store); got != 0 {
				t.Fatalf("probe rows = %d, want 0", got)
			}
		})
	}
}

// TestRecordProbeResultRefusesStaleCycle pins the freshness bound. A result older
// than the cycle budget plus slack is not evidence about now, and storing it would
// put a timestamp into the table that competes with the retention horizon.
func TestRecordProbeResultRefusesStaleCycle(t *testing.T) {
	now := 1757000000.0
	for _, skew := range []float64{
		ProbeCycleFreshnessSeconds + 0.5,
		ProbeCycleFreshnessSeconds + 3600,
	} {
		store := openPublishStore(t, &testClock{now: now})
		if store.RecordProbeResult(okProbeResult(now-skew, strings.Repeat("e", 32),
			"1.1.1.1"), probe.ChangeUnknown) {
			t.Fatalf("accepted a cycle %.1fs old", skew)
		}
	}
}

// TestRecordProbeResultRefusesDisagreeingChangeToken pins the derived-token rule
// in all three directions. The caller's verdict is recomputed from this row's
// address and the durable baseline; a claim that disagrees is refused, so a lost
// in-memory state can neither fabricate, suppress nor misdirect a change event.
func TestRecordProbeResultRefusesDisagreeingChangeToken(t *testing.T) {
	now := 1757000000.0

	// First observation, no baseline: the only truthful verdict is "unknown".
	store := openPublishStore(t, &testClock{now: now})
	if store.RecordProbeResult(okProbeResult(now, strings.Repeat("f", 32),
		"1.1.1.1"), probe.ChangeChanged) {
		t.Fatal("accepted 'changed' with no baseline: that fabricates an event")
	}

	// With a baseline established, a second different address must be "changed";
	// claiming "unknown" would suppress a real transition.
	if !store.RecordProbeResult(okProbeResult(now, strings.Repeat("1", 32),
		"1.1.1.1"), probe.ChangeUnknown) {
		t.Fatal("first cycle with no baseline was refused")
	}
	if baseline := store.LastPersistedEgressIP(); baseline == nil ||
		*baseline != "1.1.1.1" {
		t.Fatalf("baseline = %v, want the stored address", baseline)
	}
	if store.RecordProbeResult(okProbeResult(now, strings.Repeat("2", 32),
		"8.8.8.8"), probe.ChangeUnknown) {
		t.Fatal("accepted 'unknown' where both addresses are known")
	}
	if !store.RecordProbeResult(okProbeResult(now, strings.Repeat("2", 32),
		"8.8.8.8"), probe.ChangeChanged) {
		t.Fatal("refused the truthful 'changed' verdict")
	}

	// The same address must be "unchanged"; "changed" would invent a direction.
	if store.RecordProbeResult(okProbeResult(now, strings.Repeat("3", 32),
		"8.8.8.8"), probe.ChangeChanged) {
		t.Fatal("accepted 'changed' across identical addresses")
	}
}

// TestRecordProbeResultRefusesIncompleteSlotMatrix pins the transition matrix. A
// failure carrying a latency, a success carrying an error code, or a failed egress
// slot that still names an address are all shapes the closed schema does not have.
func TestRecordProbeResultRefusesIncompleteSlotMatrix(t *testing.T) {
	now := 1757000000.0
	latency := int64(5)
	ip := "1.1.1.1"

	cases := map[string]func(*probe.Result){
		"success with an error code": func(r *probe.Result) {
			slot := r.Slots["dns"]
			slot.ErrorCode = probe.ErrorTimeout
			r.Slots["dns"] = slot
		},
		"success without a latency": func(r *probe.Result) {
			slot := r.Slots["https"]
			slot.LatencyMS = nil
			r.Slots["https"] = slot
		},
		"failure with a latency": func(r *probe.Result) {
			r.Slots["udp"] = probe.Slot{
				Status: probe.StatusFailed, LatencyMS: &latency,
				ErrorCode: probe.ErrorTimeout,
			}
		},
		"failure with no error code": func(r *probe.Result) {
			r.Slots["dns"] = probe.Slot{Status: probe.StatusFailed}
		},
		"failed egress that still names an address": func(r *probe.Result) {
			r.Slots["egress"] = probe.Slot{
				Status: probe.StatusFailed, ErrorCode: probe.ErrorTimeout, IP: &ip,
			}
		},
		"successful egress with no address": func(r *probe.Result) {
			r.Slots["egress"] = probe.Slot{
				Status: probe.StatusOK, LatencyMS: &latency, ErrorCode: probe.ErrorNone,
			}
		},
		"missing slot": func(r *probe.Result) {
			delete(r.Slots, "udp")
		},
		"wrong result version": func(r *probe.Result) {
			r.V = 2
		},
		"malformed cycle id": func(r *probe.Result) {
			r.CycleID = "NOT-HEX"
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			store := openPublishStore(t, &testClock{now: now})
			result := okProbeResult(now, strings.Repeat("9", 32), "1.1.1.1")
			mutate(&result)
			if store.RecordProbeResult(result, probe.ChangeUnknown) {
				t.Fatal("accepted a shape the closed schema does not have")
			}
			if got := countProbeRows(t, store); got != 0 {
				t.Fatalf("probe rows = %d, want 0", got)
			}
		})
	}
}

// TestLastPersistedEgressIPIgnoresFailedRows pins the baseline's own rule: only a
// SUCCESSFUL row with an address may inform a change judgement. A failed cycle
// near the top of the table must not erase the last known public address, or a
// transient outage would look like an address transition.
func TestLastPersistedEgressIPIgnoresFailedRows(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})

	if !store.RecordProbeResult(okProbeResult(1757000000, strings.Repeat("4", 32),
		"1.1.1.1"), probe.ChangeUnknown) {
		t.Fatal("successful cycle was refused")
	}
	// A later, failed cycle: it stores a row but carries no address.
	if !store.RecordProbeResult(failedProbeResult(1757000010, strings.Repeat("5", 32)),
		probe.ChangeUnknown) {
		t.Fatal("failed cycle was refused")
	}

	baseline := store.LastPersistedEgressIP()
	if baseline == nil || *baseline != "1.1.1.1" {
		t.Fatalf("baseline = %v, want the last successful address", baseline)
	}
}

// TestRecordProbeResultIsRefusedWhenClosed pins the disabled-store path: a refused
// or unopened store answers false instead of pretending to have written.
func TestRecordProbeResultIsRefusedWhenClosed(t *testing.T) {
	store := openPublishStore(t, &testClock{now: 1757000000})
	store.Close()
	if store.RecordProbeResult(okProbeResult(1757000000, strings.Repeat("6", 32),
		"1.1.1.1"), probe.ChangeUnknown) {
		t.Fatal("a closed store accepted a probe row")
	}
	if store.LastPersistedEgressIP() != nil {
		t.Fatal("a closed store reported a baseline")
	}
}
