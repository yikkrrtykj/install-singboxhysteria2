package incidentruntime

// The scanner is a state machine over a database, so these tests drive it against a
// recording fake and pin the decisions that are invisible from the counters:
//
//   - a re-scan of the same complete bucket with an identical verdict writes NOTHING,
//     while a newer bucket always advances the row even on the same verdict;
//   - a clean tail SETTLES this cycle's verdict rather than the previous row's;
//   - a window past its budget closes from the row's own last snapshot and never
//     classifies the over-long window;
//   - a failed cycle reports degraded and never blocks the next tick;
//   - a refused activation leaves the scanner DARK rather than half-alive.
//
// The fake records calls rather than returning canned values, because the interesting
// assertions here are about ORDER and COUNT -- which write happened, and whether one
// happened at all.

import (
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
)

// call is one recorded interaction with the fake store.
type call struct {
	name string
	args []any
}

// fakeHistory is a recording History with a scripted runtime state.
type fakeHistory struct {
	// activateOK / markOK let a test model a store that refuses the lifecycle.
	activateOK bool
	markOK     bool
	// activateNoLand models the one refusal a bool cannot express: the call reports
	// success but the floor never lands. A real store can reach this through a
	// concurrent activation that lost the race, and the scanner must then stay dark
	// rather than assume the floor it asked for.
	activateNoLand bool

	state    *history.IncidentRuntimeState
	openRow  map[string]any
	bundles  map[string]map[string]any // keyed by "start:end"
	bundleOK bool

	openID       int64
	opensOK      bool
	updatesOK    bool
	closesOK     bool
	activateFail bool
	readFail     bool

	calls []call
}

func newFakeHistory() *fakeHistory {
	return &fakeHistory{
		activateOK: true,
		markOK:     true,
		bundleOK:   true,
		opensOK:    true,
		updatesOK:  true,
		closesOK:   true,
		openID:     1,
		state: &history.IncidentRuntimeState{
			RuntimeVersion:   1,
			ActivationFloor:  1757000000,
			LastEvaluatedEnd: 1757000000,
			DiscoveryFloor:   ptrFloat(1757000000),
		},
		bundles: map[string]map[string]any{},
	}
}

func ptrFloat(value float64) *float64 { return &value }
func ptrInt(value int64) *int64       { return &value }

func (f *fakeHistory) IncidentActivate(floorEpoch float64) bool {
	f.calls = append(f.calls, call{"IncidentActivate", []any{floorEpoch}})
	if f.activateFail {
		return false
	}
	if !f.activateNoLand && f.state.ActivationFloor == 0 {
		f.state.ActivationFloor = floorEpoch
		if f.state.DiscoveryFloor == nil {
			f.state.DiscoveryFloor = ptrFloat(floorEpoch)
		}
	}
	return f.activateOK
}

func (f *fakeHistory) IncidentRuntimeMark(lastEvaluatedEnd float64, readerFreshSince *float64) bool {
	f.calls = append(f.calls, call{"IncidentRuntimeMark", []any{lastEvaluatedEnd, readerFreshSince}})
	if f.markOK {
		f.state.LastEvaluatedEnd = lastEvaluatedEnd
		f.state.ReaderFreshSince = readerFreshSince
	}
	return f.markOK
}

func (f *fakeHistory) IncidentRuntimeSnapshot() history.IncidentRuntimeSnapshot {
	f.calls = append(f.calls, call{"IncidentRuntimeSnapshot", nil})
	if f.readFail {
		return history.IncidentRuntimeSnapshot{}
	}
	return history.IncidentRuntimeSnapshot{State: f.state, OpenIncident: f.openRow}
}

func (f *fakeHistory) IncidentOpenWindow(analysisStart, firstSignal float64,
	tail history.IncidentTail) (int64, bool) {

	f.calls = append(f.calls, call{"IncidentOpenWindow", []any{analysisStart, firstSignal, tail}})
	if !f.opensOK {
		return 0, false
	}
	f.openRow = map[string]any{
		"incident_id":               f.openID,
		"category":                  tail.Category,
		"analysis_start_epoch":      analysisStart,
		"first_signal_epoch":        firstSignal,
		"last_signal_epoch":         tail.LastSignal,
		"last_classified_end_epoch": tail.ClassifiedEnd,
		"buckets":                   tail.Buckets,
		"evidence_bits":             tail.EvidenceBits,
		"unknown_bits":              tail.UnknownBits,
		"state":                     "open",
	}
	f.state.OpenIncidentID = ptrInt(f.openID)
	return f.openID, true
}

func (f *fakeHistory) IncidentUpdateWindow(incidentID int64, tail history.IncidentTail) bool {
	f.calls = append(f.calls, call{"IncidentUpdateWindow", []any{incidentID, tail}})
	if !f.updatesOK {
		return false
	}
	if f.openRow != nil {
		f.openRow["category"] = tail.Category
		f.openRow["last_signal_epoch"] = tail.LastSignal
		f.openRow["last_classified_end_epoch"] = tail.ClassifiedEnd
		f.openRow["buckets"] = tail.Buckets
		f.openRow["evidence_bits"] = tail.EvidenceBits
		f.openRow["unknown_bits"] = tail.UnknownBits
	}
	return true
}

func (f *fakeHistory) IncidentCloseWindow(incidentID int64, tail history.IncidentTail,
	closureReason string) bool {

	f.calls = append(f.calls, call{"IncidentCloseWindow", []any{incidentID, tail, closureReason}})
	if !f.closesOK {
		return false
	}
	f.openRow = nil
	f.state.OpenIncidentID = nil
	if closureReason == history.ClosureCleanBuckets {
		f.state.DiscoveryFloor = ptrFloat(tail.LastSignal)
		f.state.RearmRequired = false
	} else {
		f.state.DiscoveryFloor = nil
		f.state.RearmRequired = true
	}
	return true
}

func (f *fakeHistory) ClassifierBundle(windowStart, windowEnd float64, readerStatus string) (map[string]any, bool) {
	f.calls = append(f.calls, call{"ClassifierBundle", []any{windowStart, windowEnd, readerStatus}})
	if !f.bundleOK {
		return nil, false
	}
	key := bundleKey(windowStart, windowEnd)
	if bundle, ok := f.bundles[key]; ok {
		return bundle, true
	}
	return emptyBundle(windowStart, windowEnd, readerStatus), true
}

func (f *fakeHistory) JournalStatus(exchangeDir string, clock func() float64) history.JournalStatus {
	f.calls = append(f.calls, call{"JournalStatus", nil})
	return history.JournalStatus{}
}

// countCalls counts the recorded calls with a name.
func (f *fakeHistory) countCalls(name string) int {
	count := 0
	for _, entry := range f.calls {
		if entry.name == name {
			count++
		}
	}
	return count
}

// lastCall returns the most recent call with a name.
func (f *fakeHistory) lastCall(name string) *call {
	for index := len(f.calls) - 1; index >= 0; index-- {
		if f.calls[index].name == name {
			return &f.calls[index]
		}
	}
	return nil
}

func bundleKey(start, end float64) string {
	// The fixtures use whole seconds, so %0.3f is exact here and keeps the key stable
	// without a hand-rolled float formatter.
	return strconv.FormatFloat(start, 'f', 3, 64) + ":" +
		strconv.FormatFloat(end, 'f', 3, 64)
}

// emptyBundle is a quiet bundle: every section present, no rows, healthy.
func emptyBundle(start, end float64, readerStatus string) map[string]any {
	return map[string]any{
		"window": map[string]any{"start_epoch": start, "end_epoch": end},
		"health": map[string]any{
			"enabled": true, "degraded": false, "last_error_code": nil,
		},
		"reader":         map[string]any{"status": readerStatus},
		"samples":        []map[string]any{},
		"device_states":  []map[string]any{},
		"probe_rows":     []map[string]any{},
		"journal_events": []map[string]any{},
		"audit":          []map[string]any{},
	}
}

// quietScanner builds a scanner over the fake with a fixed clock.
func quietScanner(fake *fakeHistory, now float64) *Scanner {
	return New(Options{
		History: fake,
		Clock:   func() float64 { return now },
	})
}
