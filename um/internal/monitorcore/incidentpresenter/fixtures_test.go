package incidentpresenter

// Shared fixtures for the package tests: one admissible remote sample, one
// fake plane that records the calls the presenter makes, and small JSON helpers.
// They live here so the unit tests and the Python differential test exercise the
// same shapes.

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// ptr returns a pointer to a copy of value.
func ptr[T any](value T) *T { return &value }

// mustJSON marshals a fixture value; a fixture that cannot marshal is a test bug.
func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return encoded
}

// jsonValue decodes arbitrary JSON into the generic value tree the way a JSON
// consumer sees it (numbers become float64).
func jsonValue(t *testing.T, raw []byte) any {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode JSON %q: %v", raw, err)
	}
	return decoded
}

// asJSONObject decodes a document into a generic object.
func asJSONObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoded, ok := jsonValue(t, raw).(map[string]any)
	if !ok {
		t.Fatalf("document is not a JSON object: %s", raw)
	}
	return decoded
}

// stringSet returns the key set of a string-keyed map.
func stringSet(values map[string]any) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for key := range values {
		out[key] = struct{}{}
	}
	return out
}

// baseSample is one admissible retained sample in the wire's canonical shape.
func baseSample(seq int64, probe string, epoch int64) map[string]any {
	slot := func() map[string]any {
		return map[string]any{
			"status":     "ok",
			"latency_ms": int64(7),
			"error_code": "NONE",
		}
	}
	return map[string]any{
		"v":            int64(1),
		"probe_id":     probe,
		"run":          strings.Repeat("a", 32),
		"seq":          seq,
		"sample_epoch": epoch,
		"dns":          slot(),
		"https":        slot(),
		"vps_tcp":      slot(),
		"egress": map[string]any{
			"status":     "ok",
			"latency_ms": int64(7),
			"error_code": "NONE",
			"ip":         "203.0.113.7",
			"change":     "changed",
		},
		"mihomo_api": map[string]any{"status": "ok"},
		"flags": map[string]any{
			"truncated":          false,
			"source_unavailable": []any{},
		},
		"active": []any{
			map[string]any{
				"role":        "reality",
				"source":      "active_delay",
				"outcome":     "ok",
				"delay_ms":    int64(72),
				"test_id":     "must-not-leak-test-id",
				"independent": true,
			},
			map[string]any{
				"role":        "reality",
				"source":      "passive_cache",
				"outcome":     "ok",
				"delay_ms":    int64(71),
				"test_id":     "must-not-leak-test-id",
				"independent": false,
			},
		},
	}
}

// baseSampleEntry wraps one sample in the plane's entry shape.
func baseSampleEntry(t *testing.T, seq int64, probe string, epoch int64) RemoteSampleEntry {
	t.Helper()
	return RemoteSampleEntry{
		SampleJSON:     mustJSON(t, baseSample(seq, probe, epoch)),
		MappingRetired: false,
		SiteLabel:      ptr("office"),
		PathLabel:      ptr(probe + "-path"),
	}
}

// readCall records one bounded sample read the presenter requested.
type readCall struct {
	Start float64
	End   float64
	Limit int
}

// fakePlane is a recording RemotePlane. It performs no I/O and every response is
// a fixture.
type fakePlane struct {
	liveRelease func()
	liveErr     error
	status      RemoteStatus
	readErr     error
	entries     []RemoteSampleEntry

	mu          sync.Mutex
	released    int
	statusCalls int
	reads       []readCall
}

func (plane *fakePlane) Live() (func(), error) {
	if plane.liveErr != nil {
		return nil, plane.liveErr
	}
	if plane.liveRelease != nil {
		return plane.liveRelease, nil
	}
	return func() {
		plane.mu.Lock()
		defer plane.mu.Unlock()
		plane.released++
	}, nil
}

func (plane *fakePlane) Status() RemoteStatus {
	plane.mu.Lock()
	defer plane.mu.Unlock()
	plane.statusCalls++
	return plane.status
}

func (plane *fakePlane) ReadSamples(startEpoch, endEpoch float64, limit int) ([]RemoteSampleEntry, error) {
	plane.mu.Lock()
	defer plane.mu.Unlock()
	plane.reads = append(plane.reads, readCall{Start: startEpoch, End: endEpoch, Limit: limit})
	if plane.readErr != nil {
		return nil, plane.readErr
	}
	return plane.entries, nil
}

func (plane *fakePlane) readCalls() []readCall {
	plane.mu.Lock()
	defer plane.mu.Unlock()
	return append([]readCall(nil), plane.reads...)
}

func (plane *fakePlane) releaseCount() int {
	plane.mu.Lock()
	defer plane.mu.Unlock()
	return plane.released
}

func (plane *fakePlane) statusCount() int {
	plane.mu.Lock()
	defer plane.mu.Unlock()
	return plane.statusCalls
}
