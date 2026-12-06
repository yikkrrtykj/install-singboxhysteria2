package incidentpresenter

// The remote-evidence tests pin the P6C presentation contract: the closed response
// key set, the window intersected with retention and the capture time, the
// one-row-over-limit truncation witness, current status kept separate from
// historical samples, null labels for retired mappings, and a closed remote-only
// degradation that never leaks an exception or a filesystem path.

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const (
	fixedStart = 1700000000.0
	fixedEnd   = 1700000300.0
	fixedNow   = 1700000500.0
)

// happyStatus is a fully configured, fresh plane.
func happyStatus() RemoteStatus {
	return RemoteStatus{
		Status: "fresh",
		Probes: map[string]RemoteProbeStatus{
			"device-b": {
				Status:          "fresh",
				LastSampleEpoch: ptr(fixedNow - 30),
				SiteLabel:       ptr("office"),
				PathLabel:       ptr("device-b-path"),
			},
			"device-a": {
				Status:          "fresh",
				LastSampleEpoch: ptr(fixedNow - 20),
				SiteLabel:       ptr("office"),
				PathLabel:       ptr("device-a-path"),
			},
		},
		Store: &RemoteStoreStatus{RetainedSinceEpoch: ptr(fixedNow - 1000)},
	}
}

// TestNilPlaneIsTheNotConfiguredDocument pins the whole default document: every
// unavailable fact is null or empty, never zero-filled and never invented.
func TestNilPlaneIsTheNotConfiguredDocument(t *testing.T) {
	response, err := IncidentRemote(nil, 42, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("nil plane returned error: %v", err)
	}
	want := RemoteProbesResponse{
		V:          RemoteProbesVersion,
		IncidentID: 42,
		Window:     RemoteWindow{StartEpoch: fixedStart, EndEpoch: fixedEnd},
		Retention: RemoteRetention{
			MaxAgeSeconds:        MaxAgeSeconds,
			RetentionCutoffEpoch: fixedNow - MaxAgeSeconds,
		},
		CurrentStatus: RemoteCurrentStatus{
			ObservedEpoch: fixedNow,
			Status:        RemoteStatusNotConfigured,
			Probes:        []RemoteProbe{},
		},
		Rows:  []map[string]any{},
		Limit: RemoteRowLimit,
	}
	if !reflect.DeepEqual(response, want) {
		t.Fatalf("response = %+v\nwant %+v", response, want)
	}
	document := asJSONObject(t, mustJSON(t, response))
	if got := len(document); got != 8 {
		t.Errorf("wire response has %d keys, want 8", got)
	}
	for _, key := range []string{"v", "incident_id", "window", "retention",
		"current_status", "rows", "truncated", "limit"} {
		if _, ok := document[key]; !ok {
			t.Errorf("wire response is missing %q", key)
		}
	}
	currentStatus, _ := document["current_status"].(map[string]any)
	if len(currentStatus) != 4 {
		t.Errorf("current_status keys = %v", currentStatus)
	}
	retention, _ := document["retention"].(map[string]any)
	if len(retention) != 4 {
		t.Errorf("retention keys = %v", retention)
	}
	if retention["retained_since_epoch"] != nil {
		t.Errorf("retained_since_epoch = %v, want null", retention["retained_since_epoch"])
	}
	if currentStatus["subcode"] != nil {
		t.Errorf("subcode = %v, want null", currentStatus["subcode"])
	}
	if rows, ok := document["rows"].([]any); !ok || len(rows) != 0 {
		t.Errorf("rows = %v, want []", document["rows"])
	}
	if probes, ok := currentStatus["probes"].([]any); !ok || len(probes) != 0 {
		t.Errorf("probes = %v, want []", currentStatus["probes"])
	}
}

// TestInvalidWindowIsRefused pins the oracle's ValueError shape: each bound must be
// a finite non-negative number and end must not precede start.
func TestInvalidWindowIsRefused(t *testing.T) {
	cases := []struct {
		name            string
		start, end, now float64
	}{
		{"negative start", -1, fixedEnd, fixedNow},
		{"negative end", fixedStart, -1, fixedNow},
		{"negative now", fixedStart, fixedEnd, -1},
		{"inverted", fixedEnd, fixedStart, fixedNow},
		{"nan start", math.NaN(), fixedEnd, fixedNow},
		{"nan now", fixedStart, fixedEnd, math.NaN()},
		{"positive infinity", fixedStart, math.Inf(1), fixedNow},
		{"negative infinity", math.Inf(-1), fixedEnd, fixedNow},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := IncidentRemote(nil, 1, testCase.start, testCase.end, testCase.now); !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("error = %v, want ErrInvalidWindow", err)
			}
		})
	}
}

// TestReadableWindowIsIntersected pins the presentation pruning: the read starts no
// earlier than the retention cutoff and no later than the capture time.
func TestReadableWindowIsIntersected(t *testing.T) {
	cases := []struct {
		name            string
		start, end, now float64
		wantRead        bool
		wantStart       float64
		wantEnd         float64
	}{
		{
			name:  "capture time caps the end",
			start: fixedStart, end: fixedNow + 500, now: fixedNow,
			wantRead: true, wantStart: fixedStart, wantEnd: fixedNow,
		},
		{
			name:  "retention cutoff caps the start",
			start: 0, end: MaxAgeSeconds + 900, now: MaxAgeSeconds + 500,
			wantRead: true, wantStart: 500, wantEnd: MaxAgeSeconds + 500,
		},
		{
			name:  "window entirely aged out",
			start: 0, end: 100, now: MaxAgeSeconds + 1000,
			wantRead: false,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			plane := &fakePlane{status: happyStatus()}
			if _, err := IncidentRemote(plane, 1, testCase.start, testCase.end, testCase.now); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			calls := plane.readCalls()
			if plane.releaseCount() != 1 {
				t.Errorf("fence releases = %d, want 1", plane.releaseCount())
			}
			if !testCase.wantRead {
				if len(calls) != 0 {
					t.Fatalf("read called for an unreadable window: %+v", calls)
				}
				return
			}
			if len(calls) != 1 {
				t.Fatalf("reads = %+v, want exactly one", calls)
			}
			if calls[0].Start != testCase.wantStart || calls[0].End != testCase.wantEnd {
				t.Errorf("read bounds = [%v,%v], want [%v,%v]",
					calls[0].Start, calls[0].End, testCase.wantStart, testCase.wantEnd)
			}
			if calls[0].Limit != RemoteReadLimit {
				t.Errorf("read limit = %d, want %d", calls[0].Limit, RemoteReadLimit)
			}
			if RemoteReadLimit != 256 {
				t.Errorf("RemoteReadLimit = %d, want the store cap of 256", RemoteReadLimit)
			}
		})
	}
}

// TestCurrentStatusIsSeparateFromTheIncidentWindow pins the P6C split: current
// reporting status describes NOW, while rows describe the stored window.
func TestCurrentStatusIsSeparateFromTheIncidentWindow(t *testing.T) {
	status := happyStatus()
	probe := status.Probes["device-a"]
	probe.Status = "source_unavailable"
	probe.Subcode = ptr("probe_not_reporting")
	status.Probes["device-a"] = probe
	plane := &fakePlane{
		status:  status,
		entries: []RemoteSampleEntry{baseSampleEntry(t, 1, "device-a", int64(fixedNow-1000))},
	}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if response.CurrentStatus.Status != "fresh" || response.CurrentStatus.ObservedEpoch != fixedNow {
		t.Errorf("current status = %+v", response.CurrentStatus)
	}
	if len(response.CurrentStatus.Probes) != 2 {
		t.Fatalf("probes = %+v", response.CurrentStatus.Probes)
	}
	// Sorted by probe id, not map order.
	if response.CurrentStatus.Probes[0].ProbeID != "device-a" ||
		response.CurrentStatus.Probes[1].ProbeID != "device-b" {
		t.Errorf("probes are not sorted: %+v", response.CurrentStatus.Probes)
	}
	if response.CurrentStatus.Probes[0].Subcode == nil ||
		*response.CurrentStatus.Probes[0].Subcode != "probe_not_reporting" {
		t.Errorf("probe subcode = %+v", response.CurrentStatus.Probes[0])
	}
	if len(response.Rows) != 1 {
		t.Fatalf("rows = %d, want the one retained sample", len(response.Rows))
	}
	if got := response.Rows[0]["sample_epoch"]; got == nil {
		t.Fatal("historical row lost its sample epoch")
	}
}

// TestDegradedStatusSkipsTheRead pins the early return: a status that cannot
// locate the store or the config must not be followed by a sample read.
func TestDegradedStatusSkipsTheRead(t *testing.T) {
	for _, subcode := range []string{SubcodeRemoteStoreUnavailable, SubcodeRemoteConfigInvalid} {
		t.Run(subcode, func(t *testing.T) {
			plane := &fakePlane{status: RemoteStatus{Status: "degraded", Subcode: ptr(subcode)}}
			response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(plane.readCalls()) != 0 {
				t.Errorf("read was attempted after a degraded status")
			}
			if response.CurrentStatus.Status != RemoteStatusDegraded ||
				response.CurrentStatus.Subcode == nil || *response.CurrentStatus.Subcode != subcode {
				t.Errorf("current status = %+v", response.CurrentStatus)
			}
			if response.Retention.RetainedSinceEpoch != nil {
				t.Errorf("retained_since_epoch was invented: %v", *response.Retention.RetainedSinceEpoch)
			}
			if response.Rows == nil || len(response.Rows) != 0 {
				t.Errorf("rows = %v, want []", response.Rows)
			}
			if response.CurrentStatus.Probes == nil || len(response.CurrentStatus.Probes) != 0 {
				t.Errorf("probes = %v, want []", response.CurrentStatus.Probes)
			}
		})
	}
}

// TestFenceFailureIsConfigurationUnavailable pins the oracle's RegistryError path:
// the fence refuses the whole read and the response is a closed config degradation
// with no exception text.
func TestFenceFailureIsConfigurationUnavailable(t *testing.T) {
	plane := &fakePlane{liveErr: errors.New("private credential path")}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if response.CurrentStatus.Subcode == nil ||
		*response.CurrentStatus.Subcode != SubcodeRemoteConfigInvalid {
		t.Errorf("subcode = %v", response.CurrentStatus.Subcode)
	}
	if plane.statusCount() != 0 || len(plane.readCalls()) != 0 {
		t.Errorf("a failed fence still reached the plane")
	}
	if strings.Contains(string(mustJSON(t, response)), "private credential path") {
		t.Error("the fence error text leaked into the response")
	}
}

// TestReadFailureIsClosedRemoteDegradation pins the oracle's two exception
// branches: a store fault and a registry fault answer different closed subcodes and
// never leak the error text.
func TestReadFailureIsClosedRemoteDegradation(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"store fault", fmt.Errorf("%w: private disk path", ErrStore), SubcodeRemoteStoreUnavailable},
		{"store OSError class", errors.New("private raw filesystem path"), SubcodeRemoteStoreUnavailable},
		{"registry fault", fmt.Errorf("%w: private key path", ErrRegistry), SubcodeRemoteConfigInvalid},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			plane := &fakePlane{status: happyStatus(), readErr: testCase.err}
			response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if response.CurrentStatus.Subcode == nil || *response.CurrentStatus.Subcode != testCase.want {
				t.Errorf("subcode = %v, want %s", response.CurrentStatus.Subcode, testCase.want)
			}
			if len(response.Rows) != 0 {
				t.Errorf("rows = %d, want none", len(response.Rows))
			}
			encoded := string(mustJSON(t, response))
			for _, secret := range []string{"private disk path", "private raw filesystem path", "private key path"} {
				if strings.Contains(encoded, secret) {
					t.Errorf("error text %q leaked into the response", secret)
				}
			}
		})
	}
}

// TestRowsAreTheClosedProjection pins the exact row key sets: run/seq/v and
// test_id are never exposed, and the nested slot shapes are the accepted schema's.
func TestRowsAreTheClosedProjection(t *testing.T) {
	plane := &fakePlane{
		status:  happyStatus(),
		entries: []RemoteSampleEntry{baseSampleEntry(t, 1, "device-a", int64(fixedStart+10))},
	}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(response.Rows) != 1 {
		t.Fatalf("rows = %d", len(response.Rows))
	}
	row := response.Rows[0]
	wantKeys := map[string]struct{}{
		"sample_epoch": {}, "probe_id": {}, "dns": {}, "https": {}, "vps_tcp": {},
		"egress": {}, "mihomo_api": {}, "flags": {}, "mapping_retired": {},
		"site_label": {}, "path_label": {}, "active": {},
	}
	if !reflect.DeepEqual(stringSet(row), wantKeys) {
		t.Fatalf("row keys = %v", mapKeys(row))
	}
	if row["mapping_retired"] != false {
		t.Errorf("mapping_retired = %v", row["mapping_retired"])
	}
	if row["site_label"] != "office" || row["path_label"] != "device-a-path" {
		t.Errorf("labels = %v/%v", row["site_label"], row["path_label"])
	}
	slot, ok := row["dns"].(map[string]any)
	if !ok || len(slot) != 3 {
		t.Errorf("dns slot = %v", row["dns"])
	}
	egress, ok := row["egress"].(map[string]any)
	if !ok || len(egress) != 5 {
		t.Errorf("egress slot = %v", row["egress"])
	}
	if egress["change"] != "changed" || egress["ip"] != "203.0.113.7" {
		t.Errorf("egress values = %v", egress)
	}
	mihomo, ok := row["mihomo_api"].(map[string]any)
	if !ok || len(mihomo) != 1 {
		t.Errorf("mihomo slot = %v", row["mihomo_api"])
	}
	flags, ok := row["flags"].(map[string]any)
	if !ok || len(flags) != 2 {
		t.Errorf("flags slot = %v", row["flags"])
	}
	active, ok := row["active"].([]any)
	if !ok || len(active) != 2 {
		t.Fatalf("active = %v", row["active"])
	}
	for _, item := range active {
		values, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("active item = %v", item)
		}
		wantActive := map[string]struct{}{
			"role": {}, "source": {}, "outcome": {}, "delay_ms": {}, "independent": {},
		}
		if !reflect.DeepEqual(stringSet(values), wantActive) {
			t.Errorf("active keys = %v", mapKeys(values))
		}
	}
	encoded := string(mustJSON(t, response))
	for _, forbidden := range []string{"must-not-leak-test-id", strings.Repeat("a", 32), `"run"`, `"seq"`, "body_hash", "accepted_epoch"} {
		if strings.Contains(encoded, forbidden) {
			t.Errorf("forbidden retained metadata %q leaked into the response", forbidden)
		}
	}
}

// TestMappingRetiredLabelsStayNull pins the retired-mapping rule: a current
// registry never reconstructs a label for an old row.
func TestMappingRetiredLabelsStayNull(t *testing.T) {
	entry := RemoteSampleEntry{
		SampleJSON:     mustJSON(t, baseSample(1, "device-a", int64(fixedStart+10))),
		MappingRetired: true,
	}
	plane := &fakePlane{status: happyStatus(), entries: []RemoteSampleEntry{entry}}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(response.Rows) != 1 {
		t.Fatalf("rows = %d", len(response.Rows))
	}
	row := response.Rows[0]
	if row["mapping_retired"] != true {
		t.Errorf("mapping_retired = %v", row["mapping_retired"])
	}
	if row["site_label"] != nil || row["path_label"] != nil {
		t.Errorf("retired labels = %v/%v, want null/null", row["site_label"], row["path_label"])
	}
	document := asJSONObject(t, mustJSON(t, response))
	rows := document["rows"].([]any)
	if rows[0].(map[string]any)["site_label"] != nil {
		t.Error("retired site_label is not null on the wire")
	}
}

// TestMalformedRetainedSampleClosesTheWholeRead pins the revalidation gate: one
// malformed body closes the read rather than emitting a partial projection or
// leaking an extra nested field.
func TestMalformedRetainedSampleClosesTheWholeRead(t *testing.T) {
	withNestedExtra := baseSample(2, "device-a", int64(fixedStart+11))
	withNestedExtra["dns"].(map[string]any)["private"] = "must-not-leak-nested-field"
	withBadActive := baseSample(3, "device-a", int64(fixedStart+12))
	withBadActive["active"].([]any)[0].(map[string]any)["role"] = []any{}
	withBadEnum := baseSample(4, "device-a", int64(fixedStart+13))
	withBadEnum["dns"].(map[string]any)["status"] = "maybe"
	cases := []struct {
		name string
		raw  []byte
	}{
		{"nested extra field", mustJSON(t, withNestedExtra)},
		{"unhashable role", mustJSON(t, withBadActive)},
		{"unknown enum", mustJSON(t, withBadEnum)},
		{"empty object", []byte(`{}`)},
		{"array root", []byte(`[]`)},
		{"invalid JSON", []byte(`{"v":1,`)},
		{"trailing data", append(mustJSON(t, baseSample(5, "device-a", 1)), []byte("{}")...)},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			plane := &fakePlane{
				status: happyStatus(),
				entries: []RemoteSampleEntry{
					baseSampleEntry(t, 1, "device-a", int64(fixedStart+10)),
					{SampleJSON: testCase.raw, SiteLabel: ptr("office")},
				},
			}
			response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(response.Rows) != 0 {
				t.Fatalf("rows = %d, want no partial projection", len(response.Rows))
			}
			if response.CurrentStatus.Subcode == nil ||
				*response.CurrentStatus.Subcode != SubcodeRemoteStoreUnavailable {
				t.Errorf("subcode = %v, want %s", response.CurrentStatus.Subcode, SubcodeRemoteStoreUnavailable)
			}
			encoded := string(mustJSON(t, response))
			if strings.Contains(encoded, "must-not-leak-nested-field") {
				t.Error("a nested extra field leaked")
			}
		})
	}
}

// TestTruncationWitness pins the 255/256 bound: exactly 255 rows is not truncated;
// a 256th row is requested as the witness and the response says so.
func TestTruncationWitness(t *testing.T) {
	buildEntries := func(count int) []RemoteSampleEntry {
		entries := make([]RemoteSampleEntry, 0, count)
		for index := 0; index < count; index++ {
			entries = append(entries, baseSampleEntry(t, int64(index+1), "device-a", int64(fixedStart+index)))
		}
		return entries
	}
	t.Run("exactly the limit", func(t *testing.T) {
		plane := &fakePlane{status: happyStatus(), entries: buildEntries(RemoteRowLimit)}
		response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if response.Truncated {
			t.Error("exactly 255 rows claimed truncation")
		}
		if len(response.Rows) != RemoteRowLimit {
			t.Fatalf("rows = %d, want %d", len(response.Rows), RemoteRowLimit)
		}
	})
	t.Run("one row past the limit", func(t *testing.T) {
		plane := &fakePlane{status: happyStatus(), entries: buildEntries(RemoteReadLimit)}
		response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !response.Truncated {
			t.Error("a 256th row did not witness truncation")
		}
		if len(response.Rows) != RemoteRowLimit {
			t.Fatalf("rows = %d, want %d", len(response.Rows), RemoteRowLimit)
		}
		if response.Limit != RemoteRowLimit {
			t.Errorf("limit = %d, want %d", response.Limit, RemoteRowLimit)
		}
		// Oldest first, stable order.
		for index, row := range response.Rows {
			epoch, ok := jsonPythonInt(row["sample_epoch"])
			if !ok || epoch != int64(fixedStart+index) {
				t.Fatalf("row %d epoch = %v, want %v", index, row["sample_epoch"], fixedStart+float64(index))
			}
		}
	})
}

// TestRetentionIsReported pins the store's own retention facts pass through.
func TestRetentionIsReported(t *testing.T) {
	plane := &fakePlane{status: RemoteStatus{
		Status: "fresh",
		Store:  &RemoteStoreStatus{RetainedSinceEpoch: ptr(1690000000.0), BudgetPruned: true},
	}}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if response.Retention.RetainedSinceEpoch == nil ||
		*response.Retention.RetainedSinceEpoch != 1690000000.0 {
		t.Errorf("retained_since_epoch = %v", response.Retention.RetainedSinceEpoch)
	}
	if !response.Retention.BudgetPruned {
		t.Error("budget_pruned is false")
	}
	if response.Retention.MaxAgeSeconds != MaxAgeSeconds {
		t.Errorf("max_age_seconds = %v", response.Retention.MaxAgeSeconds)
	}
}

// TestDeviceScopingKeepsRowsPerProbe pins that rows are scoped to their own probe:
// two devices in the same bucket stay two rows with their own labels and their own
// active measurement; nothing is aggregated across devices.
func TestDeviceScopingKeepsRowsPerProbe(t *testing.T) {
	first := baseSample(1, "device-a", int64(fixedStart+10))
	first["active"].([]any)[0].(map[string]any)["outcome"] = "timeout"
	first["active"].([]any)[0].(map[string]any)["delay_ms"] = nil
	first["dns"].(map[string]any)["status"] = "failed"
	first["dns"].(map[string]any)["latency_ms"] = nil
	first["dns"].(map[string]any)["error_code"] = "timeout"
	second := baseSample(1, "device-b", int64(fixedStart+10))
	plane := &fakePlane{
		status: happyStatus(),
		entries: []RemoteSampleEntry{
			{SampleJSON: mustJSON(t, first), SiteLabel: ptr("office"), PathLabel: ptr("device-a-path")},
			{SampleJSON: mustJSON(t, second), SiteLabel: ptr("office"), PathLabel: ptr("device-b-path")},
		},
	}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(response.Rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(response.Rows))
	}
	if response.Rows[0]["probe_id"] != "device-a" || response.Rows[1]["probe_id"] != "device-b" {
		t.Errorf("probe scoping was lost: %v/%v", response.Rows[0]["probe_id"], response.Rows[1]["probe_id"])
	}
	if response.Rows[0]["path_label"] != "device-a-path" ||
		response.Rows[1]["path_label"] != "device-b-path" {
		t.Errorf("path labels = %v/%v", response.Rows[0]["path_label"], response.Rows[1]["path_label"])
	}
	active := response.Rows[0]["active"].([]any)
	outcome := active[0].(map[string]any)["outcome"]
	if outcome != "timeout" {
		t.Errorf("active outcome = %v, want the raw retained fact", outcome)
	}
	if delay := active[0].(map[string]any)["delay_ms"]; delay != nil {
		t.Errorf("failed active delay = %v, want null", delay)
	}
	if strings.Contains(string(mustJSON(t, response)), "root_cause") {
		t.Error("the response invented a root cause")
	}
}

// TestResponseKeySets pins every closed key set in the P6C contract.
func TestResponseKeySets(t *testing.T) {
	plane := &fakePlane{
		status: RemoteStatus{
			Status: "fresh",
			Probes: map[string]RemoteProbeStatus{
				"device-a": {Status: "fresh", LastSampleEpoch: ptr(fixedNow), SiteLabel: ptr("office"), PathLabel: ptr("a")},
			},
			Store: &RemoteStoreStatus{RetainedSinceEpoch: ptr(fixedStart)},
		},
		entries: []RemoteSampleEntry{baseSampleEntry(t, 1, "device-a", int64(fixedStart))},
	}
	response, err := IncidentRemote(plane, 1, fixedStart, fixedEnd, fixedNow)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	document := asJSONObject(t, mustJSON(t, response))
	if len(document) != 8 {
		t.Errorf("response keys = %v", mapKeys(document))
	}
	retention, _ := document["retention"].(map[string]any)
	if !reflect.DeepEqual(mapKeys(retention), []string{"budget_pruned", "max_age_seconds", "retained_since_epoch", "retention_cutoff_epoch"}) {
		t.Errorf("retention keys = %v", mapKeys(retention))
	}
	current, _ := document["current_status"].(map[string]any)
	if !reflect.DeepEqual(mapKeys(current), []string{"observed_epoch", "probes", "status", "subcode"}) {
		t.Errorf("current_status keys = %v", mapKeys(current))
	}
	probes := current["probes"].([]any)
	probe, _ := probes[0].(map[string]any)
	if !reflect.DeepEqual(mapKeys(probe), []string{"last_sample_epoch", "path_label", "probe_id", "site_label", "status", "subcode"}) {
		t.Errorf("probe keys = %v", mapKeys(probe))
	}
}

// mapKeys returns a sorted key list for readable assertions.
func mapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
