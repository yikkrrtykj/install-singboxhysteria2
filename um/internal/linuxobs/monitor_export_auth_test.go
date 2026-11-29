package linuxobs

import (
	"context"
	"encoding/json"
	"math"
	"path/filepath"
	"testing"
)

// Red-first L1 fail-closed authorization tests: when monitor export is enabled,
// missing, zero (root), negative, overflow, or non-0640 owner/group/mode
// authorization config MUST fail closed without reading the export file and
// MUST NOT disrupt system/services collection.
func TestMonitorExportAuthFailClosedConfig(t *testing.T) {
	cases := []struct {
		name  string
		owner int
		group int
		mode  uint32
	}{
		{"all unset (no-check bypass forbidden)", 0, 0, 0},
		{"missing owner uid", 0, 1001, 0o640},
		{"missing group gid", 1001, 0, 0o640},
		{"missing mode", 1001, 1001, 0},
		{"negative owner uid", -1, 1001, 0o640},
		{"negative group gid", 1001, -5, 0o640},
		{"group-write mode 0660", 1001, 1001, 0o660},
		{"world-read mode 0644", 1001, 1001, 0o644},
		{"wrong mode 0600", 1001, 1001, 0o600},
		{"exec mode 0750", 1001, 1001, 0o750},
		{"special bit mode 04640", 1001, 1001, 0o4640},
	}
	if int64(math.MaxInt) > int64(math.MaxUint32) {
		cases = append(cases,
			struct {
				name  string
				owner int
				group int
				mode  uint32
			}{"overflow owner uid", math.MaxUint32 + 1, 1001, 0o640},
			struct {
				name  string
				owner int
				group int
				mode  uint32
			}{"overflow group gid", 1001, math.MaxUint32 + 1, 0o640},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			col, _, _, _ := newFakeCollector(t)
			col.MonitorExportFile = writeMonitorExport(t, validMonitorExport(testCollectedAt-2, 9, "aa"))
			col.MonitorExportOwnerUID = tc.owner
			col.MonitorExportGroupGID = tc.group
			col.MonitorExportMode = tc.mode

			rc := reportContext([]string{sourceSystem, sourceServices, sourceMonitorExport}, testExpectedTags())
			raw, err := col.Snapshot(context.Background(), rc)
			if err != nil {
				t.Fatalf("snapshot must still succeed for other sources: %v", err)
			}
			var body snapshotBody
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("decode snapshot: %v", err)
			}
			// System and services collection must remain unaffected.
			if body.Availability.System == availabilityUnavailable {
				t.Fatalf("system collection was disrupted: %+v", body.Availability)
			}
			if body.Availability.Services == availabilityUnavailable {
				t.Fatalf("services collection was disrupted: %+v", body.Availability)
			}
			if body.TrafficObservation == nil {
				t.Fatal("missing traffic_observation sentinel")
			}
			if body.TrafficObservation.Availability != availabilityUnavailable ||
				body.TrafficObservation.Freshness != "unavailable" ||
				body.TrafficObservation.SourceEpoch != zeroCounterEpoch ||
				len(body.TrafficObservation.Inbounds) != 0 {
				t.Fatalf("export auth bypass! got availability=%s freshness=%s epoch=%s inbounds=%d",
					body.TrafficObservation.Availability, body.TrafficObservation.Freshness,
					body.TrafficObservation.SourceEpoch, len(body.TrafficObservation.Inbounds))
			}
		})
	}
}

func TestMonitorExportDisabledNormalBehaviorPreserved(t *testing.T) {
	col, _, _, _ := newFakeCollector(t)
	col.MonitorExportFile = ""
	col.MonitorExportOwnerUID = 0
	col.MonitorExportGroupGID = 0
	col.MonitorExportMode = 0
	rc := reportContext([]string{sourceSystem, sourceServices}, testExpectedTags())
	raw, err := col.Snapshot(context.Background(), rc)
	if err != nil {
		t.Fatalf("disabled export snapshot failed: %v", err)
	}
	validateSnapshotBody(t, raw)
	// Also verify direct reader refuses empty/relative paths fail-closed.
	if _, err := readMonitorExportFile(filepath.Join("relative", "traffic.json"), 1001, 1001, 0o640); err == nil {
		t.Fatal("relative export path accepted")
	}
}
