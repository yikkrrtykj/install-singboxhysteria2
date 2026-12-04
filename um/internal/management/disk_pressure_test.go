//go:build linux || windows || darwin

package management_test

// Tests for the disk-pressure DECISION ladder (E2).
//
// The contract fixes the rungs at 70/80/90/95 %. What changed under Owner decision B is what
// each rung DOES: the ladder no longer reduces stored precision, stops producing summaries or
// keeps only the latest value. It now protects the volume without destroying anything, and these
// tests pin both halves of that claim — the rung boundaries, and the absence of any destructive
// behaviour.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestEvaluateDiskPressureRungs(t *testing.T) {
	thresholds := map[string]int{
		"disk_warning_percent":        70,
		"disk_degrade_percent":        80,
		"disk_stop_summaries_percent": 90,
		"disk_emergency_percent":      95,
	}
	const total = 1000
	cases := []struct {
		used      int64
		wantClass management.DiskPressureClass
		wantAlarm string
		// retention: due retention runs promptly from the degrade rung.
		retention bool
		// pauseReads: optional large historical reads pause from the degrade rung.
		pauseReads bool
		// heavyMaint: the optional auth-state sweep pauses from the degrade rung.
		heavyMaint bool
		// limitNodes / limitArchive: enrolment and archiving are refused from the stop rung.
		limitNodes   bool
		limitArchive bool
		// degraded: the UI must show a limited Center from the stop rung.
		degraded bool
		// refuse: ingest is refused at the emergency rung, and ONLY there.
		refuse bool
	}{
		{0, management.DiskPressureNormal, "", false, false, false, false, false, false, false},
		{699, management.DiskPressureNormal, "", false, false, false, false, false, false, false},
		{700, management.DiskPressureWarning, "disk_warning", false, false, false, false, false, false, false},
		{799, management.DiskPressureWarning, "disk_warning", false, false, false, false, false, false, false},
		{800, management.DiskPressureDegrade, "disk_degrade", true, true, true, false, false, false, false},
		{899, management.DiskPressureDegrade, "disk_degrade", true, true, true, false, false, false, false},
		{900, management.DiskPressureStopSummaries, "disk_stop_summaries", true, true, true, true, true, true, false},
		{949, management.DiskPressureStopSummaries, "disk_stop_summaries", true, true, true, true, true, true, false},
		{950, management.DiskPressureEmergency, "disk_emergency", true, true, true, true, true, true, true},
		{1000, management.DiskPressureEmergency, "disk_emergency", true, true, true, true, true, true, true},
		{1200, management.DiskPressureEmergency, "disk_emergency", true, true, true, true, true, true, true},
	}
	for _, tc := range cases {
		got := management.EvaluateDiskPressure(tc.used, total, thresholds)
		if got.Class != tc.wantClass {
			t.Fatalf("used=%d: class = %q, want %q", tc.used, got.Class, tc.wantClass)
		}
		if got.Alarm != tc.wantAlarm {
			t.Fatalf("used=%d: alarm = %q, want %q", tc.used, got.Alarm, tc.wantAlarm)
		}
		if got.RunDueRetention != tc.retention {
			t.Fatalf("used=%d: run_due_retention = %t, want %t", tc.used, got.RunDueRetention, tc.retention)
		}
		if got.PauseHistoricalQueries != tc.pauseReads {
			t.Fatalf("used=%d: pause_historical_queries = %t, want %t", tc.used, got.PauseHistoricalQueries, tc.pauseReads)
		}
		if got.PauseHeavyMaintenance != tc.heavyMaint {
			t.Fatalf("used=%d: pause_heavy_maintenance = %t, want %t", tc.used, got.PauseHeavyMaintenance, tc.heavyMaint)
		}
		if got.LimitNewNodes != tc.limitNodes {
			t.Fatalf("used=%d: limit_new_nodes = %t, want %t", tc.used, got.LimitNewNodes, tc.limitNodes)
		}
		if got.LimitArchive != tc.limitArchive {
			t.Fatalf("used=%d: limit_archive = %t, want %t", tc.used, got.LimitArchive, tc.limitArchive)
		}
		if got.DegradedMode != tc.degraded {
			t.Fatalf("used=%d: degraded_mode = %t, want %t", tc.used, got.DegradedMode, tc.degraded)
		}
		if got.RefuseIngest != tc.refuse {
			t.Fatalf("used=%d: refuse_ingest = %t, want %t — ingest may only be refused at the "+
				"emergency rung", tc.used, got.RefuseIngest, tc.refuse)
		}
		// The measurement must be reported as measured; otherwise the page would look unmeasured
		// at every rung and the operator would learn to ignore the flag.
		if !got.Measured {
			t.Fatalf("used=%d: measured = false for a real measurement", tc.used)
		}
	}
}

// TestNoRungReducesPrecisionOrDeletesData is the assertion that the destructive ladder is GONE.
//
// The three removed behaviours were `degrade_granularity`, `stop_client_summaries` and
// `emergency_latest_only`. They are not merely switched off — the fields no longer exist — but a
// future change could reintroduce one under a new name, so this test also inspects the serialised
// surface for the vocabulary of data loss. A rung that silently coarsens or truncates what was
// already collected must fail here.
func TestNoRungReducesPrecisionOrDeletesData(t *testing.T) {
	// Vocabulary that can only describe destroying already-collected data.
	forbidden := []string{
		"granularity", "coarsen", "latest_only", "drop", "truncate", "prune", "purge",
		"discard", "downsample", "sample_rate",
	}
	for _, used := range []int64{0, 70, 80, 90, 95, 100} {
		got := management.EvaluateDiskPressure(used, 100, nil)
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		for key := range decoded {
			lowered := strings.ToLower(key)
			for _, word := range forbidden {
				if strings.Contains(lowered, word) {
					t.Fatalf("used=%d: the ladder still advertises %q, which can only mean "+
						"destroying or coarsening data that was already collected", used, key)
				}
			}
		}
	}
}

// TestUnknownVolumeNeverReadsAsHealthy is the fail-honest case: with no measurement there is no
// percentage, and reporting "normal" would be a false all-clear.
//
// It must ALSO not become an outage: an unmeasurable volume pauses optional work and shows
// degraded mode, but it does not refuse ingest. A missing measurement is a reason to stop
// spending the volume, not a reason to stop serving.
func TestUnknownVolumeNeverReadsAsHealthy(t *testing.T) {
	for _, total := range []int64{0, -1} {
		got := management.EvaluateDiskPressure(12345, total, nil)
		if got.Class != management.DiskPressureUnknown {
			t.Fatalf("total=%d: class = %q, want unknown", total, got.Class)
		}
		if got.Measured {
			t.Fatalf("total=%d: an unmeasured volume reported measured=true", total)
		}
		// It must reach the operator. Silence is the failure mode being fixed.
		if got.Alarm != "disk_pressure_unmeasured" {
			t.Fatalf("total=%d: alarm = %q, want disk_pressure_unmeasured; an unmeasured volume "+
				"must not be silent", total, got.Alarm)
		}
		// Controlled protection: optional work is paused.
		if !got.DegradedMode || !got.PauseHistoricalQueries || !got.PauseHeavyMaintenance ||
			!got.RunDueRetention {
			t.Fatalf("total=%d: an unmeasured volume did not enter the controlled protection "+
				"state: %+v", total, got)
		}
		// ...but nothing is refused.
		if got.RefuseIngest || got.LimitNewNodes || got.LimitArchive {
			t.Fatalf("total=%d: an unmeasured volume refused work; a missing measurement must "+
				"not become an outage: %+v", total, got)
		}
	}
}

// TestNegativeUsedIsClamped proves a nonsense measurement cannot fabricate headroom.
func TestNegativeUsedIsClamped(t *testing.T) {
	got := management.EvaluateDiskPressure(-500, 1000, nil)
	if got.UsedBytes != 0 || got.UsedPercent != 0 {
		t.Fatalf("negative used was not clamped: %+v", got)
	}
	if got.Class != management.DiskPressureNormal {
		t.Fatalf("class = %q, want normal", got.Class)
	}
	if got.AvailableBytes != 1000 {
		t.Fatalf("available = %d, want 1000", got.AvailableBytes)
	}
}

// TestOverfullVolumeReportsNoNegativeHeadroom covers used > total, which happens with
// deleted-but-open files and snapshots. Negative headroom is nonsense; zero is the true answer.
func TestOverfullVolumeReportsNoNegativeHeadroom(t *testing.T) {
	got := management.EvaluateDiskPressure(1200, 1000, nil)
	if got.AvailableBytes != 0 {
		t.Fatalf("available = %d, want 0", got.AvailableBytes)
	}
	if got.Class != management.DiskPressureEmergency {
		t.Fatalf("class = %q, want emergency", got.Class)
	}
}

// TestLadderUsesContractThresholdsByDefault proves the frozen numbers apply even with no
// threshold map supplied.
func TestLadderUsesContractThresholdsByDefault(t *testing.T) {
	got := management.EvaluateDiskPressure(95, 100, nil)
	if got.Class != management.DiskPressureEmergency || !got.RefuseIngest {
		t.Fatalf("default emergency rung not applied: %+v", got)
	}
	got = management.EvaluateDiskPressure(70, 100, nil)
	if got.Class != management.DiskPressureWarning {
		t.Fatalf("default warning rung not applied: %+v", got)
	}
}

// TestVocabularyMatchesTheStore keeps the two closed vocabularies identical.
//
// The store defines PressureClass and the behaviour mapping; this package defines the reported
// class. A drift would mean the Center reports a rung the enforcement never acts on — and
// because only `emergency` refuses ingest, a renamed rung would silently disable enforcement
// while every unit test on both sides kept passing.
func TestVocabularyMatchesTheStore(t *testing.T) {
	reported := map[management.DiskPressureClass]store.PressureClass{
		management.DiskPressureUnknown:       store.PressureUnknown,
		management.DiskPressureNormal:        store.PressureNormal,
		management.DiskPressureWarning:       store.PressureWarning,
		management.DiskPressureDegrade:       store.PressureDegrade,
		management.DiskPressureStopSummaries: store.PressureStopSummaries,
		management.DiskPressureEmergency:     store.PressureEmergency,
	}
	if len(reported) != 6 {
		t.Fatalf("management declares %d classes, want 6", len(reported))
	}
	for reportedClass, storeClass := range reported {
		if string(reportedClass) != string(storeClass) {
			t.Fatalf("class %q is %q in the store; a drift would let the page report a rung the "+
				"enforcement never acts on", reportedClass, storeClass)
		}
	}
}

// TestThresholdsMatchTheStoreDefaults proves the monitor is built from the same numbers the page
// reports. Two threshold sets would let the page say 80 % while enforcement used 85 %.
func TestThresholdsMatchTheStoreDefaults(t *testing.T) {
	got := management.DiskPressureThresholds()
	want := store.DefaultPressureThresholds()
	if got.Warning != want.Warning || got.Degrade != want.Degrade ||
		got.Stop != want.Stop || got.Emergency != want.Emergency ||
		got.Hysteresis != want.Hysteresis {
		t.Fatalf("thresholds = %+v, want %+v", got, want)
	}
}

// TestUnmeasuredStatusIsNotNormal pins the service-level default: a service with no provider has
// no measurement, and must say so rather than claiming the disk is fine.
func TestUnmeasuredStatusIsNotNormal(t *testing.T) {
	got := management.UnmeasurableDiskPressure()
	if got.Class == management.DiskPressureNormal {
		t.Fatal("the unmeasured status reads as normal")
	}
	if got.Measured {
		t.Fatal("the unmeasured status claims to be measured")
	}
	if !got.DegradedMode {
		t.Fatal("the unmeasured status does not show degraded mode")
	}
}
