//go:build linux || windows || darwin

package management_test

// Tests for the disk-pressure DECISION ladder (P2-10). The contract fixes the rungs
// at 70/80/90/95 %; these tests pin the boundary behaviour, the closed vocabulary,
// and the fail-honest "unknown" case (no denominator must never read as healthy).

import (
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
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
		refuse    bool
	}{
		{0, management.DiskPressureNormal, "", false},
		{699, management.DiskPressureNormal, "", false},
		{700, management.DiskPressureWarning, "disk_warning", false}, // exact rung
		{799, management.DiskPressureWarning, "disk_warning", false},
		{800, management.DiskPressureDegrade, "disk_degrade", false}, // exact rung
		{899, management.DiskPressureDegrade, "disk_degrade", false},
		{900, management.DiskPressureStopSummaries, "disk_stop_summaries", false},
		{949, management.DiskPressureStopSummaries, "disk_stop_summaries", false},
		{950, management.DiskPressureEmergency, "disk_emergency", true}, // exact rung
		{1000, management.DiskPressureEmergency, "disk_emergency", true},
		// Over-reporting (e.g. a shrunk volume) must stay in the emergency rung.
		{1200, management.DiskPressureEmergency, "disk_emergency", true},
	}
	for _, tc := range cases {
		got := management.EvaluateDiskPressure(tc.used, total, thresholds)
		if got.Class != tc.wantClass {
			t.Fatalf("used=%d: class = %q, want %q", tc.used, got.Class, tc.wantClass)
		}
		if got.Alarm != tc.wantAlarm {
			t.Fatalf("used=%d: alarm = %q, want %q", tc.used, got.Alarm, tc.wantAlarm)
		}
		if got.RefuseIngest != tc.refuse {
			t.Fatalf("used=%d: refuse_ingest = %t, want %t", tc.used, got.RefuseIngest, tc.refuse)
		}
	}
}

// TestUnknownVolumeNeverReadsAsHealthy is the fail-honest case: with no configured
// volume there is no denominator, and reporting "normal" would be a false all-clear.
func TestUnknownVolumeNeverReadsAsHealthy(t *testing.T) {
	for _, total := range []int64{0, -1} {
		got := management.EvaluateDiskPressure(12345, total, nil)
		if got.Class != management.DiskPressureUnknown {
			t.Fatalf("total=%d: class = %q, want unknown", total, got.Class)
		}
		if got.Alarm != "" {
			t.Fatalf("total=%d: must not raise an alarm it cannot justify, got %q", total, got.Alarm)
		}
		if got.RefuseIngest {
			t.Fatalf("total=%d: must not refuse ingest without a denominator", total)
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
}

// TestLadderUsesContractThresholdsByDefault proves the frozen numbers apply even
// with no threshold map supplied.
func TestLadderUsesContractThresholdsByDefault(t *testing.T) {
	// 95 % of 100 must trip the emergency rung via the built-in default.
	got := management.EvaluateDiskPressure(95, 100, nil)
	if got.Class != management.DiskPressureEmergency || !got.RefuseIngest {
		t.Fatalf("default emergency rung not applied: %+v", got)
	}
	// 70 % is the warning rung by default.
	got = management.EvaluateDiskPressure(70, 100, nil)
	if got.Class != management.DiskPressureWarning {
		t.Fatalf("default warning rung not applied: %+v", got)
	}
}
