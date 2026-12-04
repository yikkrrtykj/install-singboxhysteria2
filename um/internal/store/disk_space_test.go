//go:build linux || windows || darwin

package store

// E2 — DISK PRESSURE: MEASUREMENT, HYSTERESIS, AND WHAT EACH RUNG ACTUALLY DOES.
//
// The previous implementation measured `pg_database_size` against an operator-supplied constant
// and reported three flags that nothing read. Both halves of that were wrong:
//
//   - the ratio ignored the WAL, the ledger, the backup target and the maintenance workspace,
//     all of which share the volume and none of which `pg_database_size` counts, so the page
//     could show a comfortable percentage on a filesystem that was about to fill;
//   - the flags described destroying data that had already been collected (coarsen rollups, stop
//     summaries, keep only latest), which Owner decision B rejected outright.
//
// These tests cover the replacement: a real filesystem measurement, deduplicated by volume, with
// hysteresis, driving a ladder that only ever PAUSES, LIMITS or REFUSES — never destroys.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixedProbe returns a probe that reports the same total/available for every path, on one volume.
func fixedProbe(total, available int64) SpaceProbe {
	return func(string) (int64, int64, string, error) { return total, available, "dev:test", nil }
}

// percentProbe reports a volume sized 1000 whose availability produces the wanted used percent.
func percentProbe(usedPercent int) SpaceProbe {
	total := int64(1000)
	available := total - int64(usedPercent)*total/100
	return fixedProbe(total, available)
}

func newTestMonitor(paths ...string) *DiskSpaceMonitor {
	if len(paths) == 0 {
		paths = []string{"/data"}
	}
	return NewDiskSpaceMonitor(paths, time.Minute, DefaultPressureThresholds())
}

// TestMonitorLadderAndHysteresis is the core decision test.
//
// Escalation is immediate — waiting an extra band before acting means writing into a volume that
// is already at the rung. De-escalation requires clearing the current rung by the hysteresis
// band, so a volume oscillating around a boundary does not flip the Center's behaviour on every
// sample. Both halves are asserted, because a ladder that only escalates would latch until
// restart and a ladder without hysteresis would flap.
func TestMonitorLadderAndHysteresis(t *testing.T) {
	m := newTestMonitor()
	steps := []struct {
		usedPercent int
		want        PressureClass
		why         string
	}{
		{50, PressureNormal, "comfortably below the warning rung"},
		{70, PressureWarning, "escalates AT the boundary, not one point later"},
		{79, PressureWarning, "still warning below the degrade rung"},
		{80, PressureDegrade, "escalates at 80"},
		{89, PressureDegrade, "still degrade"},
		{90, PressureStopSummaries, "escalates at 90"},
		{94, PressureStopSummaries, "still stop"},
		{95, PressureEmergency, "escalates at 95"},
		// De-escalation: emergency entered at 95, hysteresis 3, so it releases at 92 or below.
		{94, PressureEmergency, "94 has not cleared the emergency rung by the hysteresis band"},
		{93, PressureEmergency, "93 is one point short of the release band"},
		{92, PressureStopSummaries, "92 clears 95 by exactly the hysteresis band"},
		// Stop entered at 90: releases at 87.
		{89, PressureStopSummaries, "89 has not cleared the stop rung"},
		{87, PressureDegrade, "87 clears 90 by the hysteresis band"},
		// Degrade entered at 80: releases at 77.
		{79, PressureDegrade, "79 has not cleared the degrade rung"},
		{77, PressureWarning, "77 clears 80 by the hysteresis band"},
		// Warning entered at 70: releases at 67.
		{69, PressureWarning, "69 has not cleared the warning rung"},
		{67, PressureNormal, "67 clears 70 by the hysteresis band"},
	}
	for _, step := range steps {
		m.SetProbeForTest(percentProbe(step.usedPercent))
		m.Sample()
		if got := m.Class(); got != step.want {
			t.Fatalf("at %d%%: class = %q, want %q (%s)", step.usedPercent, got, step.want, step.why)
		}
	}
}

// TestMonitorDeduplicatesOneVolume proves two paths on one filesystem are not counted twice.
//
// Summing them would give the volume twice its real capacity and HALVE the reported pressure —
// the exact direction of error that lets a disk fill while the dashboard looks comfortable.
func TestMonitorDeduplicatesOneVolume(t *testing.T) {
	m := NewDiskSpaceMonitor([]string{"/data", "/wal", "/ledger"}, time.Minute,
		DefaultPressureThresholds())
	m.SetProbeForTest(func(string) (int64, int64, string, error) {
		return 1000, 100, "dev:one", nil
	})
	snap := m.Sample()
	if len(snap.Volumes) != 1 {
		t.Fatalf("one filesystem reported as %d volumes: %+v", len(snap.Volumes), snap.Volumes)
	}
	if snap.Volumes[0].TotalBytes != 1000 {
		t.Fatalf("total = %d, want 1000 (a second path must not add capacity)",
			snap.Volumes[0].TotalBytes)
	}
	if got := snap.WorstUsedPercent(); got != 90 {
		t.Fatalf("used = %d%%, want 90%%; counting the volume twice would report 45%%", got)
	}
	if len(snap.Volumes[0].Paths) != 3 {
		t.Fatalf("paths = %v, want all three recorded", snap.Volumes[0].Paths)
	}
}

// TestMonitorUsesTheFullestVolume proves the decision is taken on the volume that will run out
// first, and that the report NAMES it — an operator who is told "90 %" but not which disk cannot
// act.
func TestMonitorUsesTheFullestVolume(t *testing.T) {
	// Real directories, because the monitor resolves a not-yet-created path to its nearest
	// existing ancestor before probing (the reading is about the filesystem). With two fake
	// paths the ancestor of both would be the same directory and the two volumes would
	// collapse into one.
	root := t.TempDir()
	data := filepath.Join(root, "data")
	backup := filepath.Join(root, "backup")
	for _, dir := range []string{data, backup} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	m := NewDiskSpaceMonitor([]string{data, backup}, time.Minute, DefaultPressureThresholds())
	m.SetProbeForTest(func(path string) (int64, int64, string, error) {
		if path == backup {
			return 1000, 60, "vol:backup", nil // 94 %
		}
		return 1000, 800, "vol:data", nil // 20 %
	})
	snap := m.Sample()
	if len(snap.Volumes) != 2 {
		t.Fatalf("volumes = %d, want 2", len(snap.Volumes))
	}
	if got := snap.WorstUsedPercent(); got != 94 {
		t.Fatalf("worst used = %d, want 94", got)
	}
	policy := m.Policy()
	if policy.BindingVolumeID != "vol:backup" {
		t.Fatalf("binding volume = %q, want vol:backup; the page must name the disk that is "+
			"actually full", policy.BindingVolumeID)
	}
	if policy.Class != PressureStopSummaries {
		t.Fatalf("class = %q, want stop_summaries", policy.Class)
	}
}

// TestMonitorUnmeasurableIsControlledNotHealthy pins the honest failure.
//
// A volume that cannot be measured must not report `normal`, and it must not report `0 %`. It
// enters a controlled protection state — optional work paused, degraded mode on — but it does NOT
// refuse ingest: a missing measurement is a reason to stop spending the volume, not a reason to
// stop serving.
func TestMonitorUnmeasurableIsControlledNotHealthy(t *testing.T) {
	m := NewDiskSpaceMonitor([]string{"/gone"}, time.Minute, DefaultPressureThresholds())
	m.SetProbeForTest(func(path string) (int64, int64, string, error) {
		return 0, 0, "", errors.New("no such file or directory")
	})
	snap := m.Sample()
	if snap.Measured {
		t.Fatal("a failed measurement reported measured=true")
	}
	if len(snap.Failures) != 1 || !strings.Contains(snap.Failures[0], "no such file") {
		t.Fatalf("failures = %v, want the probe error recorded", snap.Failures)
	}
	policy := m.Policy()
	if policy.Class != PressureUnknown {
		t.Fatalf("class = %q, want unknown", policy.Class)
	}
	if policy.Class == PressureNormal {
		t.Fatal("an unmeasured volume reads as normal")
	}
	if !policy.Unmeasured || !policy.DegradedMode {
		t.Fatalf("an unmeasured volume did not enter the controlled state: %+v", policy)
	}
	if !policy.PauseHistoricalQueries || !policy.PauseHeavyMaintenance {
		t.Fatalf("optional work was not paused on an unmeasured volume: %+v", policy)
	}
	if policy.RefuseIngest {
		t.Fatal("an unmeasured volume refused ingest; that turns a missing measurement into an " +
			"outage")
	}
	if policy.Reason == "" {
		t.Fatal("an unmeasured volume gave no reason for the operator")
	}
}

// TestMonitorNeverSampledIsUnknown covers the window before the first sample.
func TestMonitorNeverSampledIsUnknown(t *testing.T) {
	m := newTestMonitor()
	if got := m.Class(); got != PressureUnknown {
		t.Fatalf("class before any sample = %q, want unknown", got)
	}
	if policy := m.Policy(); policy.Class != PressureUnknown || !policy.Unmeasured {
		t.Fatalf("policy before any sample = %+v", policy)
	}
}

// TestRealFilesystemMeasurement exercises the PRODUCTION probe, not the fake one.
//
// The fake probe proves the ladder; it does not prove that `statfs`/`GetDiskFreeSpaceEx` is
// wired correctly, and a ladder fed by a broken measurement is worse than none because it looks
// authoritative. This test measures a real temporary directory through `volumeSpace` and checks
// the invariants an operator depends on: a positive total, availability that is not larger than
// it, and a non-empty volume identity so two paths on one filesystem can be recognised.
func TestRealFilesystemMeasurement(t *testing.T) {
	dir := t.TempDir()
	total, available, id, err := volumeSpace(dir)
	if err != nil {
		t.Fatalf("volumeSpace(%q): %v", dir, err)
	}
	if total <= 0 {
		t.Fatalf("total = %d, want a positive filesystem size", total)
	}
	if available < 0 || available > total {
		t.Fatalf("available = %d, total = %d: availability must be within the volume", available, total)
	}
	if strings.TrimSpace(id) == "" {
		t.Fatal("volume identity is empty, so two paths on one filesystem would be counted twice")
	}
	// A second path inside the same temporary directory must resolve to the same volume.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_, _, id2, err := volumeSpace(sub)
	if err != nil {
		t.Fatalf("volumeSpace(%q): %v", sub, err)
	}
	if id2 != id {
		t.Fatalf("two directories on one filesystem reported ids %q and %q; deduplication would "+
			"fail and the volume would be counted twice", id, id2)
	}
	// And the monitor built on the real probe must agree.
	m := NewDiskSpaceMonitor([]string{dir, sub}, time.Minute, DefaultPressureThresholds())
	snap := m.Sample()
	if !snap.Measured || len(snap.Volumes) != 1 {
		t.Fatalf("real measurement produced measured=%t volumes=%d, want one measured volume: %+v",
			snap.Measured, len(snap.Volumes), snap)
	}
	t.Logf("measured %s: %d of %d bytes available (%d%% used)",
		id, snap.Volumes[0].AvailableBytes, snap.Volumes[0].TotalBytes, snap.WorstUsedPercent())
}

// TestSpoolEstimateOnlyReportsWhatItCanProve keeps the 95 % refusal honest about the spool.
//
// Telling an operator "the node can spool for 4 days" when the rate was never measured would be
// worse than saying nothing: a plan built on a fabricated number stops being a plan.
func TestSpoolEstimateOnlyReportsWhatItCanProve(t *testing.T) {
	measured := DiskPolicy{Measured: true, TotalBytes: 1000, AvailableBytes: 500}
	est := measured.EstimateSpool(100)
	if !est.Known || est.DaysUntilExhaust != 5 {
		t.Fatalf("estimate = %+v, want 5 days", est)
	}
	unmeasured := DiskPolicy{Measured: false}
	if est := unmeasured.EstimateSpool(100); est.Known || est.Reason == "" {
		t.Fatalf("an unmeasured volume produced a confident estimate: %+v", est)
	}
	noRate := measured.EstimateSpool(0)
	if noRate.Known || noRate.Reason == "" {
		t.Fatalf("a zero ingest rate produced a confident estimate: %+v", noRate)
	}
}

// TestPolicyForClassIsTheOnlyMapping pins the rung semantics in one place.
//
// Every field is a PAUSE, a LIMIT or a REFUSAL. There is deliberately no field that reduces
// precision or deletes data: those behaviours were removed from the product, not switched off.
func TestPolicyForClassIsTheOnlyMapping(t *testing.T) {
	// Ingest is refused at the emergency rung and ONLY there.
	for _, class := range []PressureClass{
		PressureNormal, PressureWarning, PressureDegrade, PressureStopSummaries, PressureUnknown,
	} {
		if PolicyForClass(class).RefuseIngest {
			t.Fatalf("%q refuses ingest; only the emergency rung may", class)
		}
	}
	if !PolicyForClass(PressureEmergency).RefuseIngest {
		t.Fatal("the emergency rung does not refuse ingest")
	}
	// Enrolment and archiving are limited from the stop rung, not before: at 80 % the contract
	// only defers optional work.
	for _, class := range []PressureClass{PressureNormal, PressureWarning, PressureDegrade} {
		p := PolicyForClass(class)
		if p.LimitNewNodes || p.LimitArchive {
			t.Fatalf("%q limits enrolment/archiving; that is a 90 %% behaviour", class)
		}
	}
	stop := PolicyForClass(PressureStopSummaries)
	if !stop.LimitNewNodes || !stop.LimitArchive || !stop.DegradedMode {
		t.Fatalf("the stop rung does not limit new streams: %+v", stop)
	}
	// Due retention and the read pause start at 80 %.
	degrade := PolicyForClass(PressureDegrade)
	if !degrade.RunDueRetention || !degrade.PauseHistoricalQueries || !degrade.PauseHeavyMaintenance {
		t.Fatalf("the degrade rung does not defer optional work: %+v", degrade)
	}
	if degrade.LimitNewNodes || degrade.RefuseIngest {
		t.Fatalf("the degrade rung refuses work it must not: %+v", degrade)
	}
}

// TestPartialMeasurementIsNeverHealthy is the independent review's finding, as a gate.
//
// The first implementation set `Measured = len(Volumes) > 0`, so a deployment with three
// configured paths where one could not be read reported `normal` as long as the other two
// answered — while the path that failed may well have been the fullest volume in the
// deployment. The percentage was real, the conclusion was not.
func TestPartialMeasurementIsNeverHealthy(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	backup := filepath.Join(root, "backup")
	for _, dir := range []string{data, backup} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	m := NewDiskSpaceMonitor([]string{data, backup}, time.Minute,
		DefaultPressureThresholds())
	m.SetProbeForTest(func(path string) (int64, int64, string, error) {
		if path == backup {
			return 0, 0, "", errors.New("permission denied")
		}
		return 1000, 500, "dev:data", nil
	})
	snap := m.Sample()
	if len(snap.Failures) != 1 {
		t.Fatalf("expected one recorded failure, got %d: %v", len(snap.Failures), snap.Failures)
	}
	if got := m.Class(); got != PressureUnknown {
		t.Fatalf("a partial measurement reported %q; the unmeasured path may be the full one", got)
	}
	p := m.Policy()
	if p.Class != PressureUnknown {
		t.Fatalf("policy class = %q, want unknown", p.Class)
	}
	if p.UsedPercent != 50 {
		t.Fatalf("the measured volume's 50%% must still be reported, got %d", p.UsedPercent)
	}
	if !p.PauseHeavyMaintenance || !p.DegradedMode || !p.RaiseCapacityAlarm {
		t.Fatalf("the controlled state is not in force: %+v", p)
	}
	if p.RefuseIngest {
		t.Fatal("50%% on the measured volume must not refuse ingest merely because a second " +
			"path failed; the controlled state pauses optional work, it does not stop the product")
	}
	if !strings.Contains(p.Reason, "could not be measured") {
		t.Fatalf("the reason does not say the measurement was partial: %q", p.Reason)
	}
}

// TestPartialMeasurementKeepsTheMeasuredRefusal proves the controlled state is a FLOOR.
//
// `unknown` pauses more optional work than `degrade`, but it does not limit new nodes or
// refuse ingest. If a path fails while the volumes that answered are at 96 %, treating
// `unknown` as a replacement would make the incomplete measurement strictly LESS protective
// than the complete one — a disk-filling bug wearing a safety label.
func TestPartialMeasurementKeepsTheMeasuredRefusal(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	backup := filepath.Join(root, "backup")
	for _, dir := range []string{data, backup} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	m := NewDiskSpaceMonitor([]string{data, backup}, time.Minute,
		DefaultPressureThresholds())
	m.SetProbeForTest(func(path string) (int64, int64, string, error) {
		if path == backup {
			return 0, 0, "", errors.New("input/output error")
		}
		return 1000, 40, "dev:data", nil // 96 %
	})
	snap := m.Sample()
	if snap.MeasuredClass != PressureEmergency {
		t.Fatalf("measured class = %q, want emergency at 96%%", snap.MeasuredClass)
	}
	p := m.Policy()
	if !p.RefuseIngest {
		t.Fatal("96%% on the measured volume stopped refusing ingest because a second path " +
			"failed; an incomplete measurement must never remove a protection")
	}
	if !p.LimitNewNodes || !p.LimitArchive {
		t.Fatalf("the 90%% limits were dropped by the incomplete measurement: %+v", p)
	}
	if p.Class != PressureUnknown {
		t.Fatalf("class = %q; the report must still say the measurement is incomplete", p.Class)
	}
}

// TestMissingPathIsMeasuredThroughItsAncestor keeps the honest `unknown` state rare.
//
// A backup directory that does not exist yet is not a measurement failure: the volume it will
// be created on is the volume its nearest existing ancestor is on, and `statfs` answers about
// the filesystem. Without this, every fresh deployment would sit permanently in degraded mode
// because one configured path had not been created.
func TestMissingPathIsMeasuredThroughItsAncestor(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "not-created", "yet")
	var probed string
	m := NewDiskSpaceMonitor([]string{missing}, time.Minute, DefaultPressureThresholds())
	m.SetProbeForTest(func(path string) (int64, int64, string, error) {
		probed = path
		return 1000, 500, "dev:x", nil
	})
	snap := m.Sample()
	if len(snap.Failures) != 0 {
		t.Fatalf("a not-yet-created path was reported as a measurement failure: %v", snap.Failures)
	}
	if probed != root {
		t.Fatalf("probed %q, want the nearest existing ancestor %q", probed, root)
	}
	if got := m.Class(); got != PressureNormal {
		t.Fatalf("class = %q, want normal at 50%%", got)
	}
}

// TestProbeBlipDoesNotWidenTheHysteresisBand is the regression for a real defect
// found in review, reproduced through the public Sample path.
//
// The ladder anchored its release band on `class`, but `class` is not always a
// rung: an incomplete measurement deliberately reports the controlled `unknown`
// state, and `thresholdForClass(unknown)` is 0. That made the release threshold
// `0 - hysteresis`, i.e. negative, so the NEXT sample released at any usage. One
// unreadable probe therefore dropped a 90 % refusal while the volume was still at
// 88 % — inside the 3-point band that exists precisely to stop that. The refusal
// it dropped (LimitNewNodes) is a live protection, so this is a behavioural
// defect, not a cosmetic one.
//
// The anchor is now a separate field that only a COMPLETE measurement may move.
func TestProbeBlipDoesNotWidenTheHysteresisBand(t *testing.T) {
	th := DefaultPressureThresholds()
	used := 92
	failSecond := false

	// Two real directories: the probe receives `existingAncestor(path)`, so a
	// name-keyed fake needs paths that exist.
	root := t.TempDir()
	first, second := root+"/data", root+"/wal"
	for _, dir := range []string{first, second} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	probe := func(path string) (int64, int64, string, error) {
		if path == second && failSecond {
			return 0, 0, "", os.ErrPermission
		}
		return 1000, int64(1000 - used*10), "dev:one", nil
	}

	t.Run("with a probe blip", func(t *testing.T) {
		used, failSecond = 92, false
		m := NewDiskSpaceMonitor([]string{first, second}, time.Minute, th)
		m.SetProbeForTest(probe)
		m.Sample()
		if got := m.Class(); got != PressureStopSummaries {
			t.Fatalf("92%% => %q, want stop_summaries", got)
		}

		// One of the two paths becomes unreadable at the SAME usage.
		failSecond = true
		m.Sample()
		if got := m.Class(); got != PressureUnknown {
			t.Fatalf("an incomplete measurement => %q, want unknown", got)
		}
		if !m.Policy().LimitNewNodes {
			t.Fatal("the incomplete measurement dropped the refusal the measured side had earned")
		}

		// The blip clears and the volume has drifted down to 88 % — inside the band.
		failSecond = false
		used = 88
		m.Sample()
		if got := m.Class(); got != PressureStopSummaries {
			t.Fatalf("88%% after a blip => %q, want to HOLD at stop_summaries "+
				"(the release band for the stop rung is 87)", got)
		}
		if !m.Policy().LimitNewNodes {
			t.Fatal("88%% after a blip dropped LimitNewNodes; the blip widened the band")
		}
	})

	t.Run("no blip, same usage", func(t *testing.T) {
		used, failSecond = 92, false
		m := NewDiskSpaceMonitor([]string{first, second}, time.Minute, th)
		m.SetProbeForTest(probe)
		m.Sample()
		used = 88
		m.Sample()
		if got := m.Class(); got != PressureStopSummaries {
			t.Fatalf("88%% without a blip => %q, want stop_summaries", got)
		}
	})
}

// TestAnchorOnlyMovesOnCompleteMeasurements pins the invariant directly, so a
// later refactor cannot restore the `class`-as-anchor behaviour while the
// behavioural test above still passes by coincidence of ordering.
func TestAnchorOnlyMovesOnCompleteMeasurements(t *testing.T) {
	m := newTestMonitor()
	m.SetProbeForTest(percentProbe(92))
	m.Sample()
	if m.anchor != PressureStopSummaries {
		t.Fatalf("anchor after a complete 92%% sample = %q, want stop_summaries", m.anchor)
	}
	// An incomplete measurement changes the reported class but not the anchor.
	m.SetProbeForTest(func(string) (int64, int64, string, error) { return 0, 0, "", os.ErrPermission })
	m.Sample()
	if m.class != PressureUnknown {
		t.Fatalf("class = %q, want unknown", m.class)
	}
	if m.anchor != PressureStopSummaries {
		t.Fatalf("anchor = %q after an incomplete sample; it must stay at the last "+
			"COMPLETE rung (stop_summaries)", m.anchor)
	}
}
