//go:build linux || windows || darwin

package management

// E2 — the disk-pressure DECISION, as reported on the operator System page.
//
// WHAT CHANGED AND WHY
// --------------------
// The previous ladder was DESTRUCTIVE. Its rungs were:
//
//	80 %  degrade_granularity   — coarsen stored metric rollups to 5 minutes
//	90 %  stop_client_summaries — stop producing client summaries
//	95 %  emergency_latest_only — keep only latest-state data
//
// All three lose information that was already collected and that the retention contract says
// must be kept for its full window. Worse, they lose it in a way nobody can see: a rollup that
// was coarsened looks exactly like data that was always coarse. Owner decision B rejected that
// trade outright — precision that has been paid for in disk must not be quietly discarded
// because the disk is getting full, and unexpired history must not be deleted early.
//
// The ladder now protects the volume WITHOUT destroying anything:
//
//	70 %  warn, show the trend, state the available bytes and the projected risk
//	80 %  run retention that is ALREADY DUE, pause optional large historical reads and the
//	      optional auth-state housekeeping sweep, keep creating the partitions ingest needs
//	90 %  limit new nodes and archive overlap, show degraded mode — still delete nothing.
//	      There is no rebuildable derived dataset in this build, so there is nothing further
//	      to pause here and no flag pretending otherwise.
//	95 %  refuse ingest, retryably, before any transaction opens
//
// The semantics of each rung live in ONE place: store.PolicyForClass. This package reports them;
// it does not re-derive them, because a second derivation is a second answer to the same
// question and the two would eventually disagree.
//
// MEASUREMENT
// -----------
// The used side is now a REAL filesystem measurement (store.DiskSpaceMonitor: statfs Bavail on
// Unix, GetDiskFreeSpaceEx on Windows, deduplicated by volume). It is no longer
// `pg_database_size` divided by an operator-supplied constant: the database's bytes say nothing
// about the WAL, the backup target or the temporary workspace that share the volume, so that
// ratio could report a comfortable percentage while the filesystem was full.
//
// `UM_CENTER_VOLUME_TOTAL_BYTES` is gone. A deployment that cannot say where its bytes live gets
// `unknown` and a controlled protection state, not a guess.

import (
	"os"
	"strconv"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// DiskPressureClass is the closed vocabulary of ladder outcomes.
//
// The strings are identical to store.PressureClass. The store cannot import this package (it
// would invert the dependency), so the vocabulary is stated twice and a test asserts the two
// sets match — a drift would let the Center report a rung the enforcement never acts on.
type DiskPressureClass string

const (
	// DiskPressureUnknown means the volume could not be measured. It is NOT a healthy readout:
	// the reported policy pauses optional work and shows degraded mode.
	DiskPressureUnknown DiskPressureClass = "unknown"
	// DiskPressureNormal is below the warning threshold.
	DiskPressureNormal DiskPressureClass = "normal"
	// DiskPressureWarning is the 70 % rung: the operator is told to plan capacity.
	DiskPressureWarning DiskPressureClass = "warning"
	// DiskPressureDegrade is the 80 % rung: due retention runs, optional large reads pause.
	DiskPressureDegrade DiskPressureClass = "degrade"
	// DiskPressureStopSummaries is the 90 % rung: derived and background work pauses, new nodes
	// and archive overlap are limited. The name is historical; summaries are no longer stopped,
	// because that was one of the destructive behaviours this rung replaced.
	DiskPressureStopSummaries DiskPressureClass = "stop_summaries"
	// DiskPressureEmergency is the 95 % rung: ingest is refused, retryably.
	DiskPressureEmergency DiskPressureClass = "emergency"
)

// SetDiskPressureProvider wires the MEASURED disk-pressure decision into the service.
//
// The Center calls this at startup with the same monitor the store's enforcement reads, so the
// System page and the ingest gate cannot disagree about the volume. A service with no provider
// reports `unknown`, which is honest: it has no measurement to report.
func (s *Service) SetDiskPressureProvider(provider func() DiskPressure) { s.diskPressure = provider }

// DiskPressureStatus returns the decision to report. With no provider wired the answer is the
// unmeasured state, not `normal` — the absence of a measurement is not evidence of free space.
func (s *Service) DiskPressureStatus() DiskPressure {
	if s.diskPressure == nil {
		return UnmeasurableDiskPressure()
	}
	return s.diskPressure()
}

// DiskPressure is the computed ladder decision as the operator sees it.
//
// Every behaviour field is NON-DESTRUCTIVE. There is deliberately no field that means "reduce
// precision", "drop old data" or "keep only the latest value": those decisions were removed from
// the product, not merely switched off, so that no future caller can reach for them.
type DiskPressure struct {
	Class DiskPressureClass `json:"class"`
	// UsedBytes / TotalBytes are the measured volume figures. TotalBytes 0 means unmeasured.
	UsedBytes  int64 `json:"used_bytes"`
	TotalBytes int64 `json:"total_bytes"`
	// AvailableBytes is what the filesystem reports as usable by this process. It is not
	// TotalBytes-UsedBytes: reserved blocks and per-volume accounting make those differ, and the
	// number an operator needs is the one the writer will actually get.
	AvailableBytes int64 `json:"available_bytes"`
	// UsedPercent is integer percent, 0 when the volume is unmeasured.
	UsedPercent int `json:"used_percent"`
	// Measured is false when no real filesystem measurement is available. A false value here is
	// the machine-readable form of "do not trust UsedPercent".
	Measured bool `json:"measured"`
	// BindingVolumeID names the volume that produced the decision when several were measured
	// (data, WAL, ledger, backup, workspace may live on different filesystems). The fullest one
	// decides, and naming it is what lets an operator free the right disk.
	BindingVolumeID string `json:"binding_volume_id,omitempty"`
	// BindingPaths are the configured paths that resolved to that volume.
	BindingPaths []string `json:"binding_paths,omitempty"`
	// Reason explains an unmeasured or limited state in one sentence, for the operator.
	Reason string `json:"reason,omitempty"`
	// Alarm is the closed alarm code to raise, empty when normal.
	Alarm string `json:"alarm,omitempty"`

	// RaiseCapacityAlarm: at 70 % and above, capacity must be planned.
	RaiseCapacityAlarm bool `json:"raise_capacity_alarm"`
	// RunDueRetention: at 80 % and above, retention that is ALREADY DUE is run promptly. It
	// prunes only what the contract says has expired; pressure never shortens a window.
	RunDueRetention bool `json:"run_due_retention"`
	// PauseHistoricalQueries: at 80 % and above, optional large historical reads are paused and
	// reported as paused — never answered with an empty result.
	PauseHistoricalQueries bool `json:"pause_historical_queries"`
	// PauseHeavyMaintenance: at 80 % and above, the OPTIONAL periodic sweeps are deferred — the
	// auth-state housekeeping (expired pre-auth rows, sessions, stale TOTP counters). Retention
	// is not one of them: `RunDueRetention` is the opposite instruction, and partition creation
	// continues because ingest cannot work without it.
	PauseHeavyMaintenance bool `json:"pause_heavy_maintenance"`
	// LimitNewNodes: at 90 % and above, enrolment is refused (a node is a permanent stream).
	LimitNewNodes bool `json:"limit_new_nodes"`
	// LimitArchive: at 90 % and above, archiving is refused (it extends the retention window).
	LimitArchive bool `json:"limit_archive"`
	// DegradedMode: at 90 % and above, and whenever the volume is unmeasured. It is the flag the
	// UI must surface so a limited Center never looks like a healthy one.
	DegradedMode bool `json:"degraded_mode"`
	// RefuseIngest: at 95 %, and only there. The refusal is retryable and writes nothing.
	RefuseIngest bool `json:"refuse_ingest"`
}

// DiskPressureFromPolicy translates the enforcement decision into the reported one.
//
// It is a translation, not a computation: the store has already decided, and re-deciding here
// would let the page and the enforcement disagree about the same volume.
func DiskPressureFromPolicy(p store.DiskPolicy) DiskPressure {
	d := DiskPressure{
		Class:                  DiskPressureClass(p.Class),
		UsedBytes:              usedBytes(p),
		TotalBytes:             p.TotalBytes,
		AvailableBytes:         p.AvailableBytes,
		UsedPercent:            p.UsedPercent,
		Measured:               p.Measured,
		BindingVolumeID:        p.BindingVolumeID,
		BindingPaths:           p.BindingPaths,
		Reason:                 p.Reason,
		RaiseCapacityAlarm:     p.RaiseCapacityAlarm,
		RunDueRetention:        p.RunDueRetention,
		PauseHistoricalQueries: p.PauseHistoricalQueries,
		PauseHeavyMaintenance:  p.PauseHeavyMaintenance,
		LimitNewNodes:          p.LimitNewNodes,
		LimitArchive:           p.LimitArchive,
		DegradedMode:           p.DegradedMode,
		RefuseIngest:           p.RefuseIngest,
	}
	d.Alarm = alarmForClass(d.Class)
	return d
}

// usedBytes derives the used side from the measured pair. When the volume is unmeasured it stays
// 0 AND `Measured` stays false, so no consumer can mistake it for a comfortable reading.
func usedBytes(p store.DiskPolicy) int64 {
	if !p.Measured || p.TotalBytes <= 0 {
		return 0
	}
	used := p.TotalBytes - p.AvailableBytes
	if used < 0 {
		return 0
	}
	return used
}

// alarmForClass is the closed alarm code for a rung. `unknown` gets its own code: it is not one
// of the four capacity rungs, and it must still reach the operator rather than being silent.
func alarmForClass(class DiskPressureClass) string {
	switch class {
	case DiskPressureEmergency:
		return "disk_emergency"
	case DiskPressureStopSummaries:
		return "disk_stop_summaries"
	case DiskPressureDegrade:
		return "disk_degrade"
	case DiskPressureWarning:
		return "disk_warning"
	case DiskPressureUnknown:
		return "disk_pressure_unmeasured"
	}
	return ""
}

// UnmeasurableDiskPressure is the honest answer when the volume CANNOT be measured.
//
// It reports `unknown` with the full controlled-protection flag set (optional work paused,
// degraded mode on) and no capacity rung. "We do not know" is not "normal", and it must never
// render as a comfortable percentage — but it must also not become an outage, so ingest is still
// admitted. `RefuseIngest` stays false here; only a MEASURED 95 % refuses.
func UnmeasurableDiskPressure() DiskPressure {
	policy := store.PolicyForClass(store.PressureUnknown)
	policy.Reason = "the filesystem could not be measured, so no percentage is available; " +
		"optional work is paused until a measurement succeeds"
	return DiskPressureFromPolicy(policy)
}

// EvaluateDiskPressure maps a used/total pair onto the ladder.
//
// It is retained as a PURE function for two callers: the unit tests that pin the rung
// boundaries, and a deployment that has a measurement but no monitor. The rung → behaviour
// mapping is delegated to store.PolicyForClass so there is exactly one definition of what each
// rung does.
//
// A missing denominator yields `unknown`, never `normal`.
func EvaluateDiskPressure(usedBytes, totalBytes int64, thresholds map[string]int) DiskPressure {
	if totalBytes <= 0 {
		return UnmeasurableDiskPressure()
	}
	if usedBytes < 0 {
		usedBytes = 0
	}
	percent := int(usedBytes * 100 / totalBytes)
	class := store.PressureNormal
	switch {
	case percent >= threshold(thresholds, "disk_emergency_percent", 95):
		class = store.PressureEmergency
	case percent >= threshold(thresholds, "disk_stop_summaries_percent", 90):
		class = store.PressureStopSummaries
	case percent >= threshold(thresholds, "disk_degrade_percent", 80):
		class = store.PressureDegrade
	case percent >= threshold(thresholds, "disk_warning_percent", 70):
		class = store.PressureWarning
	}
	policy := store.PolicyForClass(class)
	policy.Measured = true
	policy.UsedPercent = percent
	policy.TotalBytes = totalBytes
	available := totalBytes - usedBytes
	if available < 0 {
		// A used side larger than the total is a real state (deleted-but-open files, snapshots,
		// reserved blocks). Reporting negative headroom would be nonsense; zero says "nothing
		// available", which is the true answer.
		available = 0
	}
	policy.AvailableBytes = available
	return DiskPressureFromPolicy(policy)
}

// DiskPressureThresholds exposes the ladder thresholds as the store's type, so the Center builds
// its monitor from the SAME numbers the System page reports. Two sets of thresholds would let
// the page say 80 % while the enforcement used 85 %.
func DiskPressureThresholds() store.PressureThresholds {
	defaults := store.DefaultPressureThresholds()
	return store.PressureThresholds{
		Warning: threshold(SystemThresholds, "disk_warning_percent", defaults.Warning),
		Degrade: threshold(SystemThresholds, "disk_degrade_percent", defaults.Degrade),
		Stop:    threshold(SystemThresholds, "disk_stop_summaries_percent", defaults.Stop),
		// The 95 % rung is not configurable through SystemThresholds today, so it keeps the
		// store default rather than inventing a second knob.
		Emergency:  defaults.Emergency,
		Hysteresis: defaults.Hysteresis,
	}
}

// DiskPressurePathsFromEnv parses the configured volume paths.
//
// It is a thin wrapper so the Center and the tests agree on the syntax (comma-separated, blanks
// ignored). An empty result means disk pressure is UNCONFIGURED, which the Center refuses to
// start with in a real deployment.
func DiskPressurePathsFromEnv(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	paths := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}
	return paths
}

// DiskSampleIntervalFromEnv reads the sampling interval in seconds.
//
// The default is deliberately NOT per-ingest: measuring the filesystem on every write would turn
// a cheap decision into a syscall per report. Sampling is bounded and periodic, and the gate
// reads the most recent sample.
func DiskSampleIntervalFromEnv(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 30
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return 30
	}
	return parsed
}

func threshold(thresholds map[string]int, key string, fallback int) int {
	if thresholds != nil {
		if value, ok := thresholds[key]; ok && value > 0 {
			return value
		}
	}
	return fallback
}

// DiskPressureUnconfiguredAllowsStart is the explicit escape hatch for a deployment that has no
// volume to measure — the SQLite compatibility path, and the process-level tests that start the
// real binary.
//
// It exists because the alternative is worse: silently starting with no protection is exactly
// what Owner decision B forbids, so the choice is between a hard failure and a LOUD, explicit
// opt-out. Anything other than an affirmative value keeps the hard failure.
func DiskPressureUnconfiguredAllowsStart() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("UM_CENTER_ALLOW_UNPROTECTED_DISK"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}
