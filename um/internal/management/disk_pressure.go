//go:build linux || windows || darwin

package management

// E2 (P2-10) — the disk-pressure DECISION ladder.
//
// An independent review found that the System page only echoed the 70/80/90/95
// constants: nothing computed a used percentage and no alarm could ever fire, so a
// "disk-pressure decision surface" did not exist.
//
// The denominator is operator-supplied configuration, not a probe, because
// PostgreSQL cannot report filesystem free space: `pg_database_size` gives the
// database's bytes, and the contract's ladder is about the VOLUME. The Center
// therefore needs `UM_CENTER_VOLUME_TOTAL_BYTES` (the size of the filesystem the
// data directory lives on). With no configured volume the ladder reports
// "unknown" — it never guesses a denominator, because a guessed total would fire
// alarms or hide real pressure.

import (
	"os"
	"strconv"
	"strings"
)

// DiskPressureClass is the closed vocabulary of ladder outcomes.
type DiskPressureClass string

const (
	// DiskPressureUnknown means the volume size is not configured, so no percentage
	// can be computed. It is NOT a healthy readout.
	DiskPressureUnknown DiskPressureClass = "unknown"
	// DiskPressureNormal is below the warning threshold.
	DiskPressureNormal DiskPressureClass = "normal"
	// DiskPressureWarning is the 70 % rung: the operator is told to plan capacity.
	DiskPressureWarning DiskPressureClass = "warning"
	// DiskPressureDegrade is the 80 % rung: non-essential work is deferred.
	DiskPressureDegrade DiskPressureClass = "degrade"
	// DiskPressureStopSummaries is the 90 % rung: bounded summaries stop.
	DiskPressureStopSummaries DiskPressureClass = "stop_summaries"
	// DiskPressureEmergency is the 95 % rung: ingest is refused.
	DiskPressureEmergency DiskPressureClass = "emergency"
)

// DiskPressure is the computed ladder decision.
type DiskPressure struct {
	Class DiskPressureClass `json:"class"`
	// UsedBytes / TotalBytes are the inputs; TotalBytes 0 means unknown.
	UsedBytes  int64 `json:"used_bytes"`
	TotalBytes int64 `json:"total_bytes"`
	// UsedPercent is integer percent, 0 when the total is unknown.
	UsedPercent int `json:"used_percent"`
	// Alarm is the closed alarm code to raise, empty when normal/unknown.
	Alarm string `json:"alarm,omitempty"`
	// The flags below are the FROZEN behaviours of the ladder (contract 05 L146-148).
	// They are reported so the serving paths can act on them; none of them invents a
	// behaviour the contract does not state.
	//
	// DegradeGranularity: at 80 % metric rollups coarsen to 5-minute granularity.
	DegradeGranularity bool `json:"degrade_granularity"`
	// StopClientSummaries: at 90 % client summaries stop being produced.
	StopClientSummaries bool `json:"stop_client_summaries"`
	// EmergencyLatestOnly: at 95 % only latest-state data is retained (not a refusal
	// of ingest — the contract's emergency rung is "latest-only", and no backup may
	// fill the disk below the emergency floor).
	EmergencyLatestOnly bool `json:"emergency_latest_only"`
}

// volumeTotalFromEnv reads the configured volume size.
func volumeTotalFromEnv() int64 {
	raw := strings.TrimSpace(os.Getenv("UM_CENTER_VOLUME_TOTAL_BYTES"))
	if raw == "" {
		return 0
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		return 0
	}
	return parsed
}

// UnmeasurableDiskPressure is the honest answer when the used side CANNOT be measured
// (for example the database probe failed). It deliberately reports no alarm and no
// rung: "we do not know" is not the same as "normal", and it must never read as a
// comfortable percentage.
func UnmeasurableDiskPressure() DiskPressure {
	return DiskPressure{Class: DiskPressureUnknown}
}

// EvaluateDiskPressure maps a used/total pair onto the frozen 70/80/90/95 ladder.
//
// The rungs are the contract's; this function only decides which one is active. A
// missing denominator (volume size not configured) yields DiskPressureUnknown and no
// alarm, so the operator sees "not configured" rather than a false all-clear. The
// service must NOT call this with a placeholder used-side when the measurement itself
// failed — see UnmeasurableDiskPressure.
func EvaluateDiskPressure(usedBytes, totalBytes int64, thresholds map[string]int) DiskPressure {
	if totalBytes <= 0 {
		return DiskPressure{Class: DiskPressureUnknown, UsedBytes: usedBytes}
	}
	if usedBytes < 0 {
		usedBytes = 0
	}
	percent := int(usedBytes * 100 / totalBytes)
	pressure := DiskPressure{
		UsedBytes: usedBytes, TotalBytes: totalBytes, UsedPercent: percent,
	}
	switch {
	case percent >= threshold(thresholds, "disk_emergency_percent", 95):
		pressure.Class = DiskPressureEmergency
		pressure.Alarm = "disk_emergency"
		pressure.DegradeGranularity = true
		pressure.StopClientSummaries = true
		pressure.EmergencyLatestOnly = true
	case percent >= threshold(thresholds, "disk_stop_summaries_percent", 90):
		pressure.Class = DiskPressureStopSummaries
		pressure.Alarm = "disk_stop_summaries"
		pressure.DegradeGranularity = true
		pressure.StopClientSummaries = true
	case percent >= threshold(thresholds, "disk_degrade_percent", 80):
		pressure.Class = DiskPressureDegrade
		pressure.Alarm = "disk_degrade"
		pressure.DegradeGranularity = true
	case percent >= threshold(thresholds, "disk_warning_percent", 70):
		pressure.Class = DiskPressureWarning
		pressure.Alarm = "disk_warning"
	default:
		pressure.Class = DiskPressureNormal
	}
	return pressure
}

// VolumeTotalBytes exposes the configured volume size so the Center can build its ingest gate
// from the same denominator the System page uses. Two different denominators would let the
// dashboard and the enforcement disagree about whether the volume is at the emergency rung.
func VolumeTotalBytes() int64 { return volumeTotalFromEnv() }

func threshold(thresholds map[string]int, key string, fallback int) int {
	if thresholds != nil {
		if value, ok := thresholds[key]; ok && value > 0 {
			return value
		}
	}
	return fallback
}
