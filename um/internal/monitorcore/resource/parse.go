package resource

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// The parsers are pure functions over text, which is the whole reason this plane can
// be tested at all: the corpus feeds them the exact strings /proc and systemctl
// produce (and the exact strings they produce when something is wrong) and compares
// against the oracle.
//
// Every one of them answers with a nil on ANY defect rather than a partial value. A
// half-parsed /proc line is not a measurement, and a "0" invented for a failed read
// would look exactly like an idle machine.

// ParseBootID hashes the kernel's boot id.
//
// The kernel id is a stable machine fingerprint, so it is never stored: the digest
// distinguishes boots from each other without being one.
func ParseBootID(text string) *string {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) != 36 {
		return nil
	}
	for position, char := range trimmed {
		switch position {
		case 8, 13, 18, 23:
			if char != '-' {
				return nil
			}
		default:
			if !isLowerHexRune(char) {
				return nil
			}
		}
	}
	sum := sha256.Sum256([]byte(trimmed))
	digest := hex.EncodeToString(sum[:])
	return &digest
}

func isLowerHexRune(char rune) bool {
	return (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')
}

// ServiceProps is one parsed `systemctl show` answer.
type ServiceProps struct {
	State    string
	PID      int64
	Restarts int64
	StartUS  int64
}

// ParseServiceProps reads the four fixed properties.
//
// The argv is fixed by the caller and the answer is required to be exactly those
// four keys: a systemctl that prints anything else (an error banner, an extra
// property, a truncated reply) is not trusted, because the alternative is reading
// ActiveState out of a document that means something else.
func ParseServiceProps(text string) (ServiceProps, bool) {
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) != 4 {
		return ServiceProps{}, false
	}
	values := map[string]string{}
	for _, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return ServiceProps{}, false
		}
		if _, seen := values[key]; seen {
			return ServiceProps{}, false
		}
		values[key] = value
	}
	wanted := []string{"ActiveState", "MainPID", "NRestarts",
		"ExecMainStartTimestampMonotonic"}
	for _, key := range wanted {
		if _, ok := values[key]; !ok {
			return ServiceProps{}, false
		}
	}
	if len(values) != len(wanted) {
		return ServiceProps{}, false
	}
	if !containsText(ServiceStates, values["ActiveState"]) {
		return ServiceProps{}, false
	}
	out := ServiceProps{State: values["ActiveState"]}
	for _, item := range []struct {
		key    string
		bound  int64
		target *int64
	}{
		{"MainPID", maxPID, &out.PID},
		{"NRestarts", maxRestarts, &out.Restarts},
		{"ExecMainStartTimestampMonotonic", maxNumber, &out.StartUS},
	} {
		raw := values[item.key]
		if raw == "" || len(raw) > 16 {
			return ServiceProps{}, false
		}
		for _, char := range raw {
			if char < '0' || char > '9' {
				return ServiceProps{}, false
			}
		}
		number, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || number > item.bound {
			return ServiceProps{}, false
		}
		*item.target = number
	}
	return out, true
}

// CPUSnapshot is one /proc/stat cpu line, reduced to what a delta needs.
type CPUSnapshot struct {
	Boot  *string
	Epoch float64
	Total int64
	Idle  int64
}

// ParseCPUStat reads the aggregate cpu line.
func ParseCPUStat(text string) (total, idle int64, ok bool) {
	line := text
	if index := strings.IndexByte(line, '\n'); index >= 0 {
		line = line[:index]
	}
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return 0, 0, false
	}
	ticks := make([]int64, 0, 8)
	for _, field := range fields[1:9] {
		value, err := strconv.ParseInt(field, 10, 64)
		if err != nil || value < 0 {
			return 0, 0, false
		}
		ticks = append(ticks, value)
	}
	total = 0
	for _, value := range ticks {
		total += value
	}
	// ticks[3] is idle and ticks[4] is iowait: a machine waiting on a disk is not
	// doing work, and counting it as busy is how a stalled host reports 100%.
	return total, ticks[3] + ticks[4], true
}

// CPUDelta turns two snapshots into a percentage, or nil.
//
// The first observation is unknown by construction: a percentage needs two points,
// and inventing one from a single read would be a number with no measurement behind
// it. The comparison is refused when the boot changed (the counters restarted), when
// the gap is outside one sampling window (the machine may have been asleep), and when
// the counters went backwards.
func CPUDelta(previous *CPUSnapshot, boot *string, epoch float64, total, idle int64) (*float64, *CPUSnapshot) {
	current := &CPUSnapshot{Boot: boot, Epoch: epoch, Total: total, Idle: idle}
	if previous == nil || boot == nil || previous.Boot == nil || *previous.Boot != *boot {
		return nil, current
	}
	gap := epoch - previous.Epoch
	if gap <= 0 || gap > MaxGapSeconds {
		return nil, current
	}
	deltaTotal := total - previous.Total
	deltaIdle := idle - previous.Idle
	if deltaTotal <= 0 || deltaIdle < 0 || deltaIdle > deltaTotal {
		return nil, current
	}
	percent := 100.0 * float64(deltaTotal-deltaIdle) / float64(deltaTotal)
	return &percent, current
}

// ParseMeminfo reads MemTotal and MemAvailable.
func ParseMeminfo(text string) *float64 {
	values := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if key != "MemTotal" && key != "MemAvailable" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) != 2 || fields[1] != "kB" {
			return nil
		}
		number, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil
		}
		values[key] = number
	}
	total, okTotal := values["MemTotal"]
	available, okAvailable := values["MemAvailable"]
	if !okTotal || !okAvailable || total <= 0 || available < 0 || available > total {
		return nil
	}
	percent := 100.0 * (1 - float64(available)/float64(total))
	return &percent
}

// ParseLoadavg reads the 1-minute load average.
func ParseLoadavg(text string) *float64 {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || !bounded(value, maxLoad) {
		return nil
	}
	return &value
}

// ParseFileNR reads the allocated/unused/maximum triple from /proc/sys/fs/file-nr.
func ParseFileNR(text string) *float64 {
	fields := strings.Fields(text)
	if len(fields) != 3 {
		return nil
	}
	numbers := make([]int64, 3)
	for index, field := range fields {
		value, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return nil
		}
		numbers[index] = value
	}
	used := numbers[0] - numbers[1]
	maximum := numbers[2]
	if maximum <= 0 || used < 0 || used > maximum {
		return nil
	}
	percent := 100.0 * float64(used) / float64(maximum)
	return &percent
}

// ParseConntrack reads the conntrack count and maximum.
func ParseConntrack(countText, maxText string) *float64 {
	count, err := strconv.ParseInt(strings.TrimSpace(countText), 10, 64)
	if err != nil {
		return nil
	}
	maximum, err := strconv.ParseInt(strings.TrimSpace(maxText), 10, 64)
	if err != nil || maximum <= 0 || count < 0 || count > maximum {
		return nil
	}
	percent := 100.0 * float64(count) / float64(maximum)
	return &percent
}
