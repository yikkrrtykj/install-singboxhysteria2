package resource

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// This file is the admission boundary: the same closed shape the oracle's `valid()`
// enforces, expressed over a loose document so the refusals stay reachable.
//
// Every rule here exists because the value it rejects would otherwise be read as a
// measurement. A row is either completely well-formed or it is not a sample at all.

// maxNumber is the largest value any column may carry: 2^53-1, the point past which
// a JSON number stops being exactly representable, so a bigger one cannot have come
// from this pipeline.
const maxNumber = 9007199254740991

const (
	maxPID      = 2147483647
	maxRestarts = 4294967295
	maxLoad     = 65536
	maxPercent  = 100
)

// Valid reports whether a typed row satisfies every column rule.
func Valid(row Row) bool {
	if !isNumber(row.Epoch) || !isRunToken(row.Run) {
		return false
	}
	if row.Boot != nil && !isBootDigest(*row.Boot) {
		return false
	}
	if row.ServiceState == nil {
		// A row with no service state may not carry the service numbers: a pid
		// without a state is a torn observation.
		if row.PID != nil || row.Restarts != nil || row.StartUS != nil {
			return false
		}
	} else {
		if !containsText(ServiceStates, *row.ServiceState) {
			return false
		}
		if row.PID == nil || row.Restarts == nil || row.StartUS == nil {
			return false
		}
		if *row.PID < 0 || *row.PID > maxPID ||
			*row.Restarts < 0 || *row.Restarts > maxRestarts ||
			*row.StartUS < 0 || *row.StartUS > maxNumber {
			return false
		}
	}
	for _, value := range []*float64{row.CPUPercent, row.MemoryPct, row.DiskPct,
		row.FDPct, row.ConntrackPct} {
		if value != nil && !bounded(*value, maxPercent) {
			return false
		}
	}
	if row.Load1m != nil && !bounded(*row.Load1m, maxLoad) {
		return false
	}
	return true
}

// ParseRow is Valid over a loose document, plus the conversion.
//
// It exists because the shape rules ARE the contract: a row with an extra key, a
// missing key, a float where an int belongs or a string where a number belongs is a
// distinct refusal, and a typed-only entry point would delete the whole class.
func ParseRow(document any) (Row, bool) {
	doc, ok := document.(map[string]any)
	if !ok || len(doc) != len(Fields) {
		return Row{}, false
	}
	for key := range doc {
		if !containsText(Fields, key) {
			return Row{}, false
		}
	}
	epoch, ok := realValue(doc["epoch"])
	if !ok || !bounded(epoch, maxNumber) {
		return Row{}, false
	}
	run, ok := doc["run"].(string)
	if !ok || !isRunToken(run) {
		return Row{}, false
	}
	row := Row{Epoch: epoch, Run: run}

	if value := doc["boot"]; value != nil {
		text, ok := value.(string)
		if !ok || !isBootDigest(text) {
			return Row{}, false
		}
		row.Boot = &text
	}
	state := doc["service_state"]
	if state == nil {
		for _, key := range []string{"pid", "restarts", "start_us"} {
			if doc[key] != nil {
				return Row{}, false
			}
		}
	} else {
		text, ok := state.(string)
		if !ok || !containsText(ServiceStates, text) {
			return Row{}, false
		}
		pid, ok := intValue(doc["pid"])
		if !ok || pid < 0 || pid > maxPID {
			return Row{}, false
		}
		restarts, ok := intValue(doc["restarts"])
		if !ok || restarts < 0 || restarts > maxRestarts {
			return Row{}, false
		}
		startUS, ok := intValue(doc["start_us"])
		if !ok || startUS < 0 || startUS > maxNumber {
			return Row{}, false
		}
		row.ServiceState = &text
		row.PID = &pid
		row.Restarts = &restarts
		row.StartUS = &startUS
	}

	for _, item := range []struct {
		key    string
		limit  float64
		target **float64
	}{
		{"cpu_percent", maxPercent, &row.CPUPercent},
		{"memory_percent", maxPercent, &row.MemoryPct},
		{"load_1m", maxLoad, &row.Load1m},
		{"disk_percent", maxPercent, &row.DiskPct},
		{"fd_percent", maxPercent, &row.FDPct},
		{"conntrack_percent", maxPercent, &row.ConntrackPct},
	} {
		value := doc[item.key]
		if value == nil {
			continue
		}
		number, ok := realValue(value)
		if !ok || !bounded(number, item.limit) {
			return Row{}, false
		}
		*item.target = &number
	}
	return row, true
}

// isRunToken is the run identifier: exactly 32 lowercase hex characters. It is the
// process incarnation, so a restart cannot be mistaken for a continuous series.
func isRunToken(value string) bool {
	return len(value) == 32 && isLowerHex(value)
}

// isBootDigest is the boot identity: exactly 64 lowercase hex characters, the
// sha256 of the kernel's boot id.
//
// The kernel id itself is NOT stored: a boot id is a stable machine fingerprint, and
// a digest distinguishes boots without being one.
func isBootDigest(value string) bool {
	return len(value) == 64 && isLowerHex(value)
}

func isLowerHex(value string) bool {
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func isNumber(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= maxNumber
}

func bounded(value, limit float64) bool {
	return isNumber(value) && value <= limit
}

// realValue reads a JSON number, rejecting booleans the way the oracle's
// `type(value) in (int, float)` does.
func realValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case json.Number:
		number, err := strconv.ParseFloat(typed.String(), 64)
		if err != nil {
			return 0, false
		}
		return number, true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case float64:
		return typed, true
	}
	return 0, false
}

// intValue reads a JSON number that must be an INTEGER literal: a count that arrives
// as 3.0 is a shape the schema cannot produce.
func intValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		text := typed.String()
		if strings.ContainsAny(text, ".eE") {
			return 0, false
		}
		number, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return 0, false
		}
		return number, true
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	}
	return 0, false
}

func containsText(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
