package tracker

// The OPTIONAL restricted traffic export projection (UM-LT).
//
// This is the ONLY bridge from monitor state to the export file. It is a pure
// projection of the same single accumulator the dashboard uses: no second
// collector, no duplicate accounting, no mutation. It reads no connection ids,
// no users, no sources, no destinations, no network/type fields and no secrets --
// the output contains aggregate per-configured-inbound counters, rates and
// connection counts only.
//
// Contract, all of it load-bearing for the rev-7 agent that consumes the file:
//
//   - ONLY operator-configured inbound tags can ever appear. A configured tag
//     that never produced traffic is still listed, with null counters and
//     quality "unavailable" -- absence of traffic is not absence of the inbound.
//   - Byte counters are EXACT integers. A counter outside the IEEE-754
//     safe-integer bound is published as null ("partial"), never rounded and
//     never clamped: a clamped counter is a lie the agent cannot detect.
//   - A stale monitor keeps its counters, but every observed row degrades to
//     quality "partial" and rates become null.
//   - A configured tag with NO observation at all is OMITTED while stale: a
//     stale monitor cannot vouch for an "unavailable" reading either, and the
//     consumer fills missing expected tags as unavailable.
//   - "partial" must carry at least one observed value, or the row degrades to
//     an honest fully-unavailable entry.
//
// Units are bytes and B/s throughout. They are never relabelled to bits.

import "github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"

// ExportSafeIntMax is 2^53-1, the largest integer IEEE-754 represents exactly.
const ExportSafeIntMax int64 = 9007199254740991

const (
	// ExportMaxRateBPS bounds an observed rate.
	ExportMaxRateBPS = 1e12
	// ExportMaxRateWindowSeconds bounds the rate window.
	ExportMaxRateWindowSeconds = 3600.0
)

// InboundSpec is one operator-configured inbound: its tag and its kind.
type InboundSpec struct {
	Tag  string
	Kind string
}

// ExportFacts are the monitor-level facts the export carries alongside the rows.
type ExportFacts struct {
	ObservedAt        int64
	MonitorStale      bool
	LastSuccessAt     *int64 // nil when never observed
	ActiveConnections int64
	RateWindowSeconds *float64
}

// ExportProjection is the sanitized document handed to the export writer. The
// writer adds schema identity, per-process source epoch, sequence and
// generated_at.
type ExportProjection struct {
	Facts ExportFacts
	Rows  []ExportRow
}

// ExportRow is one configured inbound's aggregate.
type ExportRow struct {
	Tag             string
	Kind            string
	UplinkBytes     *int64
	DownlinkBytes   *int64
	UplinkRateBPS   *float64
	DownlinkRateBPS *float64
	Active          int64
	ObservedAt      int64
	Quality         string
}

// ExportTraffic projects the tracker state for the restricted export.
//
// inbounds is the ordered operator allow-list. Only those tags can appear.
func (t *Tracker) ExportTraffic(now float64, inbounds []InboundSpec, monitorStale bool, lastSuccessAt *float64) ExportProjection {
	observedAt := int64(now) // Python int(): truncation toward zero
	activeByInbound := map[string][]*Conn{}
	for _, c := range t.active.values() {
		activeByInbound[c.Inbound] = append(activeByInbound[c.Inbound], c)
	}
	bankedByInbound := map[string][2]int64{}
	for key, slot := range t.finalized {
		current := bankedByInbound[key[1]]
		current[0] += slot.Uplink
		current[1] += slot.Downlink
		bankedByInbound[key[1]] = current
	}

	rows := make([]ExportRow, 0, len(inbounds))
	var totalActive int64
	var rateWindow *float64
	stale := monitorStale
	rateWindowValue := exportRateWindow(t.Interval)

	for _, spec := range inbounds {
		connections := activeByInbound[spec.Tag]
		banked, hasBanked := bankedByInbound[spec.Tag]
		known := len(connections) > 0 || hasBanked
		activeCount := int64(len(connections))

		uplink := int64(0)
		downlink := int64(0)
		if hasBanked {
			uplink = banked[0]
			downlink = banked[1]
		}
		for _, c := range connections {
			uplink += c.UplinkTotal
			downlink += c.DownlinkTotal
		}

		var uplinkBytes, downlinkBytes *int64
		if known {
			uplinkBytes = safeExportCounter(uplink)
			downlinkBytes = safeExportCounter(downlink)
		}

		rateObserved := false
		for _, c := range connections {
			if c.RateObserved {
				rateObserved = true
				break
			}
		}
		var uplinkRate, downlinkRate *float64
		if !stale && rateObserved && rateWindowValue != nil {
			var upSum, downSum float64
			for _, c := range connections {
				upSum += c.UplinkRate
				downSum += c.DownlinkRate
			}
			uplinkRate = safeExportRate(upSum)
			downlinkRate = safeExportRate(downSum)
			if uplinkRate != nil || downlinkRate != nil {
				window := *rateWindowValue
				rateWindow = &window
			}
		}

		quality := "lower_bound"
		switch {
		case !known:
			quality = "unavailable"
		case stale || uplinkBytes == nil || downlinkBytes == nil:
			quality = "partial"
		}
		if quality == "partial" && uplinkBytes == nil && downlinkBytes == nil &&
			uplinkRate == nil && downlinkRate == nil {
			// Nothing safe to publish for this row: the consumer requires
			// "partial" to carry at least one observed value, so the row
			// degrades to an honest fully-unavailable entry.
			quality = "unavailable"
		}
		if stale && quality == "unavailable" {
			// A stale export must not also claim an unavailable reading. The
			// monitor cannot vouch for a tag it never observed, so the row is
			// omitted and the consumer fills the expected tag as unavailable.
			continue
		}

		totalActive += activeCount
		rows = append(rows, ExportRow{
			Tag:             spec.Tag,
			Kind:            spec.Kind,
			UplinkBytes:     uplinkBytes,
			DownlinkBytes:   downlinkBytes,
			UplinkRateBPS:   uplinkRate,
			DownlinkRateBPS: downlinkRate,
			Active:          activeCount,
			ObservedAt:      observedAt,
			Quality:         quality,
		})
	}

	facts := ExportFacts{
		ObservedAt:        observedAt,
		MonitorStale:      stale,
		ActiveConnections: totalActive,
		RateWindowSeconds: rateWindow,
	}
	if lastSuccessAt != nil {
		candidate := int64(*lastSuccessAt) // int(): truncation toward zero
		if candidate >= 0 {
			facts.LastSuccessAt = &candidate
		}
	}
	return ExportProjection{Facts: facts, Rows: rows}
}

// exportRateWindow returns the export's rate window in seconds, or nil when the
// interval cannot honestly describe one.
func exportRateWindow(interval float64) *float64 {
	if interval != interval { // NaN
		return nil
	}
	if interval <= 0 || interval > ExportMaxRateWindowSeconds {
		return nil
	}
	value := interval
	return &value
}

// safeExportCounter returns the exact counter, or nil when it cannot be
// published as an exact integer. Out-of-range values are withheld, never
// clamped.
func safeExportCounter(value int64) *int64 {
	if value < 0 || value > ExportSafeIntMax {
		return nil
	}
	out := value
	return &out
}

// safeExportRate returns a finite bounded non-negative rate rounded the way the
// oracle rounds it, or nil.
func safeExportRate(value float64) *float64 {
	if value != value { // NaN
		return nil
	}
	if value < 0 || value > ExportMaxRateBPS {
		return nil
	}
	// Rounding is decimal half-to-even, not Go's math.Round.
	out := pyval.Round(value, 3)
	return &out
}
