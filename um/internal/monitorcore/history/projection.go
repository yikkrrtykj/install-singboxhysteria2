package history

// The projections: a decorated snapshot becomes a fixed set of columns.
//
// These exist as a separate file for one reason -- the deny-by-default rule.
// A snapshot carries per-connection lists (`connections`, `recently_closed`,
// `devices[*].recent_sources`, `closed_ids`), and the persisted row must be
// incapable of carrying any of them. The projections therefore read a NAMED
// list of aggregate and health fields and nothing else. They never iterate a
// connection list, so no connection id, source address or destination can reach
// the database through this path even by accident.
//
// The rules are transcribed from monitor-v2/web/incident_history.py
// (project_sample / project_device_rows / classify_protocol), which is the
// oracle these corpora are compared against.

import (
	"math"
	"strconv"
	"strings"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// Cadence constants, matching the oracle exactly.
const (
	// SampleIntervalSeconds is the minimum spacing between timeline samples.
	SampleIntervalSeconds = 5.0
	// DeviceHeartbeatSeconds is the spacing a quiet device state is re-written at.
	DeviceHeartbeatSeconds = 60.0
)

// Reason tokens for a device_protocol_states row.
const (
	ReasonChange    = "change"
	ReasonHeartbeat = "heartbeat"
)

// Protocol classes. The UI and the classifier share this closed vocabulary
// (app.js PROTOCOL_LABELS): a new class here without the UI would be a lie
// about what the timeline shows.
const (
	ProtocolReality   = "Reality"
	ProtocolHysteria2 = "Hysteria2"
	ProtocolOther     = "OTHER"
)

// inboundTagClasses is the AUTHORITATIVE mapping for this deployment: vless-in
// carries the Reality clients. It is a reviewed table, never a substring guess.
var inboundTagClasses = map[string]string{
	"vless-in": ProtocolReality,
	"hy2-in":   ProtocolHysteria2,
}

// inboundTypeClasses is the fallback for tags not in the table.
var inboundTypeClasses = map[string]string{
	"reality":   ProtocolReality,
	"vless":     ProtocolReality, // sing-box opens Reality ON TOP of VLESS
	"hy2":       ProtocolHysteria2,
	"hysteria2": ProtocolHysteria2,
}

// ClassifyProtocol maps an (inbound tag, inbound_type) pair to a protocol class.
//
// Anything unrecognized is OTHER -- never dropped, never guessed into Reality or
// Hysteria2. Guessing here would silently change what the timeline attributes to
// a protocol.
func ClassifyProtocol(inbound, inboundType string) string {
	if class, ok := inboundTagClasses[inbound]; ok {
		return class
	}
	if class, ok := inboundTypeClasses[strings.ToLower(inboundType)]; ok {
		return class
	}
	return ProtocolOther
}

// SampleRow is one timeline_samples row.
type SampleRow struct {
	Epoch                    float64
	ISOUTC                   string
	RunID                    string
	MonitorUptimeSeconds     any
	SnapshotVersion          int64
	SnapshotGeneratedAt      any
	LastSuccessAt            any
	CollectorStale           int64
	APIStatus                any
	TotalActiveConnections   int64
	RealityActiveConnections int64
	Hysteria2ActiveConns     int64
	OtherActiveConnections   int64
	UplinkRate               float64
	DownlinkRate             float64
	SkippedEvents            int64
	DuplicateEvents          int64
	IdentityConflicts        int64
	AbandonedOnReset         int64
}

// DeviceStateRow is one device_protocol_states row.
type DeviceStateRow struct {
	Epoch             float64
	ISOUTC            string
	RunID             string
	Device            string
	Inbound           string
	ActiveConnections int64
	DeviceStatus      any
	UplinkRate        float64
	DownlinkRate      float64
	UplinkTotal       float64
	DownlinkTotal     float64
	Reason            string
}

// ProjectSample builds the timeline sample for one DECORATED snapshot.
//
// It returns false when the snapshot is not an object, which is the oracle's
// "not isinstance(snapshot, dict) -> None".
func ProjectSample(snapshot *pyval.Value, runID string, version int64, now float64) (SampleRow, bool) {
	if snapshot == nil || snapshot.Kind != pyval.KindObject || snapshot.O == nil {
		return SampleRow{}, false
	}
	devices := objectMember(snapshot.O, "devices")

	var reality, hy2, other, total int64
	var upRate, downRate float64
	for _, name := range devices.Keys() {
		device := devices.Get(name)
		if device == nil || device.Kind != pyval.KindObject || device.O == nil {
			continue
		}
		protocols := objectMember(device.O, "protocols")
		for _, inbound := range protocols.Keys() {
			proto := protocols.Get(inbound)
			if proto == nil || proto.Kind != pyval.KindObject || proto.O == nil {
				continue
			}
			count := pyvalInt(proto.O.Get("active_connections"), 0)
			total += count
			// The classifier reads the inbound TYPE from the protocol object,
			// exactly as the oracle does.
			inboundType := stringMember(proto.O, "inbound_type")
			switch ClassifyProtocol(inbound, inboundType) {
			case ProtocolReality:
				reality += count
			case ProtocolHysteria2:
				hy2 += count
			default:
				other += count
			}
		}
		upRate += pyvalFloat(device.O.Get("uplink_rate"), 0)
		downRate += pyvalFloat(device.O.Get("downlink_rate"), 0)
	}

	// total_active_connections prefers the snapshot's own counter. The oracle
	// writes `_as_int(snapshot.get(...), total) or total`: a snapshot value of 0
	// falls back to the summed total, because "0 connections" and "no counter"
	// are the same honest answer for an empty snapshot but a missing counter must
	// not silently zero the column.
	reported := pyvalInt(snapshot.O.Get("active_connections"), total)
	if reported == 0 {
		reported = total
	}

	return SampleRow{
		Epoch:                    now,
		ISOUTC:                   tracker.ISO(now),
		RunID:                    runID,
		MonitorUptimeSeconds:     scalarOrNil(snapshot.O.Get("collector_uptime_seconds")),
		SnapshotVersion:          version,
		SnapshotGeneratedAt:      firstPresent(snapshot.O, "snapshot_generated_at", "generated_at"),
		LastSuccessAt:            scalarOrNil(snapshot.O.Get("last_success_at")),
		CollectorStale:           boolColumn(snapshot.O.Get("stale")),
		APIStatus:                scalarOrNil(snapshot.O.Get("api_status")),
		TotalActiveConnections:   reported,
		RealityActiveConnections: reality,
		Hysteria2ActiveConns:     hy2,
		OtherActiveConnections:   other,
		UplinkRate:               round3(upRate),
		DownlinkRate:             round3(downRate),
		SkippedEvents:            pyvalInt(snapshot.O.Get("skipped_events"), 0),
		DuplicateEvents:          pyvalInt(snapshot.O.Get("duplicate_events"), 0),
		IdentityConflicts:        pyvalInt(snapshot.O.Get("identity_conflicts"), 0),
		AbandonedOnReset:         pyvalInt(snapshot.O.Get("abandoned_on_reset"), 0),
	}, true
}

// DeviceKey identifies one persisted device state.
type DeviceKey struct {
	Device  string
	Inbound string
}

// ProjectDeviceRows builds the compact (device, inbound) rows for one snapshot.
//
// Only names, tags, counts, status and traffic numbers are read; the forbidden
// per-connection arrays are never touched.
func ProjectDeviceRows(snapshot *pyval.Value, runID string, now float64) []DeviceStateRow {
	if snapshot == nil || snapshot.Kind != pyval.KindObject || snapshot.O == nil {
		return nil
	}
	devices := objectMember(snapshot.O, "devices")
	var rows []DeviceStateRow
	for _, name := range devices.Keys() {
		device := devices.Get(name)
		if device == nil || device.Kind != pyval.KindObject || device.O == nil {
			continue
		}
		protocols := objectMember(device.O, "protocols")
		for _, inbound := range protocols.Keys() {
			proto := protocols.Get(inbound)
			if proto == nil || proto.Kind != pyval.KindObject || proto.O == nil {
				continue
			}
			rows = append(rows, DeviceStateRow{
				Epoch:             now,
				ISOUTC:            tracker.ISO(now),
				RunID:             runID,
				Device:            name,
				Inbound:           inbound,
				ActiveConnections: pyvalInt(proto.O.Get("active_connections"), 0),
				DeviceStatus:      scalarOrNil(device.O.Get("status")),
				UplinkRate:        pyvalFloat(proto.O.Get("uplink_rate"), 0),
				DownlinkRate:      pyvalFloat(proto.O.Get("downlink_rate"), 0),
				UplinkTotal:       pyvalFloat(proto.O.Get("uplink_total"), 0),
				DownlinkTotal:     pyvalFloat(proto.O.Get("downlink_total"), 0),
			})
		}
	}
	return rows
}

// -- value helpers -------------------------------------------------------------
//
// These mirror the oracle's _as_int / _as_float, whose whole point is that a
// hostile or absent field becomes a DEFINED value instead of an exception.

func pyvalInt(v *pyval.Value, fallback int64) int64 {
	if v == nil {
		return fallback
	}
	switch v.Kind {
	case pyval.KindInt:
		return v.I
	case pyval.KindFloat:
		if math.IsNaN(v.F) || math.IsInf(v.F, 0) {
			return fallback
		}
		return int64(v.F)
	case pyval.KindBool:
		if v.B {
			return 1
		}
		return 0
	case pyval.KindString:
		parsed, err := strconv.ParseInt(strings.TrimSpace(v.S), 10, 64)
		if err != nil {
			return fallback
		}
		return parsed
	default:
		return fallback
	}
}

func pyvalFloat(v *pyval.Value, fallback float64) float64 {
	if v == nil {
		return fallback
	}
	switch v.Kind {
	case pyval.KindInt:
		return float64(v.I)
	case pyval.KindFloat:
		if math.IsNaN(v.F) || math.IsInf(v.F, 0) {
			return fallback
		}
		return v.F
	case pyval.KindBool:
		if v.B {
			return 1
		}
		return 0
	case pyval.KindString:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v.S), 64)
		if err != nil {
			return fallback
		}
		return parsed
	default:
		return fallback
	}
}

// round3 matches Python's round(x, 3) for the rates these columns carry.
func round3(value float64) float64 {
	return math.Round(value*1000) / 1000
}

// objectMember returns the object at key, or an empty object. A non-object value
// is treated as absent, which is what the oracle's isinstance checks do.
func objectMember(obj *pyval.Object, key string) *pyval.Object {
	v := obj.Get(key)
	if v == nil || v.Kind != pyval.KindObject || v.O == nil {
		return pyval.NewObject()
	}
	return v.O
}

func stringMember(obj *pyval.Object, key string) string {
	v := obj.Get(key)
	if v == nil || v.Kind != pyval.KindString {
		return ""
	}
	return v.S
}

// scalarOrNil renders a scalar for a SQL column, or nil when the field is absent
// or not a scalar. Objects and arrays are deliberately dropped: the columns they
// would land in are scalars, and writing a JSON blob there would smuggle the
// very payload the projection exists to exclude.
func scalarOrNil(v *pyval.Value) any {
	if v == nil {
		return nil
	}
	switch v.Kind {
	case pyval.KindNull:
		return nil
	case pyval.KindString:
		return v.S
	case pyval.KindInt:
		return v.I
	case pyval.KindFloat:
		if math.IsNaN(v.F) || math.IsInf(v.F, 0) {
			return nil
		}
		return v.F
	case pyval.KindBool:
		if v.B {
			return int64(1)
		}
		return int64(0)
	default:
		return nil
	}
}

// firstPresent returns the first key that holds a value (not null).
func firstPresent(obj *pyval.Object, keys ...string) any {
	for _, key := range keys {
		if value := scalarOrNil(obj.Get(key)); value != nil {
			return value
		}
	}
	return nil
}

// boolColumn renders a boolean as SQLite's 0/1, which is what the oracle writes.
func boolColumn(v *pyval.Value) int64 {
	if v != nil && v.Kind == pyval.KindBool && v.B {
		return 1
	}
	return 0
}
