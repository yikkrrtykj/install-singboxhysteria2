package probe

import (
	"encoding/json"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// This file owns THE serialisation of a cycle result. It lives here, not in a
// caller, because the oracle's shape is not uniform across slots and that asymmetry
// is part of the contract:
//
//   - dns / https / udp slots have exactly three members. A failed probe has no
//     address at all, so the key does not exist -- not even as null.
//   - the egress slot ALWAYS has an "ip" member, null on the failure path. The
//     closed schema has no half-slot: a consumer can tell "egress has no address
//     because it failed" from "this build does not report addresses".
//
// Flattening the two into one shape (adding ip:null everywhere, or omitting it
// everywhere) is the kind of tidy-up that silently changes what the document says.
// `probeSlotJSON` and `egressSlotJSON` are therefore deliberately two types.

// probeSlotJSON is the wire shape of a dns / https / udp slot.
type probeSlotJSON struct {
	Status    string `json:"status"`
	LatencyMS *int64 `json:"latency_ms"`
	ErrorCode string `json:"error_code"`
}

// egressSlotJSON is the wire shape of the egress slot: same three members plus an
// "ip" that is always present.
type egressSlotJSON struct {
	Status    string  `json:"status"`
	LatencyMS *int64  `json:"latency_ms"`
	ErrorCode string  `json:"error_code"`
	IP        *string `json:"ip"`
}

// resultJSON fixes the member order so two runs that agree also read alike.
type resultJSON struct {
	V int `json:"v"`
	// Epoch is a json.Number when finite and nil when not, so the field type has
	// to be `any`; a bare json.Number cannot hold "null" (the encoder rejects it
	// as an invalid number literal, which is the point).
	Epoch   any            `json:"epoch"`
	CycleID string         `json:"cycle_id"`
	DNS     probeSlotJSON  `json:"dns"`
	HTTPS   probeSlotJSON  `json:"https"`
	UDP     probeSlotJSON  `json:"udp"`
	Egress  egressSlotJSON `json:"egress"`
}

// MarshalJSON renders the closed result document.
//
// A missing slot is rendered as the dark slot rather than omitted: the result is
// supposed to be complete by construction, and a partial document would be a worse
// failure than a wrong one, because consumers would have to invent a meaning for
// absence.
func (r Result) MarshalJSON() ([]byte, error) {
	doc := resultJSON{
		V:       r.V,
		Epoch:   epochNumber(r.Epoch),
		CycleID: r.CycleID,
		DNS:     plainSlot(r.Slots["dns"]),
		HTTPS:   plainSlot(r.Slots["https"]),
		UDP:     plainSlot(r.Slots["udp"]),
		Egress:  egressSlotOf(r.Slots["egress"]),
	}
	return json.Marshal(doc)
}

func plainSlot(slot Slot) probeSlotJSON {
	if slot.Status == "" {
		slot = probeSlot(ErrorUnavailable)
	}
	return probeSlotJSON{
		Status:    slot.Status,
		LatencyMS: slot.LatencyMS,
		ErrorCode: slot.ErrorCode,
	}
}

func egressSlotOf(slot Slot) egressSlotJSON {
	if slot.Status == "" {
		slot = egressSlot(ErrorUnavailable)
	}
	return egressSlotJSON{
		Status:    slot.Status,
		LatencyMS: slot.LatencyMS,
		ErrorCode: slot.ErrorCode,
		IP:        slot.IP,
	}
}

// epochNumber renders the epoch the way Python's json encoder renders a float,
// because the epoch is a wall clock and consumers compare it as text as often as
// they parse it (an integer 1757000000 and a float 1757000000.0 are the same
// number but not the same token).
//
// A non-finite epoch becomes null instead of NaN/Infinity. Python's encoder emits
// the bare tokens NaN and Infinity, which are not JSON: handing a consumer a
// document its own parser rejects is not more faithful, it is just later.
func epochNumber(value float64) any {
	text, err := pyval.FloatRepr(value)
	if err != nil {
		return nil
	}
	return json.Number(text)
}
