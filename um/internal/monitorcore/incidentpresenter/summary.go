package incidentpresenter

import (
	"encoding/json"
	"fmt"
	"math"
)

// -- category presentation contract (#63 R2 §6) --------------------------------

// EmittableCategories is the six categories the classifier can actually emit, in
// the oracle's (sorted) order. destination_specific is structurally unemittable
// and has no summary template: the presenter refuses it instead of inventing a
// fault domain.
var EmittableCategories = []string{
	"common_inbound_client_office", "hysteria2_udp_path",
	"insufficient_evidence", "reality_tcp_path", "vps_outbound",
	"vps_process_or_api",
}

// CategoryLabels is the closed operator label per category. It is presentation
// vocabulary only -- nothing here is persisted, and no label can become a cause
// claim.
var CategoryLabels = map[string]string{
	"reality_tcp_path":             "Reality/TCP path",
	"hysteria2_udp_path":           "Hysteria2/UDP path",
	"vps_outbound":                 "VPS outbound",
	"vps_process_or_api":           "sing-box process / API",
	"common_inbound_client_office": "Common inbound / client-office",
	"insufficient_evidence":        "Insufficient evidence",
}

// summaryTemplate is one category's frozen L1 sentences. Every field is a frozen
// sentence; the conditional wording of the two protocol actions and the explicit
// can't-distinguish wording of the common-path action are reviewer-frozen, and
// insufficient_evidence carries NO action at all (recommended_action == nil).
type summaryTemplate struct {
	headline          string
	impact            string
	protocolState     string
	serverState       string
	affectedScope     string
	assessment        string
	recommendedAction *string
}

// actionText returns a pointer to one frozen action sentence.
func actionText(text string) *string { return &text }

// summaryTable is the per-category L1 template table.
var summaryTable = map[string]summaryTemplate{
	"reality_tcp_path": {
		headline: "Reality/TCP path incident",
		impact:   "Reality traffic degraded during the signal window.",
		protocolState: "Assessed fault domain: the Reality/TCP path. " +
			"This evidence does not prove Hysteria2 was healthy.",
		serverState: "No evidence in this window attributes the fault to " +
			"the sing-box process or its control API.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence-based fault domain is the Reality/TCP path.",
		recommendedAction: actionText("If Hysteria2 is independently confirmed " +
			"healthy, prefer it while the Reality/TCP path is investigated."),
	},
	"hysteria2_udp_path": {
		headline: "Hysteria2/UDP path incident",
		impact:   "Hysteria2 traffic degraded during the signal window.",
		protocolState: "Assessed fault domain: the Hysteria2/UDP path. " +
			"This evidence does not prove Reality was healthy.",
		serverState: "No evidence in this window attributes the fault to " +
			"the sing-box process or its control API.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence-based fault domain is the Hysteria2/UDP " +
			"path.",
		recommendedAction: actionText("If Reality is independently confirmed " +
			"healthy, prefer it while the Hysteria2/UDP path is investigated."),
	},
	"vps_outbound": {
		headline: "VPS outbound connectivity incident",
		impact: "The server lost reachability to parts of the internet " +
			"during the signal window.",
		protocolState: "Assessed fault domain: VPS outbound connectivity " +
			"(DNS/HTTPS/UDP/egress), upstream of both proxy protocols.",
		serverState: "No evidence in this window attributes the fault to " +
			"the sing-box process or its control API.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence-based fault domain is VPS outbound " +
			"connectivity.",
		recommendedAction: actionText("Inspect the outbound DNS/HTTPS/UDP probe " +
			"rows below and the public-egress context; if the egress IP " +
			"changed, check the provider network state before changing " +
			"sing-box."),
	},
	"vps_process_or_api": {
		headline: "sing-box process / control API incident",
		impact: "The sing-box process or its service API showed failure " +
			"evidence during the signal window.",
		protocolState: "Assessed fault domain: the control plane and " +
			"process health, not one proxy path.",
		serverState: "This window was attributed to the sing-box process / " +
			"service API domain.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence-based fault domain is the sing-box " +
			"process / service API.",
		recommendedAction: actionText("Inspect the process and control-API " +
			"evidence below (API status, connection counts, error classes). " +
			"Do not assume a restart without restart evidence."),
	},
	"common_inbound_client_office": {
		headline: "Common inbound / client-office path incident",
		impact: "The shared inbound path observed for the clients showed " +
			"failure evidence during the signal window.",
		protocolState: "Assessed fault domain: the common inbound / " +
			"client-office domain shared by the affected paths.",
		serverState: "No evidence in this window attributes the fault to " +
			"the sing-box process or its control API.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence-based fault domain is the common inbound " +
			"/ client-office path.",
		recommendedAction: actionText("Inspect the shared-domain evidence below. " +
			"The current evidence cannot distinguish which component of " +
			"that domain caused this window."),
	},
	"insufficient_evidence": {
		headline: "Unclassified incident window (insufficient evidence)",
		impact: "An anomaly window was recorded, but the retained evidence " +
			"cannot say what it affected.",
		protocolState: "No protocol or path attribution is supported by " +
			"this evidence.",
		serverState: "No server-side fault can be claimed or excluded from " +
			"this evidence.",
		affectedScope: "Server-side evidence cannot tell which clients or " +
			"networks were affected.",
		assessment: "The evidence supports no fault domain: insufficient " +
			"evidence.",
		recommendedAction: nil,
	},
}

// Limitations is the shared frozen sentence: what this presentation can NEVER
// claim. The store holds only SPARSE device state (change/heartbeat rows), so it
// cannot authoritatively determine which logical clients were affected, and it
// holds no ISP ownership/path mapping. The stored P4 verdict does not consume the
// separate host-evidence plane, so its limits must not deny that newer
// independent service/resource records exist. No specific destination can be
// named.
const Limitations = "Correlation is not causation: the root cause is not " +
	"established. Server-side sparse device state cannot authoritatively " +
	"determine which logical clients were affected, and it cannot infer ISP " +
	"ownership or path identity; nor does it name a specific destination. " +
	"Process-restart and resource facts, when available, are shown separately; " +
	"they were not inputs to this stored classification."

// SummaryKeys is the exact 10-key summary document, in the oracle's order.
var SummaryKeys = []string{
	"headline", "window", "impact", "protocol_state", "server_state",
	"affected_scope", "assessment", "recommended_action", "uncertainty",
	"limitations",
}

// SummaryWindow is the SIGNAL window, never the analysis window.
//
// start_epoch/end_epoch are the stored first_signal_epoch/last_signal_epoch, and
// duration_seconds is their difference. The analysis window
// (analysis_start -> last_classified_end) is evidence bookkeeping and is never
// presented as incident duration.
type SummaryWindow struct {
	StartEpoch      float64 `json:"start_epoch"`
	EndEpoch        float64 `json:"end_epoch"`
	DurationSeconds float64 `json:"duration_seconds"`
}

// Summary is the deterministic ten-key L1 document over ONE persisted incident
// row. Every string is frozen per category; the only interpolation anywhere is
// the unknown-token count inside Uncertainty.
type Summary struct {
	Headline          string        `json:"headline"`
	Window            SummaryWindow `json:"window"`
	Impact            string        `json:"impact"`
	ProtocolState     string        `json:"protocol_state"`
	ServerState       string        `json:"server_state"`
	AffectedScope     string        `json:"affected_scope"`
	Assessment        string        `json:"assessment"`
	RecommendedAction *string       `json:"recommended_action"`
	Uncertainty       string        `json:"uncertainty"`
	Limitations       string        `json:"limitations"`
}

// Summarize builds the deterministic L1 summary over ONE persisted incident row.
//
// incident is the closed INCIDENT_WINDOW_COLUMNS projection (the same
// map[string]any the store's IncidentDetail returns); only category,
// first_signal_epoch and last_signal_epoch are read. The window is the SIGNAL
// window (first_signal -> last_signal), never the analysis window. The only
// interpolation anywhere in L1 is the unknown-token count, which is the length of
// unknownTokens -- the oracle counts the tuple, so duplicates count.
//
// An unknown or missing category, a non-numeric epoch, or last < first is refused
// (nil), never invented. A nil incident is refused for the same reason a
// non-dict was in the oracle.
func Summarize(incident map[string]any, unknownTokens []string) *Summary {
	if incident == nil {
		return nil
	}
	category, ok := incident["category"].(string)
	if !ok {
		return nil
	}
	template, ok := summaryTable[category]
	if !ok {
		return nil
	}
	first, ok := pythonNumber(incident["first_signal_epoch"])
	if !ok {
		return nil
	}
	last, ok := pythonNumber(incident["last_signal_epoch"])
	if !ok || last < first {
		return nil
	}
	count := len(unknownTokens)
	var uncertainty string
	switch count {
	case 0:
		uncertainty = "No open questions were recorded for this verdict."
	case 1:
		uncertainty = "The evidence records 1 open question; see the reasons " +
			"below."
	default:
		uncertainty = fmt.Sprintf("The evidence records %d open questions; "+
			"see the reasons below.", count)
	}
	return &Summary{
		Headline:          template.headline,
		Window:            SummaryWindow{StartEpoch: first, EndEpoch: last, DurationSeconds: last - first},
		Impact:            template.impact,
		ProtocolState:     template.protocolState,
		ServerState:       template.serverState,
		AffectedScope:     template.affectedScope,
		Assessment:        template.assessment,
		RecommendedAction: template.recommendedAction,
		Uncertainty:       uncertainty,
		Limitations:       Limitations,
	}
}

// pythonNumber reads a value the oracle accepts as int or float.
//
// The store's rows arrive as float64 (SQLite REAL columns); int and int64 are
// accepted because a Go caller may hold a whole second in either spelling, and
// json.Number is accepted because it is how Go carries a JSON int-or-float and the
// oracle's json.loads produced exactly that distinction. A bool is not a number
// (Python's `type(x) in (int, float)` excludes it), and neither is a string or
// nil.
func pythonNumber(value any) (float64, bool) {
	switch number := value.(type) {
	case float64:
		return number, true
	case int64:
		return float64(number), true
	case int:
		return float64(number), true
	case json.Number:
		parsed, err := number.Float64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

// finiteNumber reports whether a float is usable as an epoch bound.
func finiteNumber(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0)
}
