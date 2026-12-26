package incidentpresenter

import "sort"

// The mirrored closed vocabularies. They are transcribed from
// incident_presenter.py, which itself duplicates the classifier's tuples so the
// presenter can stay outside the P4B single-consumer wall. The lane test
// equality-gates them against ../incident instead of trusting the transcription.

// JournalClasses is the classifier's closed journal failure-class vocabulary.
var JournalClasses = []string{
	"dns", "dial_timeout", "reset", "net_unreachable", "tls_handshake",
	"quic_error", "eof_cancel", "other",
}

// JournalAuditCodes is the closed journal ingest-audit code vocabulary.
var JournalAuditCodes = []string{
	"sequence_gap", "exchange_bad_json", "exchange_bad_name",
	"exchange_bad_shape", "exchange_empty", "exchange_event_invalid",
	"exchange_header_invalid", "exchange_header_position",
	"exchange_no_header", "exchange_not_regular", "exchange_seq_mismatch",
	"exchange_too_large", "exchange_unreadable",
}

// EvidenceSections is the closed evidence-section vocabulary: five row sections
// plus the three bundle dictionaries the refused-section tokens are derived from.
var EvidenceSections = []string{
	"samples", "device_states", "probe_rows", "journal_events", "audit",
	"window", "health", "reader",
}

// BaseEvidenceTokens is the hand-written half of the evidence vocabulary; the
// rest is derived from the closed journal vocabularies above, so the set cannot
// grow silently.
var BaseEvidenceTokens = []string{
	"no_anomaly",
	"count_drop_total", "count_drop_reality", "count_drop_hysteria2",
	"count_drop_other", "all_devices_quiet",
	"journal_burst_reality", "journal_burst_hysteria2",
	"journal_burst_other_generic", "journal_burst_destination",
	"journal_burst_unattributed",
	"probe_failed_dns", "probe_failed_https", "probe_failed_udp",
	"probe_failed_egress", "probe_source_unavailable",
	"probe_generic_tcp_healthy", "egress_ip_changed",
	"api_stale", "collector_stale", "sample_coverage_gap",
	"history_degraded", "journal_continuity_gap", "journal_rejected_batch",
}

// BaseUnknownTokens is the hand-written half of the unknown vocabulary.
var BaseUnknownTokens = []string{
	"no_corroboration", "count_drop_only", "attribution_ambiguous",
	"baseline_evidence_absent", "transport_negatives_unproven",
	"contemporaneous_negatives_unproven", "probe_evidence_absent",
	"probe_evidence_unusable", "probe_endpoint_confounded",
	"multiple_anomaly_clusters",
	"journal_evidence_absent", "journal_evidence_incomplete",
	"no_target_specific_proof",
	"multiple_destinations", "process_and_network_evidence_conflict",
	"device_states_are_change_only",
	"unattributed_evidence_present",
	"evidence_shape_rejected", "evidence_outside_window",
	"root_cause_not_established",
}

// EvidenceTokens is the closed evidence vocabulary as the SORTED token list --
// which is also the positional bitset order. Bit i of a stored bitset is token i
// of this list, exactly the classifier's own rule, so an inserted token would
// silently re-point every stored bit; widening the vocabulary is a schema
// decision, not an edit.
func EvidenceTokens() []string {
	return append([]string(nil), evidenceTokenOrder...)
}

// UnknownTokens is the closed unknown vocabulary in positional bitset order.
func UnknownTokens() []string {
	return append([]string(nil), unknownTokenOrder...)
}

// evidenceTokenSet is the unduplicated evidence vocabulary.
func evidenceTokenOrderOf() []string {
	set := map[string]struct{}{}
	for _, token := range BaseEvidenceTokens {
		set[token] = struct{}{}
	}
	for _, class := range JournalClasses {
		set["journal_cls_"+class] = struct{}{}
	}
	for _, code := range JournalAuditCodes {
		set["journal_audit_"+code] = struct{}{}
	}
	order := make([]string, 0, len(set))
	for token := range set {
		order = append(order, token)
	}
	sort.Strings(order)
	return order
}

func unknownTokenOrderOf() []string {
	set := map[string]struct{}{}
	for _, token := range BaseUnknownTokens {
		set[token] = struct{}{}
	}
	for _, section := range EvidenceSections {
		set["evidence_rejected_"+section] = struct{}{}
	}
	order := make([]string, 0, len(set))
	for token := range set {
		order = append(order, token)
	}
	sort.Strings(order)
	return order
}

var (
	evidenceTokenOrder = evidenceTokenOrderOf()
	unknownTokenOrder  = unknownTokenOrderOf()
)

// -- operator-readable explanations (one per token; closed, judgment-level) ----

// EvidenceExplanations is the frozen one-sentence explanation per evidence token.
// The lane test requires it to cover the vocabulary exactly: a token without an
// explanation is a presentation defect, and evidence_texts DROPS it rather than
// paraphrasing.
var EvidenceExplanations = map[string]string{
	"no_anomaly": "Analysed buckets in this window showed no anomaly signal.",
	"count_drop_total": "The total active-connection count fell far below its own " +
		"baseline.",
	"count_drop_reality": "Reality active connections fell far below their " +
		"baseline.",
	"count_drop_hysteria2": "Hysteria2 active connections fell far below their " +
		"baseline.",
	"count_drop_other": "Other inbounds' active connections fell far below their " +
		"baseline.",
	"all_devices_quiet": "Every observed device/inbound pair went quiet in the " +
		"same buckets.",
	"journal_burst_reality": "Reality-classed sing-box error records spiked above " +
		"their baseline.",
	"journal_burst_hysteria2": "Hysteria2-classed sing-box error records spiked " +
		"above their baseline.",
	"journal_burst_other_generic": "Generic (non-protocol) sing-box error records " +
		"spiked above baseline.",
	"journal_burst_destination": "Destination-classed sing-box error records " +
		"spiked above their baseline.",
	"journal_burst_unattributed": "sing-box error records spiked, but their " +
		"closed classes cannot be attributed to one protocol family.",
	"probe_failed_dns":    "The server-side DNS probe failed.",
	"probe_failed_https":  "The server-side HTTPS probe failed.",
	"probe_failed_udp":    "The server-side UDP probe failed.",
	"probe_failed_egress": "The server-side public-egress probe failed.",
	"probe_source_unavailable": "A probe could not adjudicate its own answer, so " +
		"that plane proves nothing about the network.",
	"probe_generic_tcp_healthy": "A generic TCP/HTTPS probe succeeded against its " +
		"configured endpoint in these buckets; one successful probe does not " +
		"prove general Internet reachability.",
	"egress_ip_changed": "The server's public egress IP changed.",
	"api_stale": "The sing-box service API was reported stale by the " +
		"collector.",
	"collector_stale": "The collector marked its own snapshot stale.",
	"sample_coverage_gap": "Some buckets in this window hold too few samples to " +
		"judge.",
	"history_degraded": "The evidence store reported its own degradation during " +
		"this window.",
	"journal_continuity_gap": "The journal ingest recorded a sequence gap.",
	"journal_rejected_batch": "A journal batch was terminally rejected by the " +
		"ingest contract.",
	"journal_cls_dns": "sing-box error records of the DNS class were present.",
	"journal_cls_dial_timeout": "sing-box dial-timeout error records were " +
		"present.",
	"journal_cls_reset": "sing-box connection-reset error records were present.",
	"journal_cls_net_unreachable": "sing-box network-unreachable error records " +
		"were present.",
	"journal_cls_tls_handshake": "sing-box TLS-handshake error records were " +
		"present.",
	"journal_cls_quic_error": "sing-box QUIC-class error records were present.",
	"journal_cls_eof_cancel": "sing-box EOF/cancellation error records were " +
		"present.",
	"journal_cls_other": "sing-box error records outside the named classes were " +
		"present.",
	"journal_audit_sequence_gap": "The journal ingest audit recorded a missing " +
		"sequence interval.",
	"journal_audit_exchange_bad_json": "The journal ingest rejected a reader " +
		"file (invalid JSON).",
	"journal_audit_exchange_bad_name": "The journal ingest rejected a reader " +
		"file (invalid file name).",
	"journal_audit_exchange_bad_shape": "The journal ingest rejected a reader " +
		"file (invalid shape).",
	"journal_audit_exchange_empty": "The journal ingest rejected an empty reader " +
		"file.",
	"journal_audit_exchange_event_invalid": "The journal ingest rejected a reader " +
		"file (an event failed validation).",
	"journal_audit_exchange_header_invalid": "The journal ingest rejected a " +
		"reader file (invalid header).",
	"journal_audit_exchange_header_position": "The journal ingest rejected a " +
		"reader file (misplaced header).",
	"journal_audit_exchange_no_header": "The journal ingest rejected a reader " +
		"file (no header).",
	"journal_audit_exchange_not_regular": "The journal ingest refused a " +
		"non-regular reader file.",
	"journal_audit_exchange_seq_mismatch": "The journal ingest rejected a reader " +
		"file (sequence mismatch).",
	"journal_audit_exchange_too_large": "The journal ingest rejected an " +
		"oversized reader file.",
	"journal_audit_exchange_unreadable": "The journal ingest could not read a " +
		"reader file.",
}

// UnknownExplanations is the frozen one-sentence explanation per unknown token.
var UnknownExplanations = map[string]string{
	"no_corroboration": "No independent evidence family corroborated the " +
		"anomaly.",
	"count_drop_only": "The only signal was a connection-count drop, which " +
		"alone cannot name a fault domain.",
	"attribution_ambiguous": "The evidence points in more than one direction; " +
		"no single attribution is supported.",
	"baseline_evidence_absent": "There is not enough baseline evidence to judge " +
		"the anomaly against.",
	"transport_negatives_unproven": "The evidence cannot prove transport-level " +
		"causes were absent.",
	"contemporaneous_negatives_unproven": "Negative checks were not proven in " +
		"the same buckets as the anomaly.",
	"probe_evidence_absent": "No probe evidence covers this window.",
	"probe_evidence_unusable": "Probe evidence exists but cannot adjudicate this " +
		"window.",
	"probe_endpoint_confounded": "The probes share external endpoints, so one " +
		"endpoint outage can look like a VPS outbound failure.",
	"multiple_anomaly_clusters": "The window holds more than one separated " +
		"anomaly episode; no single verdict can describe both.",
	"journal_evidence_absent": "No journal evidence covers this window.",
	"journal_evidence_incomplete": "Journal evidence covers this window only " +
		"partially.",
	"no_target_specific_proof": "No evidence can single out one specific " +
		"destination.",
	"multiple_destinations": "Errors span several destination classes, so no " +
		"single destination fits.",
	"process_and_network_evidence_conflict": "Process and network evidence " +
		"disagree; neither attribution is supported.",
	"device_states_are_change_only": "Device rows in this window are ordinary " +
		"change records, not failure proof.",
	"unattributed_evidence_present": "Evidence is present that no closed rule " +
		"can attribute.",
	"evidence_shape_rejected": "The evidence bundle was malformed and was " +
		"refused.",
	"evidence_outside_window": "Evidence outside the analysed window was " +
		"refused.",
	"root_cause_not_established": "The evidence says where it hurt, not why; the " +
		"root cause is not established.",
	"evidence_rejected_samples": "The samples section of the evidence was " +
		"refused.",
	"evidence_rejected_device_states": "The device-states section of the " +
		"evidence was refused.",
	"evidence_rejected_probe_rows": "The probe-rows section of the evidence was " +
		"refused.",
	"evidence_rejected_journal_events": "The journal-events section of the " +
		"evidence was refused.",
	"evidence_rejected_audit": "The ingest-audit section of the evidence was " +
		"refused.",
	"evidence_rejected_window": "The evidence window itself was unusable.",
	"evidence_rejected_health": "The evidence health section was refused.",
	"evidence_rejected_reader": "The evidence reader-freshness section was " +
		"refused.",
}
