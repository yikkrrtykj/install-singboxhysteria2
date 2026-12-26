// Package incident ports the deterministic incident classifier
// (monitor-v2/web/incident_classifier.py, issue #33 PR-4A/PR-4B).
//
// A pure function over ALREADY-SANITIZED, ALREADY-BOUNDED evidence: one closed
// evidence bundle in, one frozen verdict out, every string a token from a reviewed
// closed vocabulary. The port keeps the oracle's four properties, because each of
// them is a refusal to do something tempting:
//
//   - Pure. No clock, no state, no I/O. The same bundle always yields the same
//     verdict, so the differential corpus can compare it byte for byte.
//   - Vocabulary only, both directions. A raw log line, an address, a device name
//     or a credential cannot enter even from a buggy caller, and cannot leave: the
//     verdict holds tokens and numbers, nothing else.
//   - It says WHERE the evidence points, never WHY. There is no root-cause field
//     and no free-text field, so "the ISP is throttling" is not a verdict this
//     package can produce even by accident. Every incident carries
//     root_cause_not_established for exactly that reason.
//   - Fail closed. A malformed, out-of-window or unprovable bundle degrades to
//     indeterminate/insufficient_evidence with the reason named. An attribution is
//     refused unless the negatives it relies on are positively proven IN THE SAME
//     BUCKETS as the anomaly.
//
// Nothing here is wired into a route or a scheduler in G2-A.
package incident

// ClassifierVersion is the closed schema version the verdict carries.
const ClassifierVersion = 1

// Bounds. A call covers at most MAX_BUCKETS aligned 60 s buckets, each section at
// most MAX_RECORDS_PER_SECTION rows.
const (
	BucketSeconds          = 60.0
	MaxBuckets             = 60
	MaxRecordsPerSection   = 2000
	MinBaselineBuckets     = 3
	MinSamplesPerBucket    = 6
	ClusterAdjacencyBucket = 1
)

// Detection thresholds: reviewed constants, never runtime knobs. They are named
// here so a reader can see the whole policy in one screen.
const (
	CountDropRatio         = 0.5
	CountDropMinBaseline   = 5.0
	CountDropMinAbsolute   = 3.0
	APIStaleBucketFraction = 0.5
	AllDevicesQuietMin     = 2
	JournalBurstMinCount   = 5
	JournalBurstMultiplier = 3.0
	ProbeFailMinBuckets    = 2
	ProbeHealthMinBuckets  = 2
)

// Categories: the closed attribution vocabulary.
const (
	CategoryVPSProcess    = "vps_process_or_api"
	CategoryVPSOutbound   = "vps_outbound"
	CategoryRealityTCP    = "reality_tcp_path"
	CategoryHy2UDP        = "hysteria2_udp_path"
	CategoryCommonInbound = "common_inbound_client_office"
	CategoryDestination   = "destination_specific"
	CategoryInsufficient  = "insufficient_evidence"
	CategoryNone          = "NONE"
)

// Categories is the vocabulary in spec order.
var Categories = []string{
	CategoryVPSProcess, CategoryVPSOutbound, CategoryRealityTCP,
	CategoryHy2UDP, CategoryCommonInbound, CategoryDestination,
	CategoryInsufficient,
}

// EmittableCategories is Categories minus destination_specific.
//
// destination_specific is named and never emitted: schema v3 projects a
// destination as (dcls, port) -- a class and a port, not an identity -- so
// nothing in the accepted evidence can single out one target. Keeping the word in
// the vocabulary states the gap instead of forgetting it, and seal() refuses it
// structurally so a later edit cannot leak it out by accident.
var EmittableCategories = func() map[string]struct{} {
	out := map[string]struct{}{}
	for _, name := range Categories {
		if name == CategoryDestination {
			continue
		}
		out[name] = struct{}{}
	}
	return out
}()

// WindowCategories is the closed set of categories a PERSISTED window may carry.
//
// It is the schema's CHECK constraint on incident_windows.category, written out in
// the schema's own (alphabetical) order so the correspondence can be checked line
// by line, rather than derived from EmittableCategories.
//
// The two sets coincide today, but for two independent reasons: destination_specific
// is unemittable because no accepted evidence can single out a target, and it is
// unstorable because the column has no slot for it. Deriving one from the other
// would make it impossible to tell those two arguments apart on the day they
// diverge -- and the writer's job is to refuse what the database would refuse, not
// to restate the classifier's own reasoning.
var WindowCategories = []string{
	CategoryCommonInbound, CategoryHy2UDP, CategoryInsufficient,
	CategoryRealityTCP, CategoryVPSOutbound, CategoryVPSProcess,
}

// IsWindowCategory reports whether name may be written to incident_windows.category.
//
// The empty string, "NONE" and destination_specific are all refused: the first two
// are not verdicts that a window can hold, and the third cannot be emitted at all.
func IsWindowCategory(name string) bool {
	for _, candidate := range WindowCategories {
		if candidate == name {
			return true
		}
	}
	return false
}

// Statuses.
const (
	StatusIncident      = "incident"
	StatusNoIncident    = "no_incident"
	StatusIndeterminate = "indeterminate"
)

// Statuses is the vocabulary.
var Statuses = map[string]struct{}{
	StatusIncident: {}, StatusNoIncident: {}, StatusIndeterminate: {},
}

// Journal vocabularies, mirrored from the schema-v3 CHECK constraints.
var (
	JournalClasses = []string{
		"dns", "dial_timeout", "reset", "net_unreachable", "tls_handshake",
		"quic_error", "eof_cancel", "other",
	}
	JournalProtos = []string{"Reality", "Hysteria2", "OTHER"}
	JournalDcls   = []string{
		"NONE", "https443", "http80", "quic", "dns53", "dot853", "smtpish",
		"other",
	}
	JournalAuditKinds = []string{"gap", "rejected"}
	JournalAuditCodes = []string{
		"sequence_gap", "exchange_bad_json", "exchange_bad_name",
		"exchange_bad_shape", "exchange_empty", "exchange_event_invalid",
		"exchange_header_invalid", "exchange_header_position",
		"exchange_no_header", "exchange_not_regular", "exchange_seq_mismatch",
		"exchange_too_large", "exchange_unreadable",
	}
)

// Probe vocabularies, mirrored from the probe plane.
var (
	ProbeStatuses   = []string{"ok", "failed"}
	ProbeErrorCodes = []string{
		"NONE", "timeout", "dns_failed", "connect_failed", "tls_failed",
		"bad_response", "protocol_failed", "parse_failed", "unavailable",
	}
	// ProbeNetworkCodes is the subset of failures that prove the engine REACHED
	// the network and was refused. Everything else -- tls_failed,
	// protocol_failed, bad_response, parse_failed, unavailable -- is the probe
	// being unable to adjudicate, so reading one as an outage would turn "I
	// could not decide" into "the VPS is broken".
	ProbeNetworkCodes = []string{"timeout", "dns_failed", "connect_failed"}
	ProbeSourceCodes  = []string{
		"bad_response", "parse_failed", "unavailable", "protocol_failed",
		"tls_failed",
	}
	ProbeChangeValues = []string{"unchanged", "changed", "unknown"}
	ProbeSlots        = []string{"dns", "https", "udp", "egress"}
	// GenericProbeSlots say "the VPS can reach the internet over TCP at all".
	// They are NOT three independent witnesses: dns and https both aim at the
	// Cloudflare leaf and egress at ipify, which is why a lone probe failure
	// cannot name vps_outbound (see attribute).
	GenericProbeSlots = []string{"dns", "https", "egress"}
)

// History and reader vocabularies, mirrored from the store and the projection.
var (
	HistoryErrorCodes = []string{
		"history_dir_unsafe", "history_db_unsafe", "history_open_failed",
		"history_schema_unsupported", "history_write_failed",
		"history_retention_failed", "history_read_failed",
		"history_ingest_apply_failed", "history_probe_persist_failed",
		"history_probe_result_rejected",
		"history_journal_exchange_unreadable",
		"history_incident_persist_failed",
	}
	ReaderStatuses = []string{
		"disabled", "absent", "unreadable", "invalid", "stale", "fresh",
	}
	APIStatuses   = []string{"CONNECTED", "STALE"}
	DeviceReasons = []string{"change", "heartbeat"}
)

// GenericTCPDcls are the destination classes that mean "plain web over TCP":
// errors on those destinations are generic TCP evidence, not one target's
// signature.
var GenericTCPDcls = []string{"https443", "http80"}

// BaseEvidenceTokens is the hand-written half of the evidence vocabulary. The rest
// is derived from the closed vocabularies above, so the set cannot grow silently.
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
	// The standing unknown of every incident: the evidence says WHERE it hurts,
	// never WHY.
	"root_cause_not_established",
}

// CorroboratingFamilies: which anomaly families may corroborate one another. The
// connection counts and the device rows BOTH come from the sing-box API view, so
// they are one family and can never corroborate each other.
var CorroboratingFamilies = map[string]struct{}{
	"journal": {}, "probe": {}, "process": {},
}

// Sections of an evidence bundle.
var (
	ListSections = []string{
		"samples", "device_states", "probe_rows", "journal_events", "audit",
	}
	DictSections   = []string{"window", "health", "reader"}
	EvidenceSectns = append(append([]string{}, ListSections...), DictSections...)
)

// Row columns: the REAL persisted columns. A row may carry a subset of these but
// never a key outside them.
var (
	SampleRowColumns = []string{
		"epoch", "iso_utc", "run_id",
		"monitor_uptime_seconds", "snapshot_version", "snapshot_generated_at",
		"last_success_at", "collector_stale", "api_status",
		"total_active_connections", "reality_active_connections",
		"hysteria2_active_connections", "other_active_connections",
		"uplink_rate", "downlink_rate",
		"skipped_events", "duplicate_events", "identity_conflicts",
		"abandoned_on_reset",
	}
	DeviceRowColumns = []string{
		"epoch", "iso_utc", "run_id", "device", "inbound",
		"active_connections", "device_status",
		"uplink_rate", "downlink_rate", "uplink_total", "downlink_total",
		"reason",
	}
	ProbeRowColumns = []string{
		"epoch", "iso_utc", "run_id", "cycle_id", "result_version",
		"dns_status", "dns_latency_ms", "dns_error_code",
		"https_status", "https_latency_ms", "https_error_code",
		"udp_status", "udp_latency_ms", "udp_error_code",
		"egress_status", "egress_latency_ms", "egress_error_code", "egress_ip",
		"egress_change",
	}
	JournalEventRowColumns = []string{
		"seq", "ts", "cls", "proto", "port", "dcls", "fp", "n",
	}
	AuditRowColumns = []string{"epoch", "kind", "seq", "code"}
)

// The subset actually CONSUMED. Latency, the egress IP and the message fingerprint
// carry no classification meaning, so they are never read. The two naming columns
// ARE read, and only as opaque counting keys: device because quiet is a statement
// about machines, inbound because device_protocol_states is keyed
// (device, inbound, epoch) and a device total without it would merge two inbounds
// into one answer. Neither can be emitted: the verdict has no slot for a string
// that is not a vocabulary token.
var (
	SampleFields = []string{
		"epoch", "collector_stale", "api_status",
		"total_active_connections", "reality_active_connections",
		"hysteria2_active_connections", "other_active_connections",
	}
	SampleCountFields = []string{
		"total_active_connections", "reality_active_connections",
		"hysteria2_active_connections", "other_active_connections",
	}
	DeviceFields = []string{
		"epoch", "device", "inbound", "active_connections", "reason",
	}
	ProbeFields = []string{
		"epoch", "dns_status", "dns_error_code", "https_status",
		"https_error_code", "udp_status", "udp_error_code",
		"egress_status", "egress_error_code", "egress_change",
	}
	JournalFields = []string{"ts", "cls", "proto", "port", "dcls", "n"}
	AuditFields   = []string{"epoch", "kind", "code"}
	HealthFields  = []string{"enabled", "degraded", "last_error_code"}
	ReaderFields  = []string{"status"}
	WindowFields  = []string{"start_epoch", "end_epoch"}
)
