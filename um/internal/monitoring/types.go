// Package monitoring implements the UM-D read-only monitoring query surface.
//
// It is a thin, bounded aggregation layer over the existing store and the frozen
// rev-5/rev-6/rev-7 contracts. It never writes, never creates a second source of
// truth, never returns raw signed report bodies or private payloads to the
// browser, and never fabricates data: fields the contract does not collect are
// reported as unavailable/null, never as zero.
//
// Lowest-bound semantics for the rev-7 traffic observations are owned by the
// existing traffic query API and the UM-D consumption contract; this package
// only reports availability/freshness/coverage counts over those rows.
package monitoring

import (
	"errors"
)

// Sentinel errors mapped by the Web boundary onto the frozen closed error
// vocabulary. They never carry event ids or payload content.
var (
	// ErrEventForbidden is an authenticated principal asking for an event outside
	// its resolved scope. The HTTP layer answers 403 (never an existence oracle).
	ErrEventForbidden = errors.New("monitoring: event scope does not permit this read")
	// ErrEventUnknown is an event that does not exist or is not readable in scope;
	// the HTTP layer answers 404.
	ErrEventUnknown = errors.New("monitoring: event not found")
	// ErrNodeUnknown is a node id that is not part of the requested event.
	ErrNodeUnknown = errors.New("monitoring: node not found")
	// ErrInvalidArgument is a malformed or out-of-bound query.
	ErrInvalidArgument = errors.New("monitoring: invalid argument")
	// ErrUnavailable is a storage/aggregation failure.
	ErrUnavailable = errors.New("monitoring: monitoring data unavailable")
)

// Query bounds shared with the Web boundary. They are the single source of
// truth for handler validation and for the service's own defensive clamps.
const (
	// MaxNodePage is the largest node page a monitoring list may return.
	MaxNodePage = 500
	// DefaultNodePage is the default node page size.
	DefaultNodePage = 150
	// MaxTimelineLimit is the largest timeline page.
	MaxTimelineLimit = 500
	// DefaultTimelineLimit is the default timeline page size.
	DefaultTimelineLimit = 100
	// MaxRangeSeconds is the largest monitoring range (30 days, matching the
	// frozen active retention window).
	MaxRangeSeconds = int64(30 * 24 * 60 * 60)
	// DefaultRangeSeconds is the default window when the caller omits one.
	DefaultRangeSeconds = int64(6 * 60 * 60)
	// MaxChartPoints is the hard chart point bound for one history series.
	MaxChartPoints = 600
	// GapDerivationMaxRange is the largest range for which observation-gap
	// markers are derived (bucket-resolution derivation only).
	GapDerivationMaxRange = int64(7 * 24 * 60 * 60)
)

// EventRef is the display projection of one event catalog row.
type EventRef struct {
	EventID      string `json:"event_id"`
	DisplayName  string `json:"display_name"`
	State        string `json:"state"`
	CreatedAt    int64  `json:"created_at"`
	ArchivedAt   *int64 `json:"archived_at,omitempty"`
	PurgeAfter   *int64 `json:"purge_after,omitempty"`
	DataPurgedAt *int64 `json:"data_purged_at,omitempty"`
}

// TimeWindow is an inclusive observed_at/collected_at epoch-second window.
type TimeWindow struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// AvailabilityView mirrors the frozen rev-5 per-source availability object.
type AvailabilityView struct {
	System    string `json:"system"`
	Services  string `json:"services"`
	Protocols string `json:"protocols"`
	Traffic   string `json:"traffic"`
	Clients   string `json:"clients"`
}

// SystemView is the frozen rev-5 Linux system metric projection. Every field is
// nullable: a collector that cannot observe a value reports null, never zero.
type SystemView struct {
	CPUPct         *float64 `json:"cpu_pct"`
	Load1          *float64 `json:"load1"`
	MemTotalBytes  *int64   `json:"mem_total_bytes"`
	MemUsedBytes   *int64   `json:"mem_used_bytes"`
	DiskTotalBytes *int64   `json:"disk_total_bytes"`
	DiskUsedBytes  *int64   `json:"disk_used_bytes"`
	NetRxBytes     *int64   `json:"net_rx_bytes"`
	NetTxBytes     *int64   `json:"net_tx_bytes"`
}

// ServiceView is one frozen rev-5 service entry.
type ServiceView struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// ProtocolView is one frozen rev-5 protocol observation entry.
type ProtocolView struct {
	Kind       string `json:"kind"`
	InboundTag string `json:"inbound_tag"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	ObservedAt int64  `json:"observed_at"`
}

// ClientSummaryView is one frozen summary client entry (device ref is the
// contract's hashed reference, never a raw identity).
type ClientSummaryView struct {
	DeviceRef     string `json:"device_ref"`
	Active        int64  `json:"active"`
	UplinkBytes   int64  `json:"uplink_bytes"`
	DownlinkBytes int64  `json:"downlink_bytes"`
	LastSeen      int64  `json:"last_seen"`
}

// ClientsView is the frozen rev-5 client telemetry projection.
type ClientsView struct {
	Active    *int64              `json:"active"`
	Tracked   *int64              `json:"tracked"`
	Summaries []ClientSummaryView `json:"summaries"`
}

// TerminalSelectionView is the Windows terminal selected-route observation.
type TerminalSelectionView struct {
	Availability string  `json:"availability"`
	SampledAt    int64   `json:"sampled_at"`
	Route        *string `json:"route"`
	ReasonCode   *string `json:"reason_code"`
}

// TerminalActiveView is the Windows terminal active-connection observation with
// the six frozen route tokens. Selected route is never the same claim as the
// active path; the UI must show both separately.
type TerminalActiveView struct {
	Availability string            `json:"availability"`
	SampledAt    int64             `json:"sampled_at"`
	Total        *int64            `json:"total"`
	ByRoute      map[string]*int64 `json:"by_route"`
}

// TerminalView is the frozen Windows terminal object.
type TerminalView struct {
	Selection         TerminalSelectionView `json:"selection"`
	ActiveConnections TerminalActiveView    `json:"active_connections"`
}

// SnapshotView is the strictly bounded display projection of one stored
// rev-5/rev-6/rev-7 base snapshot. The raw signed body is never returned.
type SnapshotView struct {
	ReportID     string           `json:"report_id"`
	CollectedAt  int64            `json:"collected_at"`
	AgentVersion string           `json:"agent_version"`
	AgentUptimeS int64            `json:"agent_uptime_s"`
	HostOS       string           `json:"host_os"`
	HostKernel   string           `json:"host_kernel"`
	HostArch     string           `json:"host_arch"`
	CounterEpoch string           `json:"counter_epoch"`
	Availability AvailabilityView `json:"availability"`
	System       *SystemView      `json:"system,omitempty"`
	Services     []ServiceView    `json:"services"`
	Protocols    []ProtocolView   `json:"protocols"`
	Clients      *ClientsView     `json:"clients,omitempty"`
	Terminal     *TerminalView    `json:"terminal,omitempty"`
	ContractRev  int              `json:"contract_revision"` // 0 = frozen rev-5 base body
	ParseErr     bool             `json:"unavailable"`       // stored body not decryptable/parseable
}

// NodeRow is one monitoring node list row. It carries only contract-projected
// and derived-state fields; it never exposes keys, tokens or raw report bodies.
type NodeRow struct {
	NodeID            string            `json:"node_id"`
	EventID           string            `json:"event_id"`
	NodeClass         string            `json:"node_class"`
	State             string            `json:"state"`
	DerivedStatus     string            `json:"derived_status"`
	DisplayAlias      string            `json:"display_alias,omitempty"`
	CreatedAt         int64             `json:"created_at"`
	LastSeenAt        *int64            `json:"last_seen_at"`
	RetiredAt         *int64            `json:"retired_at"`
	ConfigVersion     *int64            `json:"config_version"`
	CadenceSeconds    *int64            `json:"cadence_seconds"`
	LatestSnapshotAt  *int64            `json:"latest_snapshot_at"`
	LatestReportID    string            `json:"latest_report_id,omitempty"`
	SnapshotAgeS      *int64            `json:"snapshot_age_seconds"`
	AgentVersion      *string           `json:"agent_version"`
	Host              *HostView         `json:"host,omitempty"`
	Availability      *AvailabilityView `json:"availability,omitempty"`
	System            *SystemView       `json:"system,omitempty"`
	Services          *ServiceCounts    `json:"services,omitempty"`
	Protocols         *ProtocolCounts   `json:"protocols,omitempty"`
	Terminal          *TerminalView     `json:"terminal,omitempty"`
	ActiveConnections *int64            `json:"active_connections"`
}

// HostView is the frozen host identity projection.
type HostView struct {
	OS     string `json:"os"`
	Kernel string `json:"kernel"`
	Arch   string `json:"arch"`
}

// ServiceCounts aggregates the frozen service states for compact list display.
type ServiceCounts struct {
	Total    int64 `json:"total"`
	Active   int64 `json:"active"`
	Inactive int64 `json:"inactive"`
	Failed   int64 `json:"failed"`
	Unknown  int64 `json:"unknown"`
}

// ProtocolCounts aggregates per-node protocol observation states.
type ProtocolCounts struct {
	Total   int64 `json:"total"`
	Up      int64 `json:"up"`
	Down    int64 `json:"down"`
	Unknown int64 `json:"unknown"`
}

// StatusCounts is the derived node status distribution.
type StatusCounts struct {
	Online        int64 `json:"online"`
	Stale         int64 `json:"stale"`
	Offline       int64 `json:"offline"`
	NeverReported int64 `json:"never_reported"`
	Revoked       int64 `json:"revoked"`
	Unknown       int64 `json:"unknown"`
}

// NodeTotals is the class/state inventory of one event.
type NodeTotals struct {
	Total           int64        `json:"total"`
	LinuxVPS        int64        `json:"linux_vps"`
	WindowsTerminal int64        `json:"windows_terminal"`
	Revoked         int64        `json:"revoked"`
	Retired         int64        `json:"retired"`
	Derived         StatusCounts `json:"derived_status"`
}

// Freshness is the event-level freshness summary.
type Freshness struct {
	LatestReportAt     *int64 `json:"latest_report_at"`
	LatestSnapshotAt   *int64 `json:"latest_snapshot_at"`
	LatestObservedAt   *int64 `json:"latest_observed_at"`
	MedianSnapshotAgeS *int64 `json:"median_snapshot_age_seconds"`
}

// Coverage is the explicit "how much of the fleet reported" ratio. It is never
// a health score; nodes that did not report are excluded from the numerator.
type Coverage struct {
	TotalNodes       int64    `json:"total_nodes"`
	ReportedInWindow int64    `json:"reported_in_window"`
	CoveragePercent  *float64 `json:"coverage_percent"`
	WindowSeconds    int64    `json:"window_seconds"`
}

// SourceAvailability aggregates one frozen availability key across the fleet.
type SourceAvailability struct {
	Source      string `json:"source"`
	Nodes       int64  `json:"nodes"`
	OK          int64  `json:"ok"`
	Partial     int64  `json:"partial"`
	Unavailable int64  `json:"unavailable"`
	Unknown     int64  `json:"unknown"`
}

// ServiceAggregate is a fleet-wide aggregation of one observed service name.
type ServiceAggregate struct {
	Name     string `json:"name"`
	Active   int64  `json:"active"`
	Inactive int64  `json:"inactive"`
	Failed   int64  `json:"failed"`
	Unknown  int64  `json:"unknown"`
}

// ProtocolAggregate is a fleet-wide aggregation of one inbound/kind pair.
type ProtocolAggregate struct {
	Kind       string `json:"kind"`
	InboundTag string `json:"inbound_tag"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Unknown    int64  `json:"unknown"`
}

// TrafficSummary aggregates the normalized rev-7 observation state. It never
// derives a byte total from lower bounds: only availability/count metadata.
type TrafficSummary struct {
	NodesWithObservation int64  `json:"nodes_with_observation"`
	InboundsObserved     int64  `json:"inbounds_observed"`
	EpochsSeen           int64  `json:"epochs_seen"`
	LatestObservedAt     *int64 `json:"latest_observed_at"`
	Fresh                int64  `json:"fresh"`
	Stale                int64  `json:"stale"`
	Unavailable          int64  `json:"unavailable"`
}

// RouteCounts is the six-token Windows route distribution.
type RouteCounts struct {
	AReality int64 `json:"a_reality"`
	AHy2     int64 `json:"a_hy2"`
	BReality int64 `json:"b_reality"`
	BHy2     int64 `json:"b_hy2"`
	Direct   int64 `json:"direct"`
	Unknown  int64 `json:"unknown"`
}

// WindowsSummary is the event-level Windows terminal summary. Selected route
// and active connections are intentionally separate distributions.
type WindowsSummary struct {
	Nodes                  int64       `json:"nodes"`
	WithSelection          int64       `json:"with_selection"`
	SelectionUnavailable   int64       `json:"selection_unavailable"`
	NoSelection            int64       `json:"no_selection"`
	Selected               RouteCounts `json:"selected"`
	Active                 RouteCounts `json:"active"`
	ActiveTotal            *int64      `json:"active_total"`
	ActiveUnavailableNodes int64       `json:"active_unavailable_nodes"`
	RouteUnbound           int64       `json:"route_unbound"`
	Mismatch               int64       `json:"mismatch"`
	DirectNodes            int64       `json:"direct_nodes"`
	UnknownRouteNodes      int64       `json:"unknown_route_nodes"`
}

// Overview is the event overview payload.
type Overview struct {
	Event       EventRef `json:"event"`
	GeneratedAt int64    `json:"generated_at"`
	// AsOf is the observation instant used for snapshot-derived panels (window
	// end). Node status totals remain explicitly current-state values.
	AsOf int64 `json:"as_of"`
	// CoverageBasis is "current_window" or "as_of"; historical windows report
	// coverage/freshness at the requested instant, not current last-seen state.
	CoverageBasis string               `json:"coverage_basis"`
	Window        *TimeWindow          `json:"window,omitempty"`
	Nodes         NodeTotals           `json:"nodes"`
	Freshness     Freshness            `json:"freshness"`
	Coverage      Coverage             `json:"coverage"`
	Sources       []SourceAvailability `json:"sources"`
	Services      []ServiceAggregate   `json:"services"`
	Protocols     []ProtocolAggregate  `json:"protocols"`
	Traffic       TrafficSummary       `json:"traffic"`
	Windows       WindowsSummary       `json:"windows"`
	RecentEvents  []TimelineItem       `json:"recent_events"`
}

// NodeFilter is the closed node-list filter.
type NodeFilter struct {
	Class  string
	Status string
	Search string
	Limit  int
	Offset int
}

// NodeList is the bounded node list payload.
type NodeList struct {
	Nodes  []NodeRow  `json:"nodes"`
	Total  int64      `json:"total"`
	Limit  int        `json:"limit"`
	Offset int        `json:"offset"`
	Totals NodeTotals `json:"totals"`
}

// ConfigHistoryView is one effective-dated config row (display projection).
type ConfigHistoryView struct {
	ConfigVersion  int64            `json:"config_version"`
	EffectiveFrom  int64            `json:"effective_from"`
	CadenceSeconds int64            `json:"cadence_seconds"`
	Sources        map[string]bool  `json:"sources"`
	ExpectedTags   []InboundTagView `json:"expected_inbound_tags"`
}

// InboundTagView is one center-authorized inbound tag.
type InboundTagView struct {
	InboundTag string `json:"inbound_tag"`
	Kind       string `json:"kind"`
}

// NodeDetail is the node detail payload.
type NodeDetail struct {
	Node          NodeRow             `json:"node"`
	Snapshot      *SnapshotView       `json:"snapshot"`
	ConfigHistory []ConfigHistoryView `json:"config_history"`
	// AsOf is the requested historical instant (0 = current/latest snapshot).
	AsOf                  int64  `json:"as_of"`
	ObservationAt         *int64 `json:"observation_at"`
	ObservationAgeSeconds *int64 `json:"observation_age_seconds"`
	SnapshotIsHistorical  bool   `json:"snapshot_is_historical"`
	// ExistedAt is false when the requested historical instant predates node
	// registration or follows revocation; current state is never substituted.
	ExistedAt bool `json:"existed_at"`
}

// MetricPoint is one downsampled metrics sample. Rates are derived from
// cumulative NIC totals; ResetBefore marks a counter reset/gap so the chart must
// break the line instead of drawing a fabricated delta.
type MetricPoint struct {
	At                int64             `json:"at"`
	CPUPct            *float64          `json:"cpu_pct"`
	Load1             *float64          `json:"load1"`
	MemUsedBytes      *int64            `json:"mem_used_bytes"`
	DiskUsedBytes     *int64            `json:"disk_used_bytes"`
	ActiveConnections *int64            `json:"active_connections"`
	NetRxBytesTotal   *int64            `json:"net_rx_bytes_total"`
	NetTxBytesTotal   *int64            `json:"net_tx_bytes_total"`
	NetRxRateBps      *float64          `json:"net_rx_rate_bps"`
	NetTxRateBps      *float64          `json:"net_tx_rate_bps"`
	ResetBefore       bool              `json:"reset_before"`
	Availability      *AvailabilityView `json:"availability,omitempty"`
	// CounterEpoch is the host counter epoch that was in force for this sample,
	// derived from the snapshot stream (metrics reports do not carry it). It is
	// never mixed with the rev-7 traffic source epoch.
	CounterEpoch string `json:"counter_epoch,omitempty"`
}

// CounterEpochChange is one host counter-epoch transition derived from stored
// snapshots; the chart must break the line at these instants.
type CounterEpochChange struct {
	At    int64  `json:"at"`
	Epoch string `json:"epoch"`
}

// MetricsHistory is the bounded metrics chart payload.
type MetricsHistory struct {
	NodeID        string               `json:"node_id"`
	From          int64                `json:"from"`
	To            int64                `json:"to"`
	StepSeconds   int64                `json:"step_seconds"`
	Points        []MetricPoint        `json:"points"`
	Truncated     bool                 `json:"truncated"`
	CounterEpochs []CounterEpochChange `json:"counter_epoch_changes"`
}

// TimelineItem is one incident/timeline entry. `Derived` marks an entry that is
// computed from bounded samples (bucket-resolution gaps) instead of a recorded
// event; the UI must label it as derived. No causal claim is ever encoded.
type TimelineItem struct {
	ID        string         `json:"id"`
	At        int64          `json:"at"`
	Type      string         `json:"type"`
	Source    string         `json:"source"`
	Severity  string         `json:"severity"`
	Derived   bool           `json:"derived"`
	NodeID    string         `json:"node_id,omitempty"`
	NodeClass string         `json:"node_class,omitempty"`
	Title     string         `json:"title"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// Timeline is the bounded event timeline payload.
type Timeline struct {
	Items     []TimelineItem `json:"items"`
	Total     int            `json:"total"`
	Limit     int            `json:"limit"`
	Truncated bool           `json:"truncated"`
	From      int64          `json:"from"`
	To        int64          `json:"to"`
}

// WindowsNode is one Windows wall tile/table row.
type WindowsNode struct {
	NodeID            string                 `json:"node_id"`
	DisplayAlias      string                 `json:"display_alias,omitempty"`
	DerivedStatus     string                 `json:"derived_status"`
	LastSeenAt        *int64                 `json:"last_seen_at"`
	LatestSnapshotAt  *int64                 `json:"latest_snapshot_at"`
	AgentVersion      *string                `json:"agent_version"`
	Selection         *TerminalSelectionView `json:"selection,omitempty"`
	Active            *TerminalActiveView    `json:"active_connections,omitempty"`
	Mismatch          bool                   `json:"selected_active_mismatch"`
	Direct            bool                   `json:"direct"`
	UnknownRoute      bool                   `json:"unknown_route"`
	RouteUnbound      bool                   `json:"route_unbound"`
	SourceUnavailable bool                   `json:"source_unavailable"`
	// Historical observation metadata: ObservationAt is the stored snapshot's
	// collected_at used for this row, ExistedAt is false when the requested
	// instant predates node registration/revocation, and StaleObservation marks
	// an observation older than the node's cadence window at the query instant.
	ObservationAt         *int64 `json:"observation_at"`
	ObservationAgeSeconds *int64 `json:"observation_age_seconds"`
	StaleObservation      bool   `json:"stale_observation"`
	ExistedAt             bool   `json:"existed_at"`
}

// WindowsWall is the Windows monitoring wall payload.
type WindowsWall struct {
	Nodes   []WindowsNode  `json:"nodes"`
	Total   int64          `json:"total"`
	Limit   int            `json:"limit"`
	Offset  int            `json:"offset"`
	Summary WindowsSummary `json:"summary"`
	// AsOf is the historical observation instant (0 = current/latest state).
	AsOf int64 `json:"as_of"`
}

// TopologyWindowsNode is one Windows terminal in the logical A/B view.
type TopologyWindowsNode struct {
	NodeID         string            `json:"node_id"`
	DisplayAlias   string            `json:"display_alias,omitempty"`
	DerivedStatus  string            `json:"derived_status"`
	SelectedRoute  *string           `json:"selected_route"`
	SelectionState string            `json:"selection_state"`
	ActiveByRoute  RouteCounts       `json:"active_by_route"`
	ActiveTotal    *int64            `json:"active_total"`
	MappingVersion int               `json:"mapping_version"`
	ResolvedRoutes map[string]string `json:"resolved_routes"`
	UnmappedTokens []string          `json:"unmapped_tokens"`
	Mismatch       bool              `json:"selected_active_mismatch"`
	RouteUnbound   bool              `json:"route_unbound"`
	// Claim-specific observation times and mapping versions: selection and active
	// connections may be sampled at different instants, so each claim is resolved
	// against the route mapping effective at its own sampled_at.
	ObservationAt           *int64 `json:"observation_at"`
	ObservationAgeSeconds   *int64 `json:"observation_age_seconds"`
	StaleObservation        bool   `json:"stale_observation"`
	ExistedAt               bool   `json:"existed_at"`
	SelectionSampledAt      *int64 `json:"selection_sampled_at"`
	ActiveSampledAt         *int64 `json:"active_connections_sampled_at"`
	SelectionMappingVersion int64  `json:"selection_mapping_version"`
	ActiveMappingVersion    int64  `json:"active_connections_mapping_version"`
}

// TopologyLinuxNode is one Linux VPS node in the logical A/B view.
type TopologyLinuxNode struct {
	NodeID        string   `json:"node_id"`
	DisplayAlias  string   `json:"display_alias,omitempty"`
	DerivedStatus string   `json:"derived_status"`
	Roles         []string `json:"roles"`
	ReferencedBy  int64    `json:"referenced_by"`
}

// TopologyEdge is one Windows route token to Linux node logical binding.
type TopologyEdge struct {
	WindowsNodeID string `json:"windows_node_id"`
	RouteToken    string `json:"route_token"`
	LinuxNodeID   string `json:"linux_node_id"`
}

// TopologySummary is the aggregate mapping coverage.
type TopologySummary struct {
	WindowsNodes int64 `json:"windows_nodes"`
	LinuxNodes   int64 `json:"linux_nodes"`
	Mapped       int64 `json:"mapped"`
	Unmapped     int64 `json:"unmapped"`
	RouteUnbound int64 `json:"route_unbound"`
	Mismatch     int64 `json:"mismatch"`
}

// Topology is the logical A/B association view. It is explicitly NOT a physical
// network path: it only projects the operator route-mapping versions and the
// terminal observations.
type Topology struct {
	At      int64                 `json:"at"`
	Windows []TopologyWindowsNode `json:"windows"`
	Linux   []TopologyLinuxNode   `json:"linux"`
	Edges   []TopologyEdge        `json:"edges"`
	Summary TopologySummary       `json:"summary"`
}
