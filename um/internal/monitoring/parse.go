package monitoring

// Strict, bounded parsers for the frozen rev-5/rev-6/rev-7 snapshot and metrics
// bodies. Parsing happens server-side; the browser only ever receives the small
// typed projections in types.go. Unknown members are tolerated here because the
// stored bodies are already frozen-contract validated at ingest; this parser
// only extracts the display fields it needs and never re-serializes the body.

import (
	"encoding/json"
	"math"
	"sort"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// snapshotDoc is the minimal display projection of a stored base snapshot. It
// intentionally ignores traffic_observation and any future additive member.
type snapshotDoc struct {
	V            *int   `json:"v"`
	Type         string `json:"type"`
	ReportID     string `json:"report_id"`
	CollectedAt  int64  `json:"collected_at"`
	ContractRev  *int   `json:"contract_revision"`
	CounterEpoch string `json:"counter_epoch"`
	Agent        struct {
		Version string `json:"version"`
		UptimeS int64  `json:"uptime_s"`
	} `json:"agent"`
	Host struct {
		OS     string `json:"os"`
		Kernel string `json:"kernel"`
		Arch   string `json:"arch"`
	} `json:"host"`
	Availability map[string]string `json:"availability"`
	System       struct {
		CPUPct         *float64 `json:"cpu_pct"`
		Load1          *float64 `json:"load1"`
		MemTotalBytes  *int64   `json:"mem_total_bytes"`
		MemUsedBytes   *int64   `json:"mem_used_bytes"`
		DiskTotalBytes *int64   `json:"disk_total_bytes"`
		DiskUsedBytes  *int64   `json:"disk_used_bytes"`
		NetRxBytes     *int64   `json:"net_rx_bytes"`
		NetTxBytes     *int64   `json:"net_tx_bytes"`
	} `json:"system"`
	Services []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	} `json:"services"`
	Protocols []struct {
		Kind       string `json:"kind"`
		InboundTag string `json:"inbound_tag"`
		State      string `json:"state"`
		Reason     string `json:"reason"`
		ObservedAt int64  `json:"observed_at"`
	} `json:"protocols"`
	Clients *struct {
		Active    *int64 `json:"active"`
		Tracked   *int64 `json:"tracked"`
		Summaries []struct {
			DeviceRef     string `json:"device_ref"`
			Active        int64  `json:"active"`
			UplinkBytes   int64  `json:"uplink_bytes"`
			DownlinkBytes int64  `json:"downlink_bytes"`
			LastSeen      int64  `json:"last_seen"`
		} `json:"summaries"`
	} `json:"clients"`
	Terminal *struct {
		Selection struct {
			Availability string  `json:"availability"`
			SampledAt    int64   `json:"sampled_at"`
			Route        *string `json:"route"`
			ReasonCode   *string `json:"reason_code"`
		} `json:"selection"`
		ActiveConnections struct {
			Availability string            `json:"availability"`
			SampledAt    int64             `json:"sampled_at"`
			Total        *int64            `json:"total"`
			ByRoute      map[string]*int64 `json:"by_route"`
		} `json:"active_connections"`
	} `json:"terminal"`
}

// parseSnapshotBody converts one stored base snapshot body into the bounded
// display projection. A body that is unreadable, non-JSON or not a snapshot is
// reported as unavailable (ParseErr=true) instead of being guessed at.
func parseSnapshotBody(body []byte) *SnapshotView {
	if len(body) == 0 || len(body) > store.MonitoringMaxSnapshotBytes {
		return &SnapshotView{ParseErr: true, Services: []ServiceView{}, Protocols: []ProtocolView{}}
	}
	var doc snapshotDoc
	if err := json.Unmarshal(body, &doc); err != nil || doc.Type != "snapshot" || doc.V == nil || *doc.V != 1 {
		return &SnapshotView{ParseErr: true, Services: []ServiceView{}, Protocols: []ProtocolView{}}
	}
	view := &SnapshotView{
		ReportID:     doc.ReportID,
		CollectedAt:  doc.CollectedAt,
		AgentVersion: doc.Agent.Version,
		AgentUptimeS: doc.Agent.UptimeS,
		HostOS:       doc.Host.OS,
		HostKernel:   doc.Host.Kernel,
		HostArch:     doc.Host.Arch,
		CounterEpoch: doc.CounterEpoch,
		Availability: availabilityView(doc.Availability),
		Services:     make([]ServiceView, 0, len(doc.Services)),
		Protocols:    make([]ProtocolView, 0, len(doc.Protocols)),
	}
	if doc.ContractRev != nil {
		view.ContractRev = *doc.ContractRev
	}
	view.System = systemView(&doc)
	for _, s := range doc.Services {
		view.Services = append(view.Services, ServiceView{Name: s.Name, State: s.State})
	}
	for _, p := range doc.Protocols {
		view.Protocols = append(view.Protocols, ProtocolView{
			Kind: p.Kind, InboundTag: p.InboundTag, State: p.State, Reason: p.Reason, ObservedAt: p.ObservedAt,
		})
	}
	if doc.Clients != nil {
		clients := &ClientsView{Active: doc.Clients.Active, Tracked: doc.Clients.Tracked,
			Summaries: make([]ClientSummaryView, 0, len(doc.Clients.Summaries))}
		for _, s := range doc.Clients.Summaries {
			clients.Summaries = append(clients.Summaries, ClientSummaryView{
				DeviceRef: s.DeviceRef, Active: s.Active, UplinkBytes: s.UplinkBytes,
				DownlinkBytes: s.DownlinkBytes, LastSeen: s.LastSeen,
			})
		}
		view.Clients = clients
	}
	if doc.Terminal != nil {
		terminal := &TerminalView{
			Selection: TerminalSelectionView{
				Availability: doc.Terminal.Selection.Availability,
				SampledAt:    doc.Terminal.Selection.SampledAt,
				Route:        doc.Terminal.Selection.Route,
				ReasonCode:   doc.Terminal.Selection.ReasonCode,
			},
			ActiveConnections: TerminalActiveView{
				Availability: doc.Terminal.ActiveConnections.Availability,
				SampledAt:    doc.Terminal.ActiveConnections.SampledAt,
				Total:        doc.Terminal.ActiveConnections.Total,
				ByRoute:      routeCountPointers(doc.Terminal.ActiveConnections.ByRoute),
			},
		}
		view.Terminal = terminal
	}
	return view
}

func availabilityView(values map[string]string) AvailabilityView {
	get := func(key string) string {
		if v, ok := values[key]; ok && v != "" {
			return v
		}
		return "unknown"
	}
	return AvailabilityView{
		System: get("system"), Services: get("services"), Protocols: get("protocols"),
		Traffic: get("traffic"), Clients: get("clients"),
	}
}

func systemView(doc *snapshotDoc) *SystemView {
	s := doc.System
	if s.CPUPct == nil && s.Load1 == nil && s.MemTotalBytes == nil && s.MemUsedBytes == nil &&
		s.DiskTotalBytes == nil && s.DiskUsedBytes == nil && s.NetRxBytes == nil && s.NetTxBytes == nil {
		return nil
	}
	return &SystemView{
		CPUPct: s.CPUPct, Load1: s.Load1, MemTotalBytes: s.MemTotalBytes, MemUsedBytes: s.MemUsedBytes,
		DiskTotalBytes: s.DiskTotalBytes, DiskUsedBytes: s.DiskUsedBytes,
		NetRxBytes: s.NetRxBytes, NetTxBytes: s.NetTxBytes,
	}
}

// routeTokens is the frozen six-token Windows route vocabulary.
var routeTokens = []string{"a_reality", "a_hy2", "b_reality", "b_hy2", "direct", "unknown"}

func routeCountPointers(values map[string]*int64) map[string]*int64 {
	out := make(map[string]*int64, len(routeTokens))
	for _, token := range routeTokens {
		if values != nil {
			out[token] = values[token]
		} else {
			out[token] = nil
		}
	}
	return out
}

func routeCountsFromPointers(values map[string]*int64) RouteCounts {
	var counts RouteCounts
	if values == nil {
		return counts
	}
	add := func(v *int64) int64 {
		if v == nil || *v < 0 {
			return 0
		}
		return *v
	}
	counts.AReality = add(values["a_reality"])
	counts.AHy2 = add(values["a_hy2"])
	counts.BReality = add(values["b_reality"])
	counts.BHy2 = add(values["b_hy2"])
	counts.Direct = add(values["direct"])
	counts.Unknown = add(values["unknown"])
	return counts
}

// parseCounterEpoch extracts the frozen rev-5 host counter epoch from a stored
// snapshot body. Metrics reports do not carry it; the snapshot stream is the
// authoritative epoch marker for NIC counter differencing.
func parseCounterEpoch(body []byte) string {
	if len(body) == 0 || len(body) > store.MonitoringMaxSnapshotBytes {
		return ""
	}
	var doc struct {
		CounterEpoch string `json:"counter_epoch"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return ""
	}
	return doc.CounterEpoch
}

// metricsDoc is the minimal display projection of one stored metrics report.
type metricsDoc struct {
	CollectedAt  int64             `json:"collected_at"`
	Availability map[string]string `json:"availability"`
	Samples      []struct {
		At                int64    `json:"at"`
		CPUPct            *float64 `json:"cpu_pct"`
		Load1             *float64 `json:"load1"`
		MemUsedBytes      *int64   `json:"mem_used_bytes"`
		DiskUsedBytes     *int64   `json:"disk_used_bytes"`
		NetRxBytesTotal   *int64   `json:"net_rx_bytes_total"`
		NetTxBytesTotal   *int64   `json:"net_tx_bytes_total"`
		ActiveConnections *int64   `json:"active_connections"`
	} `json:"samples"`
}

// parseMetricsBody extracts at most the frozen five samples from one stored
// metrics body. Invalid bodies yield no samples (never fabricated points).
func parseMetricsBody(body []byte, maxSamples int) ([]MetricPoint, *AvailabilityView) {
	if len(body) == 0 {
		return nil, nil
	}
	var doc metricsDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, nil
	}
	if maxSamples <= 0 || maxSamples > 5 {
		maxSamples = 5
	}
	points := make([]MetricPoint, 0, len(doc.Samples))
	for _, sample := range doc.Samples {
		if len(points) >= maxSamples {
			break
		}
		if sample.At < 0 {
			continue
		}
		points = append(points, MetricPoint{
			At: sample.At, CPUPct: sample.CPUPct, Load1: sample.Load1,
			MemUsedBytes: sample.MemUsedBytes, DiskUsedBytes: sample.DiskUsedBytes,
			ActiveConnections: sample.ActiveConnections,
			NetRxBytesTotal:   sample.NetRxBytesTotal, NetTxBytesTotal: sample.NetTxBytesTotal,
		})
	}
	var availability *AvailabilityView
	if len(doc.Availability) > 0 {
		view := availabilityView(doc.Availability)
		availability = &view
	}
	return points, availability
}

// deriveNICRates fills NetRxRateBps/NetTxRateBps and ResetBefore from cumulative
// NIC totals. A counter reset (new total < previous total) or a gap larger than
// three steps breaks the line (nil rate + ResetBefore) instead of drawing a
// fabricated throughput spike. Overflows and non-finite values are dropped.
func deriveNICRates(points []MetricPoint, stepSeconds int64) {
	if stepSeconds <= 0 {
		stepSeconds = 1
	}
	for i := range points {
		// Preserve reset markers assigned from host counter-epoch transitions; the
		// rate derivation must never difference cumulative totals across an epoch.
		preset := points[i].ResetBefore
		points[i].NetRxRateBps = nil
		points[i].NetTxRateBps = nil
		points[i].ResetBefore = preset
		if i == 0 {
			continue
		}
		prev, cur := points[i-1], points[i]
		if preset {
			continue
		}
		if prev.CounterEpoch != "" && cur.CounterEpoch != "" && prev.CounterEpoch != cur.CounterEpoch {
			points[i].ResetBefore = true
			continue
		}
		dt := cur.At - prev.At
		if dt <= 0 {
			points[i].ResetBefore = true
			continue
		}
		if dt > stepSeconds*3 {
			points[i].ResetBefore = true
			continue
		}
		if prev.NetRxBytesTotal != nil && cur.NetRxBytesTotal != nil {
			if *cur.NetRxBytesTotal >= *prev.NetRxBytesTotal {
				rate := float64(*cur.NetRxBytesTotal-*prev.NetRxBytesTotal) / float64(dt)
				if isFiniteNonNegative(rate) {
					points[i].NetRxRateBps = &rate
				}
			} else {
				points[i].ResetBefore = true
			}
		}
		if prev.NetTxBytesTotal != nil && cur.NetTxBytesTotal != nil {
			if *cur.NetTxBytesTotal >= *prev.NetTxBytesTotal {
				rate := float64(*cur.NetTxBytesTotal-*prev.NetTxBytesTotal) / float64(dt)
				if isFiniteNonNegative(rate) {
					points[i].NetTxRateBps = &rate
				}
			} else {
				points[i].ResetBefore = true
			}
		}
	}
}

func isFiniteNonNegative(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

// sortServiceAggregates orders service aggregates by name for deterministic UI.
func sortServiceAggregates(values []ServiceAggregate) {
	sort.SliceStable(values, func(i, j int) bool { return values[i].Name < values[j].Name })
}

// sortProtocolAggregates orders protocol aggregates by (kind, inbound_tag).
func sortProtocolAggregates(values []ProtocolAggregate) {
	sort.SliceStable(values, func(i, j int) bool {
		if values[i].Kind != values[j].Kind {
			return values[i].Kind < values[j].Kind
		}
		return values[i].InboundTag < values[j].InboundTag
	})
}

func sortTimeline(items []TimelineItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].At != items[j].At {
			return items[i].At > items[j].At
		}
		return items[i].ID > items[j].ID
	})
}
