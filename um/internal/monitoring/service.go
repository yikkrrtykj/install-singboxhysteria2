package monitoring

// UM-D monitoring service: bounded, read-only aggregation of the already-stored
// B1/B2 telemetry for the browser plane. It resolves the caller's event scope,
// validates ids, clamps every range/page, and returns typed projections that
// never contain raw signed bodies, keys, credentials or uncollected fields.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// Service is the UM-D monitoring aggregation layer. It reuses the existing
// store; it never writes and never caches private data.
type Service struct {
	store *store.Store
	now   func() time.Time
}

// NewService constructs the monitoring service over an already-open store.
func NewService(st *store.Store) (*Service, error) {
	return NewServiceWithClock(st, time.Now)
}

// NewServiceWithClock is the deterministic-clock constructor used by tests.
func NewServiceWithClock(st *store.Store, now func() time.Time) (*Service, error) {
	if st == nil {
		return nil, errors.New("monitoring: store is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: st, now: now}, nil
}

func (s *Service) nowSeconds() int64 { return s.now().Unix() }

// trafficScope converts the authorized principal into the existing traffic
// query scope. platform_admin is global; every other role is limited to its
// resolved event set (an empty set matches nothing).
func trafficScope(p management.Principal) store.TrafficEventScope {
	if p.Role == management.RolePlatformAdmin {
		return store.TrafficEventScope{AllEvents: true}
	}
	return store.TrafficEventScope{EventIDs: p.AllowedEvents()}
}

func (s *Service) authorizedEvent(ctx context.Context, p management.Principal, eventID string) (store.EventRecord, error) {
	if !p.Role.Valid() {
		return store.EventRecord{}, ErrEventForbidden
	}
	if !store.IsUUIDv4(eventID) {
		return store.EventRecord{}, ErrInvalidArgument
	}
	if p.Role != management.RolePlatformAdmin && !p.HasEvent(eventID) {
		return store.EventRecord{}, ErrEventForbidden
	}
	event, err := s.store.GetEvent(ctx, eventID, p.AllowedEvents())
	if err != nil {
		if errors.Is(err, store.ErrEventUnknown) || errors.Is(err, store.ErrEventArchived) || errors.Is(err, store.ErrEventPurged) {
			return store.EventRecord{}, ErrEventUnknown
		}
		if store.IsInvalidArgument(err) {
			return store.EventRecord{}, ErrInvalidArgument
		}
		return store.EventRecord{}, ErrUnavailable
	}
	return event, nil
}

// effectiveWindow resolves the optional caller window into an inclusive, bounded
// [from,to] window. Missing values default to the last DefaultRangeSeconds; an
// oversized range is rejected instead of silently truncated.
func (s *Service) effectiveWindow(from, to int64) (TimeWindow, error) {
	now := s.nowSeconds()
	if from == 0 && to == 0 {
		return TimeWindow{From: now - DefaultRangeSeconds, To: now}, nil
	}
	if from < 0 || to < 0 || to <= from {
		return TimeWindow{}, ErrInvalidArgument
	}
	if to-from > MaxRangeSeconds {
		return TimeWindow{}, ErrInvalidArgument
	}
	if to > now+300 {
		return TimeWindow{}, ErrInvalidArgument
	}
	return TimeWindow{From: from, To: to}, nil
}

type nodeData struct {
	rows      []store.MonitoringNodeRow
	snapshots map[string]*SnapshotView
	now       int64
	// asOf is the historical observation instant used to select snapshots; 0
	// means "current/latest snapshot".
	asOf int64
}

// loadNodeData loads the event inventory and the snapshot projection that is
// valid at the requested instant. A positive `at` uses the newest stored
// snapshot at or before `at`; it never falls back to a later/current snapshot,
// so historical pages cannot be polluted by current state.
func (s *Service) loadNodeData(ctx context.Context, p management.Principal, eventID string, at int64) (*nodeData, error) {
	rows, err := s.store.ListMonitoringNodes(ctx, p.AllowedEvents(), eventID, store.MonitoringMaxNodes)
	if err != nil {
		if store.IsInvalidArgument(err) {
			return nil, ErrInvalidArgument
		}
		return nil, ErrUnavailable
	}
	var snapshotRows []store.MonitoringSnapshotRow
	// Fast path: an instant at/near "now" is current state; node_latest is the
	// authoritative cheap projection. Only genuinely historical instants take the
	// bounded per-node as-of lookup.
	currentInstant := at == 0 || at >= s.nowSeconds()-5
	if currentInstant {
		snapshotRows, err = s.store.MonitoringLatestSnapshots(ctx, p.AllowedEvents(), eventID, store.MonitoringMaxNodes)
	} else {
		snapshotRows, err = s.store.MonitoringLatestSnapshotsAsOf(ctx, p.AllowedEvents(), eventID, at, store.MonitoringMaxNodes)
	}
	if err != nil {
		if store.IsInvalidArgument(err) {
			return nil, ErrInvalidArgument
		}
		return nil, ErrUnavailable
	}
	snapshots := make(map[string]*SnapshotView, len(snapshotRows))
	for _, row := range snapshotRows {
		if len(row.Body) == 0 {
			continue
		}
		snapshots[row.NodeID] = parseSnapshotBody(row.Body)
	}
	return &nodeData{rows: rows, snapshots: snapshots, now: s.nowSeconds(), asOf: at}, nil
}

// observationAgeSeconds is the age of an observation relative to the query
// instant (historical or current), clamped at zero for clock skew.
func observationAgeSeconds(queryAt, observedAt, now int64) int64 {
	reference := now
	if queryAt > 0 {
		reference = queryAt
	}
	age := reference - observedAt
	if age < 0 {
		age = 0
	}
	return age
}

// observationStale reports whether an observation is older than the node's
// cadence window at the query instant.
func observationStale(ageSeconds int64, cadence *int64) bool {
	limit := management.DefaultStaleSeconds
	if cadence != nil && *cadence*3 > limit {
		limit = *cadence * 3
	}
	return ageSeconds > limit
}

func derivedStatus(row store.MonitoringNodeRow, now int64) string {
	return management.DeriveNodeStatus(row.State, row.RetiredAt, row.LastSeenAt, row.LatestSnapshotAt, row.CadenceSeconds, now)
}

func serviceCounts(snapshot *SnapshotView) *ServiceCounts {
	if snapshot == nil || snapshot.ParseErr {
		return nil
	}
	counts := &ServiceCounts{Total: int64(len(snapshot.Services))}
	for _, svc := range snapshot.Services {
		switch svc.State {
		case "active":
			counts.Active++
		case "inactive":
			counts.Inactive++
		case "failed":
			counts.Failed++
		default:
			counts.Unknown++
		}
	}
	return counts
}

func protocolCounts(snapshot *SnapshotView) *ProtocolCounts {
	if snapshot == nil || snapshot.ParseErr {
		return nil
	}
	counts := &ProtocolCounts{Total: int64(len(snapshot.Protocols))}
	for _, protocol := range snapshot.Protocols {
		switch protocol.State {
		case "up":
			counts.Up++
		case "down":
			counts.Down++
		default:
			counts.Unknown++
		}
	}
	return counts
}

func snapshotAge(now int64, latest *int64) *int64 {
	if latest == nil {
		return nil
	}
	age := now - *latest
	if age < 0 {
		age = 0
	}
	return &age
}

func buildNodeRow(row store.MonitoringNodeRow, snapshot *SnapshotView, now int64) NodeRow {
	out := NodeRow{
		NodeID: row.NodeID, EventID: row.EventID, NodeClass: row.NodeClass, State: row.State,
		DerivedStatus: derivedStatus(row, now), DisplayAlias: row.Alias, CreatedAt: row.CreatedAt,
		LastSeenAt: row.LastSeenAt, RetiredAt: row.RetiredAt, ConfigVersion: row.ConfigVersion,
		CadenceSeconds: row.CadenceSeconds, LatestSnapshotAt: row.LatestSnapshotAt,
		LatestReportID: row.LatestReportID, SnapshotAgeS: snapshotAge(now, row.LatestSnapshotAt),
	}
	if snapshot != nil && !snapshot.ParseErr {
		if snapshot.AgentVersion != "" {
			version := snapshot.AgentVersion
			out.AgentVersion = &version
		}
		if snapshot.HostOS != "" || snapshot.HostKernel != "" || snapshot.HostArch != "" {
			out.Host = &HostView{OS: snapshot.HostOS, Kernel: snapshot.HostKernel, Arch: snapshot.HostArch}
		}
		availability := snapshot.Availability
		out.Availability = &availability
		out.System = snapshot.System
		out.Services = serviceCounts(snapshot)
		out.Protocols = protocolCounts(snapshot)
		if snapshot.Terminal != nil {
			out.Terminal = snapshot.Terminal
			if snapshot.Terminal.ActiveConnections.Availability == "ok" {
				out.ActiveConnections = snapshot.Terminal.ActiveConnections.Total
			}
			if snapshot.Terminal.Selection.Availability == "ok" && snapshot.Terminal.ActiveConnections.Availability == "ok" {
				out.ActiveConnections = sumActive(snapshot.Terminal.ActiveConnections.ByRoute)
			}
		}
	}
	return out
}

func sumActive(values map[string]*int64) *int64 {
	if values == nil {
		return nil
	}
	total := int64(0)
	seen := false
	for _, value := range values {
		if value != nil && *value >= 0 {
			total += *value
			seen = true
		}
	}
	if !seen {
		return nil
	}
	return &total
}

func selectNodeRows(data *nodeData, filter NodeFilter) ([]NodeRow, NodeTotals, int64) {
	totals := NodeTotals{Total: int64(len(data.rows))}
	rows := make([]NodeRow, 0, len(data.rows))
	for _, row := range data.rows {
		node := buildNodeRow(row, data.snapshots[row.NodeID], data.now)
		if row.NodeClass == store.NodeClassLinuxVPS {
			totals.LinuxVPS++
		} else if row.NodeClass == store.NodeClassWindowsTerminal {
			totals.WindowsTerminal++
		}
		switch node.DerivedStatus {
		case "online":
			totals.Derived.Online++
		case "stale":
			totals.Derived.Stale++
		case "never_reported":
			totals.Derived.NeverReported++
		case "revoked":
			totals.Derived.Revoked++
		case "unavailable":
			totals.Derived.Unknown++
		default:
			totals.Derived.Offline++
		}
		if row.State == store.NodeRevoked {
			totals.Revoked++
		}
		if row.RetiredAt != nil {
			totals.Retired++
		}
		rows = append(rows, node)
	}
	filtered := make([]NodeRow, 0, len(rows))
	for _, node := range rows {
		if filter.Class != "" && node.NodeClass != filter.Class {
			continue
		}
		if filter.Status != "" && node.DerivedStatus != filter.Status {
			continue
		}
		if filter.Search != "" && !matchesSearch(node, filter.Search) {
			continue
		}
		filtered = append(filtered, node)
	}
	return filtered, totals, int64(len(filtered))
}

func matchesSearch(node NodeRow, search string) bool {
	if search == "" {
		return true
	}
	needle := lowerASCII(search)
	return containsASCII(lowerASCII(node.NodeID), needle) ||
		containsASCII(lowerASCII(node.DisplayAlias), needle)
}

func lowerASCII(value string) string {
	out := []byte(value)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 'a' - 'A'
		}
	}
	return string(out)
}

func containsASCII(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	if len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

// Nodes returns the bounded, filtered node inventory for one event.
func (s *Service) Nodes(ctx context.Context, p management.Principal, eventID string, filter NodeFilter) (*NodeList, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	if filter.Class != "" && filter.Class != store.NodeClassLinuxVPS && filter.Class != store.NodeClassWindowsTerminal {
		return nil, ErrInvalidArgument
	}
	switch filter.Status {
	case "", "online", "stale", "offline", "never_reported", "revoked", "unavailable":
	default:
		return nil, ErrInvalidArgument
	}
	if filter.Limit <= 0 {
		filter.Limit = DefaultNodePage
	}
	if filter.Limit > MaxNodePage {
		filter.Limit = MaxNodePage
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	if filter.Offset > 100000 {
		return nil, ErrInvalidArgument
	}
	data, err := s.loadNodeData(ctx, p, eventID, 0)
	if err != nil {
		return nil, err
	}
	filtered, totals, total := selectNodeRows(data, filter)
	start := filter.Offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + filter.Limit
	if end > len(filtered) {
		end = len(filtered)
	}
	return &NodeList{Nodes: filtered[start:end], Total: total, Limit: filter.Limit, Offset: filter.Offset, Totals: totals}, nil
}

// Node returns one node's bounded detail including the frozen snapshot
// projection, config history and the latest rev-7 traffic state metadata.
func (s *Service) Node(ctx context.Context, p management.Principal, eventID, nodeID string, at int64) (*NodeDetail, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	if !store.IsUUIDv4(nodeID) {
		return nil, ErrInvalidArgument
	}
	now := s.nowSeconds()
	if at < 0 || at > now+300 {
		return nil, ErrInvalidArgument
	}
	detail, err := s.store.GetNodeDetail(ctx, p.AllowedEvents(), eventID, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNodeUnknown) || errors.Is(err, store.ErrEventUnknown) || errors.Is(err, store.ErrNotFound) {
			return nil, ErrNodeUnknown
		}
		if store.IsInvalidArgument(err) {
			return nil, ErrInvalidArgument
		}
		return nil, ErrUnavailable
	}
	var snapshot *SnapshotView
	var observationAt *int64
	historical := at > 0
	existedAt := true
	if historical {
		if detail.CreatedAt > at {
			existedAt = false
		}
		if detail.RetiredAt != nil && at >= *detail.RetiredAt {
			existedAt = false
		}
	}
	if historical && existedAt {
		row, snapErr := s.store.MonitoringSnapshotAsOf(ctx, p.AllowedEvents(), eventID, nodeID, at)
		switch {
		case snapErr == nil:
			snapshot = parseSnapshotBody(row.Body)
			collected := row.CollectedAt
			observationAt = &collected
		case errors.Is(snapErr, store.ErrNotFound):
			// Honest unavailable: no snapshot existed at or before `at`.
			snapshot = nil
		case store.IsInvalidArgument(snapErr):
			return nil, ErrInvalidArgument
		default:
			return nil, ErrUnavailable
		}
	} else if len(detail.LatestSnapshot) > 0 {
		snapshot = parseSnapshotBody(detail.LatestSnapshot)
		if detail.LatestSnapshotAt != nil {
			collected := *detail.LatestSnapshotAt
			observationAt = &collected
		}
	}
	row := store.MonitoringNodeRow{
		NodeID: detail.NodeID, EventID: detail.EventID, NodeClass: detail.NodeClass, State: detail.State,
		CreatedAt: detail.CreatedAt, LastSeenAt: detail.LastSeenAt, RetiredAt: detail.RetiredAt,
		ConfigVersion: detail.ConfigVersion, CadenceSeconds: detail.CadenceSeconds,
		LatestSnapshotAt: detail.LatestSnapshotAt, LatestReportID: detail.LatestReportID, Alias: detail.Alias,
	}
	if historical && !existedAt {
		// The node did not exist (registered later, or revoked before the instant):
		// current state must not be presented as the historical state.
		snapshot = nil
		observationAt = nil
	}
	out := &NodeDetail{
		Node: buildNodeRow(row, snapshot, now), Snapshot: snapshot, ConfigHistory: []ConfigHistoryView{},
		AsOf: at, ObservationAt: observationAt, SnapshotIsHistorical: historical, ExistedAt: existedAt,
	}
	if observationAt != nil {
		age := observationAgeSeconds(at, *observationAt, now)
		out.ObservationAgeSeconds = &age
	}
	history, err := s.store.ListConfigHistory(ctx, nodeID, 50)
	if err == nil {
		out.ConfigHistory = configHistoryViews(history)
	}
	return out, nil
}
func configHistoryViews(history []store.ConfigHistoryEntry) []ConfigHistoryView {
	out := make([]ConfigHistoryView, 0, len(history))
	for _, entry := range history {
		view := ConfigHistoryView{ConfigVersion: entry.ConfigVersion, EffectiveFrom: entry.EffectiveFrom,
			CadenceSeconds: entry.CadenceSeconds, Sources: map[string]bool{}, ExpectedTags: []InboundTagView{}}
		if entry.SourcesJSON != "" {
			_ = json.Unmarshal([]byte(entry.SourcesJSON), &view.Sources)
		}
		if entry.ExpectedTagsJSON != "" {
			_ = json.Unmarshal([]byte(entry.ExpectedTagsJSON), &view.ExpectedTags)
		}
		if view.Sources == nil {
			view.Sources = map[string]bool{}
		}
		if view.ExpectedTags == nil {
			view.ExpectedTags = []InboundTagView{}
		}
		out = append(out, view)
	}
	return out
}

// MetricsHistory returns a bounded chart series from the stored metrics reports.
// The bucket size is raised automatically so the point count never exceeds
// MaxChartPoints; the response reports the effective step and whether the caller
// requested more resolution than was served.
func (s *Service) MetricsHistory(ctx context.Context, p management.Principal, eventID, nodeID string, from, to, step int64) (*MetricsHistory, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	if !store.IsUUIDv4(nodeID) {
		return nil, ErrInvalidArgument
	}
	window, err := s.effectiveWindow(from, to)
	if err != nil {
		return nil, err
	}
	if step < 0 || step > 3600 {
		return nil, ErrInvalidArgument
	}
	if step == 0 {
		step = 60
	}
	requested := step
	span := window.To - window.From
	minStep := (span + MaxChartPoints - 1) / MaxChartPoints
	if minStep < 1 {
		minStep = 1
	}
	effectiveStep := step
	if effectiveStep < minStep {
		effectiveStep = minStep
	}
	rows, err := s.store.MonitoringMetricHistory(ctx, p.AllowedEvents(), eventID, nodeID, window.From, window.To, effectiveStep, MaxChartPoints)
	if err != nil {
		if store.IsInvalidArgument(err) {
			return nil, ErrInvalidArgument
		}
		return nil, ErrUnavailable
	}
	points := make([]MetricPoint, 0, len(rows))
	for _, row := range rows {
		samples, availability := parseMetricsBody(row.Body, 5)
		for i := range samples {
			point := samples[i]
			point.Availability = availability
			if point.At == 0 {
				point.At = row.CollectedAt
			}
			points = append(points, point)
		}
	}
	sort.SliceStable(points, func(i, j int) bool { return points[i].At < points[j].At })
	// Duplicate timestamps from multiple retained sub-buckets: keep the newest
	// value once so the chart and rate derivation never see ambiguous instants.
	deduped := points[:0]
	for i := range points {
		if i > 0 && points[i].At == points[i-1].At {
			deduped[len(deduped)-1] = points[i]
			continue
		}
		deduped = append(deduped, points[i])
	}
	points = deduped
	if len(points) > MaxChartPoints {
		points = points[len(points)-MaxChartPoints:]
	}
	// Host counter epochs come from the snapshot stream: the metrics report does
	// not carry counter_epoch, so this is the only honest epoch marker. A change
	// breaks the cumulative counter line and suppresses the derived rate.
	epochRows, err := s.store.MonitoringCounterEpochs(ctx, p.AllowedEvents(), eventID, nodeID, window.From, window.To, 200)
	if err != nil {
		if store.IsInvalidArgument(err) {
			return nil, ErrInvalidArgument
		}
		return nil, ErrUnavailable
	}
	changes := make([]CounterEpochChange, 0, len(epochRows))
	for _, change := range epochRows {
		changes = append(changes, CounterEpochChange{At: change.At, Epoch: change.Epoch})
	}
	type epochMark struct {
		at    int64
		epoch string
	}
	marks := make([]epochMark, 0, len(changes)+1)
	if seed, seedErr := s.store.MonitoringSnapshotAsOf(ctx, p.AllowedEvents(), eventID, nodeID, window.From); seedErr == nil {
		if epoch := parseCounterEpoch(seed.Body); epoch != "" {
			marks = append(marks, epochMark{at: window.From, epoch: epoch})
		}
	}
	for _, change := range changes {
		if len(marks) > 0 && marks[len(marks)-1].epoch == change.Epoch {
			continue
		}
		marks = append(marks, epochMark{at: change.At, epoch: change.Epoch})
	}
	currentEpoch := ""
	currentMark := 0
	for i := range points {
		for currentMark < len(marks) && marks[currentMark].at <= points[i].At {
			currentEpoch = marks[currentMark].epoch
			currentMark++
		}
		points[i].CounterEpoch = currentEpoch
		if i > 0 && currentEpoch != "" && points[i-1].CounterEpoch != "" && currentEpoch != points[i-1].CounterEpoch {
			points[i].ResetBefore = true
		}
	}
	deriveNICRates(points, effectiveStep)
	return &MetricsHistory{
		NodeID: nodeID, From: window.From, To: window.To, StepSeconds: effectiveStep,
		Points: points, Truncated: effectiveStep > requested, CounterEpochs: changes,
	}, nil
}
func (s *Service) Overview(ctx context.Context, p management.Principal, eventID string, from, to int64) (*Overview, error) {
	event, err := s.authorizedEvent(ctx, p, eventID)
	if err != nil {
		return nil, err
	}
	window, err := s.effectiveWindow(from, to)
	if err != nil {
		return nil, err
	}
	data, err := s.loadNodeData(ctx, p, eventID, window.To)
	if err != nil {
		return nil, err
	}
	states, err := s.store.QueryLatestTrafficStates(ctx, trafficScope(p),
		store.TrafficQuery{EventID: eventID, Limit: store.TrafficQueryMaxLimit})
	if err != nil {
		return nil, ErrUnavailable
	}
	points, err := s.store.QueryLatestTraffic(ctx, trafficScope(p),
		store.TrafficQuery{EventID: eventID, Limit: store.TrafficQueryMaxLimit})
	if err != nil {
		return nil, ErrUnavailable
	}
	overview := &Overview{
		Event: EventRef{EventID: event.EventID, DisplayName: event.DisplayName, State: event.State,
			CreatedAt: event.CreatedAt, ArchivedAt: event.ArchivedAt, PurgeAfter: event.PurgeAfter,
			DataPurgedAt: event.DataPurgedAt},
		GeneratedAt:  s.nowSeconds(),
		AsOf:         window.To,
		Window:       &window,
		Sources:      sourceAggregates(data.snapshots),
		RecentEvents: []TimelineItem{},
	}
	_, totals, _ := selectNodeRows(data, NodeFilter{})
	overview.Nodes = totals
	historical := window.To < s.nowSeconds()-300
	if historical {
		overview.CoverageBasis = "as_of"
		overview.Freshness, overview.Coverage = asOfFreshnessAndCoverage(data, window, s.nowSeconds())
	} else {
		overview.CoverageBasis = "current_window"
		overview.Freshness, overview.Coverage = freshnessAndCoverage(data, window, s.nowSeconds())
	}
	overview.Services, overview.Protocols = serviceProtocolAggregates(data.snapshots)
	overview.Traffic = trafficSummary(states, points)
	overview.Windows = windowsSummary(data, s.nowSeconds(), window.To)
	recent, err := s.timelineItemsWithLimit(ctx, p, eventID, window, 20, data)
	if err == nil {
		overview.RecentEvents = recent.Items
	}
	return overview, nil
}

func sourceAggregates(snapshots map[string]*SnapshotView) []SourceAvailability {
	keys := []string{"system", "services", "protocols", "traffic", "clients"}
	aggs := make(map[string]*SourceAvailability, len(keys))
	for _, key := range keys {
		aggs[key] = &SourceAvailability{Source: key}
	}
	for _, snapshot := range snapshots {
		if snapshot == nil || snapshot.ParseErr {
			continue
		}
		values := map[string]string{
			"system": snapshot.Availability.System, "services": snapshot.Availability.Services,
			"protocols": snapshot.Availability.Protocols, "traffic": snapshot.Availability.Traffic,
			"clients": snapshot.Availability.Clients,
		}
		for key, status := range values {
			agg := aggs[key]
			agg.Nodes++
			switch status {
			case "ok":
				agg.OK++
			case "partial":
				agg.Partial++
			case "unavailable":
				agg.Unavailable++
			default:
				agg.Unknown++
			}
		}
	}
	out := make([]SourceAvailability, 0, len(keys))
	for _, key := range keys {
		out = append(out, *aggs[key])
	}
	return out
}

func freshnessAndCoverage(data *nodeData, window TimeWindow, now int64) (Freshness, Coverage) {
	var freshness Freshness
	ages := make([]int64, 0, len(data.rows))
	var latestReport, latestSnapshot *int64
	for _, row := range data.rows {
		if row.LastSeenAt != nil && (latestReport == nil || *row.LastSeenAt > *latestReport) {
			v := *row.LastSeenAt
			latestReport = &v
		}
		if row.LatestSnapshotAt != nil {
			if latestSnapshot == nil || *row.LatestSnapshotAt > *latestSnapshot {
				v := *row.LatestSnapshotAt
				latestSnapshot = &v
			}
			age := now - *row.LatestSnapshotAt
			if age < 0 {
				age = 0
			}
			ages = append(ages, age)
		}
	}
	freshness.LatestReportAt = latestReport
	freshness.LatestSnapshotAt = latestSnapshot
	if len(ages) > 0 {
		sort.Slice(ages, func(i, j int) bool { return ages[i] < ages[j] })
		median := ages[len(ages)/2]
		freshness.MedianSnapshotAgeS = &median
	}
	coverage := Coverage{TotalNodes: int64(len(data.rows)), WindowSeconds: window.To - window.From}
	for _, row := range data.rows {
		if row.LastSeenAt != nil && *row.LastSeenAt >= window.From && *row.LastSeenAt <= window.To {
			coverage.ReportedInWindow++
		}
	}
	if coverage.TotalNodes > 0 {
		percent := math.Round(float64(coverage.ReportedInWindow)/float64(coverage.TotalNodes)*10000) / 100
		coverage.CoveragePercent = &percent
	}
	return freshness, coverage
}

// asOfFreshnessAndCoverage reports freshness/coverage at the historical instant
// from the as-of snapshot projection instead of current last-seen state.
func asOfFreshnessAndCoverage(data *nodeData, window TimeWindow, now int64) (Freshness, Coverage) {
	var freshness Freshness
	ages := make([]int64, 0, len(data.snapshots))
	var latest *int64
	for _, snapshot := range data.snapshots {
		if snapshot == nil || snapshot.ParseErr || snapshot.CollectedAt <= 0 {
			continue
		}
		if latest == nil || snapshot.CollectedAt > *latest {
			value := snapshot.CollectedAt
			latest = &value
		}
		age := window.To - snapshot.CollectedAt
		if age < 0 {
			age = 0
		}
		ages = append(ages, age)
	}
	if latest != nil {
		freshness.LatestSnapshotAt = latest
		freshness.LatestReportAt = latest
	}
	if len(ages) > 0 {
		sort.Slice(ages, func(i, j int) bool { return ages[i] < ages[j] })
		median := ages[len(ages)/2]
		freshness.MedianSnapshotAgeS = &median
	}
	coverage := Coverage{TotalNodes: int64(len(data.rows)), WindowSeconds: window.To - window.From}
	coverage.ReportedInWindow = int64(len(ages))
	if coverage.TotalNodes > 0 {
		percent := math.Round(float64(coverage.ReportedInWindow)/float64(coverage.TotalNodes)*10000) / 100
		coverage.CoveragePercent = &percent
	}
	_ = now
	return freshness, coverage
}

func serviceProtocolAggregates(snapshots map[string]*SnapshotView) ([]ServiceAggregate, []ProtocolAggregate) {
	services := map[string]*ServiceAggregate{}
	protocols := map[string]*ProtocolAggregate{}
	for _, snapshot := range snapshots {
		if snapshot == nil || snapshot.ParseErr {
			continue
		}
		for _, svc := range snapshot.Services {
			agg := services[svc.Name]
			if agg == nil {
				agg = &ServiceAggregate{Name: svc.Name}
				services[svc.Name] = agg
			}
			switch svc.State {
			case "active":
				agg.Active++
			case "inactive":
				agg.Inactive++
			case "failed":
				agg.Failed++
			default:
				agg.Unknown++
			}
		}
		for _, protocol := range snapshot.Protocols {
			key := protocol.Kind + "\x00" + protocol.InboundTag
			agg := protocols[key]
			if agg == nil {
				agg = &ProtocolAggregate{Kind: protocol.Kind, InboundTag: protocol.InboundTag}
				protocols[key] = agg
			}
			switch protocol.State {
			case "up":
				agg.Up++
			case "down":
				agg.Down++
			default:
				agg.Unknown++
			}
		}
	}
	serviceList := make([]ServiceAggregate, 0, len(services))
	for _, agg := range services {
		serviceList = append(serviceList, *agg)
	}
	sortServiceAggregates(serviceList)
	protocolList := make([]ProtocolAggregate, 0, len(protocols))
	for _, agg := range protocols {
		protocolList = append(protocolList, *agg)
	}
	sortProtocolAggregates(protocolList)
	return serviceList, protocolList
}

func trafficSummary(states []store.TrafficObservationState, points []store.TrafficPoint) TrafficSummary {
	summary := TrafficSummary{}
	nodes := map[string]bool{}
	epochs := map[string]bool{}
	var latest *int64
	for _, state := range states {
		nodes[state.NodeID] = true
		if state.SourceEpoch != "" {
			epochs[state.NodeID+"\x00"+state.SourceEpoch] = true
		}
		switch state.Freshness {
		case "fresh":
			summary.Fresh++
		case "stale":
			summary.Stale++
		default:
			summary.Unavailable++
		}
		if latest == nil || state.ObservedAt > *latest {
			v := state.ObservedAt
			latest = &v
		}
	}
	summary.NodesWithObservation = int64(len(nodes))
	summary.EpochsSeen = int64(len(epochs))
	if latest != nil {
		summary.LatestObservedAt = latest
	}
	summary.InboundsObserved = int64(len(points))
	return summary
}

func windowsSummary(data *nodeData, now int64, at int64) WindowsSummary {
	summary := WindowsSummary{}
	var activeTotal int64
	activeAvailable := false
	for _, row := range data.rows {
		if row.NodeClass != store.NodeClassWindowsTerminal {
			continue
		}
		if at > 0 && (row.CreatedAt > at || (row.RetiredAt != nil && at >= *row.RetiredAt)) {
			// The node did not exist at the requested instant; do not count its
			// current observation in historical distributions.
			continue
		}
		summary.Nodes++
		snapshot := data.snapshots[row.NodeID]
		if snapshot == nil || snapshot.ParseErr || snapshot.Terminal == nil {
			summary.SelectionUnavailable++
			continue
		}
		terminal := snapshot.Terminal
		if terminal.Selection.Availability != "ok" {
			summary.SelectionUnavailable++
		} else if terminal.Selection.Route == nil {
			summary.NoSelection++
		} else {
			summary.WithSelection++
			addRoute(&summary.Selected, *terminal.Selection.Route)
			switch *terminal.Selection.Route {
			case "direct":
				summary.DirectNodes++
			case "unknown":
				summary.UnknownRouteNodes++
			}
		}
		if terminal.Selection.ReasonCode != nil && *terminal.Selection.ReasonCode == "route_unbound" {
			summary.RouteUnbound++
		}
		if terminal.ActiveConnections.Availability == "ok" && terminal.ActiveConnections.Total != nil {
			activeTotal += *terminal.ActiveConnections.Total
			activeAvailable = true
		} else {
			summary.ActiveUnavailableNodes++
		}
		counts := routeCountsFromPointers(terminal.ActiveConnections.ByRoute)
		addRouteCounts(&summary.Active, counts)
		if windowsSelectionMismatch(terminal) {
			summary.Mismatch++
		}
	}
	if activeAvailable {
		summary.ActiveTotal = &activeTotal
	}
	return summary
}

func windowsSelectionMismatch(terminal *TerminalView) bool {
	if terminal == nil {
		return false
	}
	if terminal.Selection.Availability != "ok" || terminal.Selection.Route == nil {
		return false
	}
	if terminal.ActiveConnections.Availability != "ok" {
		return false
	}
	selected := *terminal.Selection.Route
	var onSelected int64
	if value := terminal.ActiveConnections.ByRoute[selected]; value != nil {
		onSelected = *value
	}
	total := int64(0)
	for _, value := range terminal.ActiveConnections.ByRoute {
		if value != nil {
			total += *value
		}
	}
	return total > 0 && onSelected == 0
}

func addRoute(counts *RouteCounts, token string) {
	switch token {
	case "a_reality":
		counts.AReality++
	case "a_hy2":
		counts.AHy2++
	case "b_reality":
		counts.BReality++
	case "b_hy2":
		counts.BHy2++
	case "direct":
		counts.Direct++
	default:
		counts.Unknown++
	}
}

func addRouteCounts(dst *RouteCounts, src RouteCounts) {
	dst.AReality += src.AReality
	dst.AHy2 += src.AHy2
	dst.BReality += src.BReality
	dst.BHy2 += src.BHy2
	dst.Direct += src.Direct
	dst.Unknown += src.Unknown
}

// WindowsWall returns the bounded Windows terminal wall payload.
func (s *Service) WindowsWall(ctx context.Context, p management.Principal, eventID string, at int64, filter NodeFilter) (*WindowsWall, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	now := s.nowSeconds()
	if at < 0 || at > now+300 {
		return nil, ErrInvalidArgument
	}
	filter.Class = store.NodeClassWindowsTerminal
	data, err := s.loadNodeData(ctx, p, eventID, at)
	if err != nil {
		return nil, err
	}
	if filter.Limit <= 0 {
		filter.Limit = MaxNodePage
	}
	if filter.Limit > MaxNodePage {
		filter.Limit = MaxNodePage
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	wall := &WindowsWall{Nodes: []WindowsNode{}, Limit: filter.Limit, Offset: filter.Offset,
		Summary: windowsSummary(data, now, at), AsOf: at}
	all := make([]WindowsNode, 0, len(data.rows))
	for _, row := range data.rows {
		if row.NodeClass != store.NodeClassWindowsTerminal {
			continue
		}
		existedAt := at == 0 || row.CreatedAt <= at
		if row.RetiredAt != nil && at > 0 && at >= *row.RetiredAt {
			existedAt = false
		}
		node := WindowsNode{
			NodeID: row.NodeID, DisplayAlias: row.Alias, DerivedStatus: derivedStatus(row, now),
			LastSeenAt: row.LastSeenAt, LatestSnapshotAt: row.LatestSnapshotAt,
			ExistedAt: existedAt,
		}
		snapshot := data.snapshots[row.NodeID]
		if snapshot != nil && !snapshot.ParseErr {
			collected := snapshot.CollectedAt
			node.ObservationAt = &collected
			age := observationAgeSeconds(at, collected, now)
			node.ObservationAgeSeconds = &age
			node.StaleObservation = observationStale(age, row.CadenceSeconds)
			if snapshot.AgentVersion != "" {
				version := snapshot.AgentVersion
				node.AgentVersion = &version
			}
			if snapshot.Terminal != nil {
				selection := snapshot.Terminal.Selection
				active := snapshot.Terminal.ActiveConnections
				node.Selection = &selection
				node.Active = &active
				if selection.Availability == "ok" && selection.Route != nil {
					switch *selection.Route {
					case "direct":
						node.Direct = true
					case "unknown":
						node.UnknownRoute = true
					}
				}
				if selection.ReasonCode != nil && *selection.ReasonCode == "route_unbound" {
					node.RouteUnbound = true
				}
				if selection.Availability == "unavailable" || active.Availability == "unavailable" {
					node.SourceUnavailable = true
				}
			} else {
				node.SourceUnavailable = true
			}
		} else {
			node.SourceUnavailable = true
		}
		node.Mismatch = windowsSelectionMismatch(snapshot.GetTerminal())
		if filter.Status != "" && node.DerivedStatus != filter.Status {
			continue
		}
		if filter.Search != "" {
			needle := lowerASCII(filter.Search)
			if !containsASCII(lowerASCII(node.NodeID), needle) && !containsASCII(lowerASCII(node.DisplayAlias), needle) {
				continue
			}
		}
		all = append(all, node)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Mismatch != all[j].Mismatch {
			return all[i].Mismatch
		}
		if all[i].DerivedStatus != all[j].DerivedStatus {
			return statusRank(all[i].DerivedStatus) < statusRank(all[j].DerivedStatus)
		}
		if all[i].DisplayAlias != all[j].DisplayAlias {
			return all[i].DisplayAlias < all[j].DisplayAlias
		}
		return all[i].NodeID < all[j].NodeID
	})
	wall.Total = int64(len(all))
	start := filter.Offset
	if start > len(all) {
		start = len(all)
	}
	end := start + filter.Limit
	if end > len(all) {
		end = len(all)
	}
	wall.Nodes = all[start:end]
	return wall, nil
}
func statusRank(status string) int {
	switch status {
	case "revoked":
		return 0
	case "stale":
		return 1
	case "unavailable":
		return 2
	case "never_reported":
		return 3
	case "online":
		return 4
	default:
		return 5
	}
}

// Topology returns the logical A/B association view resolved at `at` from the
// immutable route-mapping versions. It is explicitly not a physical network
// topology and never asserts per-terminal bandwidth or end-to-end paths.
func (s *Service) Topology(ctx context.Context, p management.Principal, eventID string, at int64) (*Topology, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	now := s.nowSeconds()
	if at == 0 {
		at = now
	}
	if at < 0 || at > now+300 {
		return nil, ErrInvalidArgument
	}
	// Historical mode always uses the snapshot at-or-before `at`; the current
	// node_latest snapshot is never substituted for a historical instant.
	data, err := s.loadNodeData(ctx, p, eventID, at)
	if err != nil {
		return nil, err
	}
	topology := &Topology{At: at, Windows: []TopologyWindowsNode{}, Linux: []TopologyLinuxNode{},
		Edges: []TopologyEdge{}}
	resolveAt := func(nodeID string, sampledAt int64, fallback int64) (map[string]string, int64) {
		instant := sampledAt
		if instant <= 0 {
			instant = fallback
		}
		if instant <= 0 || instant > at {
			instant = at
		}
		entries, version, resolveErr := s.store.ResolveMapping(ctx, eventID, nodeID, instant)
		if resolveErr != nil {
			return map[string]string{}, 0
		}
		if entries == nil {
			entries = map[string]string{}
		}
		return entries, int64(version)
	}
	linux := map[string]*TopologyLinuxNode{}
	for _, row := range data.rows {
		if row.NodeClass != store.NodeClassLinuxVPS {
			continue
		}
		node := &TopologyLinuxNode{NodeID: row.NodeID, DisplayAlias: row.Alias,
			DerivedStatus: derivedStatus(row, now), Roles: []string{}}
		linux[row.NodeID] = node
		topology.Summary.LinuxNodes++
	}
	for _, row := range data.rows {
		if row.NodeClass != store.NodeClassWindowsTerminal {
			continue
		}
		existedAt := row.CreatedAt <= at
		if row.RetiredAt != nil && at >= *row.RetiredAt {
			existedAt = false
		}
		if existedAt {
			// Historical summaries only count terminals that existed at the
			// requested instant; non-existing rows are still returned, with
			// ExistedAt=false, so the operator can see the gap honestly.
			topology.Summary.WindowsNodes++
		}
		node := TopologyWindowsNode{
			NodeID: row.NodeID, DisplayAlias: row.Alias, DerivedStatus: derivedStatus(row, now),
			ResolvedRoutes: map[string]string{}, UnmappedTokens: []string{},
			ExistedAt: existedAt, SelectionState: "unavailable",
		}
		snapshot := data.snapshots[row.NodeID]
		if !existedAt {
			snapshot = nil
		}
		if snapshot != nil && !snapshot.ParseErr {
			collected := snapshot.CollectedAt
			node.ObservationAt = &collected
			age := observationAgeSeconds(at, collected, now)
			node.ObservationAgeSeconds = &age
			node.StaleObservation = observationStale(age, row.CadenceSeconds)
			terminal := snapshot.Terminal
			if terminal != nil {
				selectionAt := terminal.Selection.SampledAt
				activeAt := terminal.ActiveConnections.SampledAt
				if selectionAt > 0 {
					value := selectionAt
					node.SelectionSampledAt = &value
				}
				if activeAt > 0 {
					value := activeAt
					node.ActiveSampledAt = &value
				}
				// Each claim is resolved against the mapping effective at its own
				// sampled instant; they may legitimately differ across a mapping
				// change. The displayed routes are the selection-side association.
				selectionEntries, selectionVersion := resolveAt(row.NodeID, terminal.Selection.SampledAt, snapshot.CollectedAt)
				_, activeVersion := resolveAt(row.NodeID, terminal.ActiveConnections.SampledAt, snapshot.CollectedAt)
				node.ResolvedRoutes = selectionEntries
				node.SelectionMappingVersion = selectionVersion
				node.ActiveMappingVersion = activeVersion
				node.MappingVersion = int(selectionVersion)
				node.SelectedRoute = terminal.Selection.Route
				node.SelectionState = terminal.Selection.Availability
				node.ActiveByRoute = routeCountsFromPointers(terminal.ActiveConnections.ByRoute)
				node.ActiveTotal = terminal.ActiveConnections.Total
				node.Mismatch = windowsSelectionMismatch(terminal)
				if terminal.Selection.ReasonCode != nil && *terminal.Selection.ReasonCode == "route_unbound" {
					node.RouteUnbound = true
				}
			}
		}
		for _, token := range []string{"a_reality", "a_hy2", "b_reality", "b_hy2"} {
			if _, ok := node.ResolvedRoutes[token]; !ok {
				node.UnmappedTokens = append(node.UnmappedTokens, token)
			}
		}
		if existedAt {
			if len(node.UnmappedTokens) == 4 {
				topology.Summary.Unmapped++
			} else {
				topology.Summary.Mapped++
			}
			if node.RouteUnbound {
				topology.Summary.RouteUnbound++
			}
			if node.Mismatch {
				topology.Summary.Mismatch++
			}
		}
		for token, target := range node.ResolvedRoutes {
			topology.Edges = append(topology.Edges, TopologyEdge{
				WindowsNodeID: row.NodeID, RouteToken: token, LinuxNodeID: target,
			})
			if linuxNode, ok := linux[target]; ok {
				linuxNode.ReferencedBy++
				linuxNode.Roles = appendUnique(linuxNode.Roles, roleLabel(token))
			}
		}
		topology.Windows = append(topology.Windows, node)
	}
	sort.SliceStable(topology.Edges, func(i, j int) bool {
		if topology.Edges[i].WindowsNodeID != topology.Edges[j].WindowsNodeID {
			return topology.Edges[i].WindowsNodeID < topology.Edges[j].WindowsNodeID
		}
		return topology.Edges[i].RouteToken < topology.Edges[j].RouteToken
	})
	for _, node := range linux {
		sort.Strings(node.Roles)
		topology.Linux = append(topology.Linux, *node)
	}
	sort.SliceStable(topology.Linux, func(i, j int) bool { return topology.Linux[i].NodeID < topology.Linux[j].NodeID })
	sort.SliceStable(topology.Windows, func(i, j int) bool {
		if topology.Windows[i].Mismatch != topology.Windows[j].Mismatch {
			return topology.Windows[i].Mismatch
		}
		return topology.Windows[i].NodeID < topology.Windows[j].NodeID
	})
	return topology, nil
}
func roleLabel(token string) string {
	switch token {
	case "a_reality":
		return "A · Reality"
	case "a_hy2":
		return "A · Hysteria2"
	case "b_reality":
		return "B · Reality"
	case "b_hy2":
		return "B · Hysteria2"
	case "direct":
		return "Direct"
	default:
		return "Unknown"
	}
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// Timeline returns the bounded incident/timeline view. Every item carries an
// explicit source and a `derived` flag; no causal relationship is asserted.
func (s *Service) Timeline(ctx context.Context, p management.Principal, eventID string, from, to int64, limit int) (*Timeline, error) {
	if _, err := s.authorizedEvent(ctx, p, eventID); err != nil {
		return nil, err
	}
	window, err := s.effectiveWindow(from, to)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = DefaultTimelineLimit
	}
	if limit > MaxTimelineLimit {
		limit = MaxTimelineLimit
	}
	if limit > store.MonitoringMaxTimelineRows {
		limit = store.MonitoringMaxTimelineRows
	}
	data, err := s.loadNodeData(ctx, p, eventID, 0)
	if err != nil {
		return nil, err
	}
	result, err := s.timelineItemsWithLimit(ctx, p, eventID, window, limit, data)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) timelineItemsWithLimit(ctx context.Context, p management.Principal, eventID string, window TimeWindow, limit int, data *nodeData) (*Timeline, error) {
	classes := make(map[string]string, len(data.rows))
	for _, row := range data.rows {
		classes[row.NodeID] = row.NodeClass
	}
	items := make([]TimelineItem, 0, 64)
	truncated := false
	eventRows, err := s.store.MonitoringEventRows(ctx, p.AllowedEvents(), eventID, window.From, window.To, limit)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if len(eventRows) >= limit {
		truncated = true
	}
	for _, row := range eventRows {
		item := TimelineItem{
			ID: "agent_event:" + row.NodeID + ":" + intString(row.RowID), At: row.At,
			Type: "agent_event", Source: "agent_event", Severity: defaultSeverity(row.Severity),
			NodeID: row.NodeID, NodeClass: classes[row.NodeID],
			Title:  "agent_event:" + row.Kind,
			Detail: map[string]any{"kind": row.Kind},
		}
		if details := boundedJSONObject(row.Details, 2048); details != nil {
			item.Detail["event"] = details
		}
		items = append(items, item)
	}
	configRows, err := s.store.MonitoringConfigChanges(ctx, p.AllowedEvents(), eventID, window.From, window.To, limit)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if len(configRows) >= limit {
		truncated = true
	}
	for _, row := range configRows {
		items = append(items, TimelineItem{
			ID: "config_change:" + row.NodeID + ":" + intString(row.EffectiveFrom), At: row.EffectiveFrom,
			Type: "config_change", Source: "config_change", Severity: "info",
			NodeID: row.NodeID, NodeClass: classes[row.NodeID], Title: "config_change:version",
			Detail: map[string]any{"config_version": row.ConfigVersion, "cadence_seconds": row.CadenceSeconds},
		})
	}
	epochRows, err := s.store.MonitoringEpochResets(ctx, p.AllowedEvents(), eventID, window.From, window.To, store.MonitoringMaxEpochRows)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if len(epochRows) >= store.MonitoringMaxEpochRows {
		truncated = true
	}
	for _, row := range epochRows {
		items = append(items, TimelineItem{
			ID: "monitor_epoch_reset:" + row.NodeID + ":" + row.SourceEpoch, At: row.FirstSeenAt,
			Type: "monitor_epoch_reset", Source: "monitor_epoch", Severity: "info",
			NodeID: row.NodeID, NodeClass: classes[row.NodeID], Title: "monitor_epoch_reset:new_epoch",
			Detail: map[string]any{"source_epoch": row.SourceEpoch},
		})
	}
	mappingRows, err := s.store.MonitoringMappingChanges(ctx, eventID, window.From, window.To, store.MonitoringMaxMappingChangeRows)
	if err != nil {
		return nil, mapStoreError(err)
	}
	for _, row := range mappingRows {
		items = append(items, TimelineItem{
			ID: "mapping_change:" + row.WindowsNodeID + ":" + intString(row.Version), At: row.EffectiveFrom,
			Type: "mapping_change", Source: "route_mapping", Severity: "info",
			NodeID: row.WindowsNodeID, NodeClass: classes[row.WindowsNodeID], Title: "mapping_change:new_version",
			Detail: map[string]any{"mapping_version": row.Version},
		})
	}
	for _, row := range data.rows {
		if row.RetiredAt != nil && *row.RetiredAt >= window.From && *row.RetiredAt <= window.To {
			items = append(items, TimelineItem{
				ID: "node_revoked:" + row.NodeID + ":" + intString(*row.RetiredAt), At: *row.RetiredAt,
				Type: "node_revoked", Source: "node_state", Severity: "warning",
				NodeID: row.NodeID, NodeClass: row.NodeClass, Title: "node_revoked:revoked",
				Detail: map[string]any{},
			})
		}
	}
	if window.To-window.From <= GapDerivationMaxRange {
		gaps, gapErr := s.store.MonitoringObservationGaps(ctx, p.AllowedEvents(), eventID, window.From, window.To, store.MonitoringMaxGapRows)
		if gapErr != nil {
			return nil, mapStoreError(gapErr)
		}
		if len(gaps) >= store.MonitoringMaxGapRows {
			truncated = true
		}
		for _, gap := range gaps {
			items = append(items, TimelineItem{
				ID: "observation_gap:" + gap.NodeID + ":" + intString(gap.NextBucket), At: gap.NextBucket,
				Type: "observation_gap", Source: "metrics_cadence", Severity: "warning", Derived: true,
				NodeID: gap.NodeID, NodeClass: classes[gap.NodeID], Title: "observation_gap:no_samples",
				Detail: map[string]any{
					"previous_bucket": gap.PreviousBucket, "next_bucket": gap.NextBucket,
					"gap_seconds": gap.GapSeconds, "precision": "900s",
				},
			})
		}
	}
	sortTimeline(items)
	total := len(items)
	if total > limit {
		items = items[:limit]
	}
	return &Timeline{Items: items, Total: total, Limit: limit,
		Truncated: truncated || total > limit, From: window.From, To: window.To}, nil
}

func defaultSeverity(severity string) string {
	switch severity {
	case "info", "warning", "critical":
		return severity
	default:
		return "info"
	}
}

func boundedJSONObject(raw string, maxBytes int) map[string]any {
	if raw == "" || len(raw) > maxBytes {
		return nil
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil
	}
	return value
}

func intString(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if store.IsInvalidArgument(err) {
		return ErrInvalidArgument
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrNodeUnknown
	}
	return ErrUnavailable
}

// GetTerminal is a nil-safe accessor used across the monitoring aggregation.
func (s *SnapshotView) GetTerminal() *TerminalView {
	if s == nil || s.ParseErr {
		return nil
	}
	return s.Terminal
}
