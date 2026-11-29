/**
 * UM-D monitoring API client (typed).
 *
 * The endpoints are GET-only on the authenticated Web plane; every response is
 * a bounded projection (no raw signed report bodies, keys or credentials). The
 * caller must pass an AbortSignal so navigation, event switches and session
 * changes can cancel in-flight reads.
 */

import { getJson } from './http'

export interface TimeWindow {
  from: number
  to: number
}

export interface EventRef {
  event_id: string
  display_name: string
  state: string
  created_at: number
  archived_at?: number | null
  purge_after?: number | null
  data_purged_at?: number | null
}

export interface AvailabilityView {
  system: string
  services: string
  protocols: string
  traffic: string
  clients: string
}

export interface SystemView {
  cpu_pct: number | null
  load1: number | null
  mem_total_bytes: number | null
  mem_used_bytes: number | null
  disk_total_bytes: number | null
  disk_used_bytes: number | null
  net_rx_bytes: number | null
  net_tx_bytes: number | null
}

export interface ServiceView {
  name: string
  state: string
}

export interface ProtocolView {
  kind: string
  inbound_tag: string
  state: string
  reason: string
  observed_at: number
}

export interface ClientSummaryView {
  device_ref: string
  active: number
  uplink_bytes: number
  downlink_bytes: number
  last_seen: number
}

export interface ClientsView {
  active: number | null
  tracked: number | null
  summaries: ClientSummaryView[]
}

export interface TerminalSelectionView {
  availability: string
  sampled_at: number
  route: string | null
  reason_code: string | null
}

export interface TerminalActiveView {
  availability: string
  sampled_at: number
  total: number | null
  by_route: Record<string, number | null>
}

export interface TerminalView {
  selection: TerminalSelectionView
  active_connections: TerminalActiveView
}

export interface SnapshotView {
  report_id: string
  collected_at: number
  agent_version: string
  agent_uptime_s: number
  host_os: string
  host_kernel: string
  host_arch: string
  counter_epoch: string
  availability: AvailabilityView
  system?: SystemView
  services: ServiceView[]
  protocols: ProtocolView[]
  clients?: ClientsView
  terminal?: TerminalView
  contract_revision?: number
  unavailable: boolean
}

export interface HostView {
  os: string
  kernel: string
  arch: string
}

export interface ServiceCounts {
  total: number
  active: number
  inactive: number
  failed: number
  unknown: number
}

export interface ProtocolCounts {
  total: number
  up: number
  down: number
  unknown: number
}

export interface StatusCounts {
  online: number
  stale: number
  offline: number
  never_reported: number
  revoked: number
  unknown: number
}

export interface NodeTotals {
  total: number
  linux_vps: number
  windows_terminal: number
  revoked: number
  retired: number
  derived_status: StatusCounts
}

export interface NodeRow {
  node_id: string
  event_id: string
  node_class: string
  state: string
  derived_status: string
  display_alias?: string
  created_at: number
  last_seen_at: number | null
  retired_at: number | null
  config_version: number | null
  cadence_seconds: number | null
  latest_snapshot_at: number | null
  latest_report_id?: string
  snapshot_age_seconds: number | null
  agent_version: string | null
  host?: HostView
  availability?: AvailabilityView
  system?: SystemView
  services?: ServiceCounts
  protocols?: ProtocolCounts
  terminal?: TerminalView
  active_connections: number | null
}

export interface Freshness {
  latest_report_at: number | null
  latest_snapshot_at: number | null
  latest_observed_at: number | null
  median_snapshot_age_seconds: number | null
}

export interface Coverage {
  total_nodes: number
  reported_in_window: number
  coverage_percent: number | null
  window_seconds: number
}

export interface SourceAvailability {
  source: string
  nodes: number
  ok: number
  partial: number
  unavailable: number
  unknown: number
}

export interface ServiceAggregate {
  name: string
  active: number
  inactive: number
  failed: number
  unknown: number
}

export interface ProtocolAggregate {
  kind: string
  inbound_tag: string
  up: number
  down: number
  unknown: number
}

export interface TrafficSummary {
  nodes_with_observation: number
  inbounds_observed: number
  epochs_seen: number
  latest_observed_at: number | null
  fresh: number
  stale: number
  unavailable: number
}

export interface RouteCounts {
  a_reality: number
  a_hy2: number
  b_reality: number
  b_hy2: number
  direct: number
  unknown: number
}

export interface WindowsSummary {
  nodes: number
  with_selection: number
  selection_unavailable: number
  no_selection: number
  selected: RouteCounts
  active: RouteCounts
  active_total: number | null
  active_unavailable_nodes: number
  route_unbound: number
  mismatch: number
  direct_nodes: number
  unknown_route_nodes: number
}

export interface Overview {
  event: EventRef
  generated_at: number
  /** Observation instant used for snapshot-derived panels (window end). */
  as_of: number
  /** Whether coverage/freshness are current-window or as-of the historical instant. */
  coverage_basis: 'current_window' | 'as_of'
  window?: TimeWindow
  nodes: NodeTotals
  freshness: Freshness
  coverage: Coverage
  sources: SourceAvailability[]
  services: ServiceAggregate[]
  protocols: ProtocolAggregate[]
  traffic: TrafficSummary
  windows: WindowsSummary
  recent_events: TimelineItem[]
}

export interface NodeList {
  nodes: NodeRow[]
  total: number
  limit: number
  offset: number
  totals: NodeTotals
}

export interface InboundTagView {
  inbound_tag: string
  kind: string
}

export interface ConfigHistoryView {
  config_version: number
  effective_from: number
  cadence_seconds: number
  sources: Record<string, boolean>
  expected_inbound_tags: InboundTagView[]
}

export interface NodeDetail {
  node: NodeRow
  snapshot: SnapshotView | null
  config_history: ConfigHistoryView[]
  as_of: number
  observation_at: number | null
  observation_age_seconds: number | null
  snapshot_is_historical: boolean
  /** False when the historical instant predates registration or follows revocation. */
  existed_at: boolean
}

export interface MetricPoint {
  at: number
  cpu_pct: number | null
  load1: number | null
  mem_used_bytes: number | null
  disk_used_bytes: number | null
  active_connections: number | null
  net_rx_bytes_total: number | null
  net_tx_bytes_total: number | null
  net_rx_rate_bps: number | null
  net_tx_rate_bps: number | null
  reset_before: boolean
  availability?: AvailabilityView
  /** Host counter epoch in force for this sample (from the snapshot stream). */
  counter_epoch?: string
}

export interface CounterEpochChange {
  at: number
  epoch: string
}

export interface MetricsHistory {
  node_id: string
  from: number
  to: number
  step_seconds: number
  points: MetricPoint[]
  truncated: boolean
  counter_epoch_changes: CounterEpochChange[]
}

export interface TimelineItem {
  id: string
  at: number
  type: string
  source: string
  severity: string
  derived: boolean
  node_id?: string
  node_class?: string
  title: string
  detail?: Record<string, unknown>
}

export interface Timeline {
  items: TimelineItem[]
  total: number
  limit: number
  truncated: boolean
  from: number
  to: number
}

export interface WindowsNode {
  node_id: string
  display_alias?: string
  derived_status: string
  last_seen_at: number | null
  latest_snapshot_at: number | null
  agent_version: string | null
  selection?: TerminalSelectionView
  active_connections?: TerminalActiveView
  selected_active_mismatch: boolean
  direct: boolean
  unknown_route: boolean
  route_unbound: boolean
  source_unavailable: boolean
  observation_at: number | null
  observation_age_seconds: number | null
  stale_observation: boolean
  existed_at: boolean
}

export interface WindowsWall {
  nodes: WindowsNode[]
  total: number
  limit: number
  offset: number
  summary: WindowsSummary
  as_of: number
}

export interface TopologyWindowsNode {
  node_id: string
  display_alias?: string
  derived_status: string
  selected_route: string | null
  selection_state: string
  active_by_route: RouteCounts
  active_total: number | null
  mapping_version: number
  resolved_routes: Record<string, string>
  unmapped_tokens: string[]
  selected_active_mismatch: boolean
  route_unbound: boolean
  observation_at: number | null
  observation_age_seconds: number | null
  stale_observation: boolean
  existed_at: boolean
  selection_sampled_at: number | null
  active_connections_sampled_at: number | null
  selection_mapping_version: number
  active_connections_mapping_version: number
}

export interface TopologyLinuxNode {
  node_id: string
  display_alias?: string
  derived_status: string
  roles: string[]
  referenced_by: number
}

export interface TopologyEdge {
  windows_node_id: string
  route_token: string
  linux_node_id: string
}

export interface TopologySummary {
  windows_nodes: number
  linux_nodes: number
  mapped: number
  unmapped: number
  route_unbound: number
  mismatch: number
}

export interface Topology {
  at: number
  windows: TopologyWindowsNode[]
  linux: TopologyLinuxNode[]
  edges: TopologyEdge[]
  summary: TopologySummary
}

export interface NodeQuery {
  eventId: string
  class?: string
  status?: string
  search?: string
  limit?: number
  offset?: number
}

function queryString(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === '') continue
    search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

export function fetchOverview(
  eventId: string,
  window: TimeWindow | null,
  signal: AbortSignal,
): Promise<Overview> {
  return getJson<Overview>(
    `/web/api/monitoring/overview${queryString({
      event_id: eventId,
      from: window?.from,
      to: window?.to,
    })}`,
    { signal },
  )
}

export function fetchNodes(query: NodeQuery, signal: AbortSignal): Promise<NodeList> {
  return getJson<NodeList>(
    `/web/api/monitoring/nodes${queryString({
      event_id: query.eventId,
      class: query.class,
      status: query.status,
      search: query.search,
      limit: query.limit,
      offset: query.offset,
    })}`,
    { signal },
  )
}

export function fetchNodeDetail(
  eventId: string,
  nodeId: string,
  at: number | null,
  signal: AbortSignal,
): Promise<NodeDetail> {
  return getJson<NodeDetail>(
    `/web/api/monitoring/nodes/${encodeURIComponent(nodeId)}${queryString({
      event_id: eventId,
      at: at && at > 0 ? at : undefined,
    })}`,
    { signal },
  )
}

export function fetchNodeMetrics(
  eventId: string,
  nodeId: string,
  window: TimeWindow,
  step: number,
  signal: AbortSignal,
): Promise<MetricsHistory> {
  return getJson<MetricsHistory>(
    `/web/api/monitoring/nodes/${encodeURIComponent(nodeId)}/metrics${queryString({
      event_id: eventId,
      from: window.from,
      to: window.to,
      step,
    })}`,
    { signal },
  )
}

export function fetchWindowsWall(
  query: { eventId: string; status?: string; search?: string; limit?: number; offset?: number; at?: number | null },
  signal: AbortSignal,
): Promise<WindowsWall> {
  return getJson<WindowsWall>(
    `/web/api/monitoring/windows${queryString({
      event_id: query.eventId,
      status: query.status,
      search: query.search,
      limit: query.limit,
      offset: query.offset,
      at: query.at && query.at > 0 ? query.at : undefined,
    })}`,
    { signal },
  )
}

export function fetchTopology(eventId: string, at: number | null, signal: AbortSignal): Promise<Topology> {
  return getJson<Topology>(
    `/web/api/monitoring/topology${queryString({ event_id: eventId, at: at ?? undefined })}`,
    { signal },
  )
}

export function fetchTimeline(
  eventId: string,
  window: TimeWindow,
  limit: number,
  signal: AbortSignal,
): Promise<Timeline> {
  return getJson<Timeline>(
    `/web/api/monitoring/timeline${queryString({
      event_id: eventId,
      from: window.from,
      to: window.to,
      limit,
    })}`,
    { signal },
  )
}
