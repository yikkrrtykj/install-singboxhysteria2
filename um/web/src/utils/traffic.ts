/**
 * Pure transforms for the UM-LT rev-7 traffic observations.
 *
 * These functions are the single place where traffic rows become chart series
 * and summaries; they implement the frozen consumption rules:
 * - bytes/second only (callers format units, incl. ×8 when rendering bits);
 * - no differencing of cumulative bytes (lower bounds are shown as `≥` values);
 * - a source_epoch change is a boundary (line break + marker), never a delta;
 * - `gap_before_seconds` beyond the sampling cadence breaks the line;
 * - `availability != ok` or `freshness == unavailable` means no current value;
 * - stale observations are never presented as current-normal observations;
 * - cross-node aggregation only when the sampling window, quality and freshness
 *   are compatible; otherwise per-node values + coverage are shown instead.
 */

import type { TrafficObservationState, TrafficPoint } from '@/api/traffic'
import { formatBytes, formatRateFromBytes } from '@/utils/format'

export interface TrafficSeriesPoint {
  at: number
  value: number | null
  observedAt: number
  epoch: string
  quality: string
  availability: string
  freshness: string
  gapBeforeSeconds: number | null
  epochChanged: boolean
  gapDetected: boolean
}

export interface TrafficSeries {
  key: string
  nodeId: string
  inboundTag: string
  kind: string
  points: TrafficSeriesPoint[]
  epochChanges: Array<{ at: number; epoch: string }>
  gaps: Array<{ at: number; gapSeconds: number }>
  latest: TrafficPoint | null
  cumulative: { uplink: number | null; downlink: number | null }
}

export type TrafficValue = 'uplink_rate' | 'downlink_rate' | 'uplink_lower_bound' | 'downlink_lower_bound'

export function trafficSeriesKey(point: Pick<TrafficPoint, 'node_id' | 'inbound_tag' | 'kind'>): string {
  return `${point.node_id}\u0000${point.inbound_tag}\u0000${point.kind}`
}

export function kindLabel(kind: string): string {
  switch (kind) {
    case 'reality':
      return 'Reality'
    case 'hysteria2':
      return 'Hysteria2'
    default:
      return kind || 'other'
  }
}

/** Latest observed-at row per (node,inbound,kind) series. */
export function latestPerSeries(points: TrafficPoint[]): Map<string, TrafficPoint> {
  const latest = new Map<string, TrafficPoint>()
  for (const point of points) {
    const key = trafficSeriesKey(point)
    const current = latest.get(key)
    if (!current || point.observed_at > current.observed_at ||
        (point.observed_at === current.observed_at && point.collected_at > current.collected_at)) {
      latest.set(key, point)
    }
  }
  return latest
}

export function observationByNode(observations: TrafficObservationState[] | undefined): Map<string, TrafficObservationState> {
  const map = new Map<string, TrafficObservationState>()
  for (const observation of observations ?? []) {
    const current = map.get(observation.node_id)
    if (!current || observation.observed_at > current.observed_at) {
      map.set(observation.node_id, observation)
    }
  }
  return map
}

/** True when the point represents a usable observation value. */
export function pointIsUsable(point: TrafficPoint): boolean {
  return point.availability === 'ok' && point.freshness !== 'unavailable'
}

/** True when the observation state represents a current-normal observation. */
export function observationIsCurrent(state: TrafficObservationState | undefined): boolean {
  return Boolean(state && state.availability === 'ok' && state.freshness === 'fresh')
}

function valueOf(point: TrafficPoint, value: TrafficValue): number | null {
  switch (value) {
    case 'uplink_rate':
      return point.uplink_observed_rate_bps
    case 'downlink_rate':
      return point.downlink_observed_rate_bps
    case 'uplink_lower_bound':
      return point.uplink_observed_lower_bound_bytes
    case 'downlink_lower_bound':
      return point.downlink_observed_lower_bound_bytes
    default:
      return null
  }
}

/**
 * Build one ordered, gap/epoch-aware series from raw history rows.
 *
 * - rows are sorted by observed_at and duplicate instants keep the newest
 *   collected_at row;
 * - source_epoch changes and sampling gaps break the line (value null at the
 *   boundary sample) and are surfaced as markers;
 * - unusable rows become null, never zero.
 */
export function buildTrafficSeries(
  points: TrafficPoint[],
  value: TrafficValue,
  options: { key?: string; stepSeconds?: number } = {},
): TrafficSeries {
  const sorted = [...points].sort((a, b) => {
    if (a.observed_at !== b.observed_at) return a.observed_at - b.observed_at
    return a.collected_at - b.collected_at
  })
  const deduped: TrafficPoint[] = []
  for (const point of sorted) {
    const last = deduped[deduped.length - 1]
    if (last && last.observed_at === point.observed_at) {
      deduped[deduped.length - 1] = point
      continue
    }
    deduped.push(point)
  }
  const deltas: number[] = []
  for (let i = 1; i < deduped.length; i += 1) {
    const delta = deduped[i].observed_at - deduped[i - 1].observed_at
    if (delta > 0) deltas.push(delta)
  }
  deltas.sort((a, b) => a - b)
  const medianDelta = deltas.length > 0 ? deltas[Math.floor(deltas.length / 2)] : 0
  const step = options.stepSeconds && options.stepSeconds > 0 ? options.stepSeconds : medianDelta
  const gapThreshold = Math.max(180, step * 3)

  const epochChanges: Array<{ at: number; epoch: string }> = []
  const gaps: Array<{ at: number; gapSeconds: number }> = []
  const seriesPoints: TrafficSeriesPoint[] = []
  let previous: TrafficPoint | null = null
  for (const point of deduped) {
    let epochChanged = false
    let gapDetected = false
    if (previous) {
      if (point.source_epoch !== previous.source_epoch) {
        epochChanged = true
        epochChanges.push({ at: point.observed_at, epoch: point.source_epoch })
      } else if (point.gap_before_seconds !== null && point.gap_before_seconds > gapThreshold) {
        gapDetected = true
        gaps.push({ at: point.observed_at, gapSeconds: point.gap_before_seconds })
      }
    }
    const usable = pointIsUsable(point)
    const rawValue = usable ? valueOf(point, value) : null
    seriesPoints.push({
      at: point.observed_at,
      value: epochChanged || gapDetected ? null : rawValue,
      observedAt: point.observed_at,
      epoch: point.source_epoch,
      quality: point.quality,
      availability: point.availability,
      freshness: point.freshness,
      gapBeforeSeconds: point.gap_before_seconds,
      epochChanged,
      gapDetected,
    })
    previous = point
  }
  const latest = deduped.length > 0 ? deduped[deduped.length - 1] : null
  return {
    key: options.key ?? (deduped[0] ? trafficSeriesKey(deduped[0]) : ''),
    nodeId: deduped[0]?.node_id ?? '',
    inboundTag: deduped[0]?.inbound_tag ?? '',
    kind: deduped[0]?.kind ?? '',
    points: seriesPoints,
    epochChanges,
    gaps,
    latest,
    cumulative: {
      uplink: latest?.uplink_observed_lower_bound_bytes ?? null,
      downlink: latest?.downlink_observed_lower_bound_bytes ?? null,
    },
  }
}

/** Group raw history rows per (node,inbound,kind) and build series. */
export function groupTrafficSeries(
  points: TrafficPoint[],
  value: TrafficValue,
  options: { stepSeconds?: number } = {},
): TrafficSeries[] {
  const groups = new Map<string, TrafficPoint[]>()
  for (const point of points) {
    const key = trafficSeriesKey(point)
    const list = groups.get(key) ?? []
    list.push(point)
    groups.set(key, list)
  }
  return [...groups.entries()]
    .map(([key, list]) => buildTrafficSeries(list, value, { key, stepSeconds: options.stepSeconds }))
    .sort((a, b) => {
      if (a.kind !== b.kind) return a.kind.localeCompare(b.kind)
      return a.inboundTag.localeCompare(b.inboundTag)
    })
}

/** Display state for one observation: current-normal / stale / unavailable. */
export type TrafficState = 'ok' | 'stale' | 'unavailable' | 'unknown'

export function trafficState(point: TrafficPoint | null, state: TrafficObservationState | undefined): TrafficState {
  if (!point) return 'unavailable'
  if (point.availability !== 'ok' || point.freshness === 'unavailable' || (state && state.freshness === 'unavailable')) {
    return 'unavailable'
  }
  if (point.freshness === 'stale' || state?.freshness === 'stale') return 'stale'
  if (!state) return 'unknown'
  return state.freshness === 'fresh' ? 'ok' : 'stale'
}

/**
 * The history endpoint returns points (no separate observation objects). Build
 * the equivalent observation state from each series' newest bounded row so a
 * historical panel can label freshness/quality and aggregate honestly instead of
 * degrading fresh rows to "unknown".
 */
export function observationStateFromPoints(points: TrafficPoint[]): TrafficObservationState[] {
  return [...latestPerSeries(points).values()].map((point) => ({
    event_id: point.event_id,
    node_id: point.node_id,
    source_epoch: point.source_epoch,
    sequence: point.sequence,
    observed_at: point.observed_at,
    collected_at: point.collected_at,
    availability: point.availability,
    freshness: point.freshness,
    active_connections: point.active_connections,
    // No fabricated window: raw rows carry the producer's real value; older
    // bucket rows are genuinely unknown (null) and aggregation is blocked with
    // an explicit reason.
    rate_window_seconds: point.rate_window_seconds,
    counter_scope: point.counter_scope,
    exactness: point.exactness,
  }))
}

/** Per-node/per-inbound summary for the VPS detail page. */
export interface TrafficInboundSummary {
  key: string
  nodeId: string
  inboundTag: string
  kind: string
  state: TrafficState
  observedAt: number | null
  ageSeconds: number | null
  rateWindowSeconds: number | null
  activeConnections: number | null
  uplinkRateBps: number | null
  downlinkRateBps: number | null
  uplinkLowerBoundBytes: number | null
  downlinkLowerBoundBytes: number | null
  sourceEpoch: string
  quality: string
  exactness: string
  counterScope: string
  sequence: number | null
}

export function summarizeNodeTraffic(
  points: TrafficPoint[],
  observations: TrafficObservationState[] | undefined,
  now: number,
): TrafficInboundSummary[] {
  const states = observationByNode(observations)
  const latest = latestPerSeries(points)
  return [...latest.entries()]
    .map(([key, point]) => {
      const state = states.get(point.node_id)
      const stateValue = trafficState(point, state)
      const observedAt = point.observed_at > 0 ? point.observed_at : null
      return {
        key,
        nodeId: point.node_id,
        inboundTag: point.inbound_tag,
        kind: point.kind,
        state: stateValue,
        observedAt,
        ageSeconds: observedAt ? Math.max(0, now - observedAt) : null,
        rateWindowSeconds: state?.rate_window_seconds ?? null,
        activeConnections: point.active_connections,
        uplinkRateBps: stateValue === 'ok' || stateValue === 'stale' ? point.uplink_observed_rate_bps : null,
        downlinkRateBps: stateValue === 'ok' || stateValue === 'stale' ? point.downlink_observed_rate_bps : null,
        uplinkLowerBoundBytes: point.uplink_observed_lower_bound_bytes,
        downlinkLowerBoundBytes: point.downlink_observed_lower_bound_bytes,
        sourceEpoch: point.source_epoch,
        quality: point.quality,
        exactness: point.exactness,
        counterScope: point.counter_scope,
        sequence: point.sequence > 0 ? point.sequence : null,
      }
    })
    .sort((a, b) => {
      if (a.kind !== b.kind) return a.kind.localeCompare(b.kind)
      return a.inboundTag.localeCompare(b.inboundTag)
    })
}

/** One per-node row for the event overview traffic coverage/drilldown table. */
export interface NodeTrafficSummary {
  nodeId: string
  inbounds: TrafficInboundSummary[]
  state: TrafficState
  newestObservedAt: number | null
  newestAgeSeconds: number | null
}

export function summarizeEventTraffic(
  points: TrafficPoint[],
  observations: TrafficObservationState[] | undefined,
  now: number,
): NodeTrafficSummary[] {
  const byNode = new Map<string, TrafficPoint[]>()
  for (const point of points) {
    const list = byNode.get(point.node_id) ?? []
    list.push(point)
    byNode.set(point.node_id, list)
  }
  const summaries: NodeTrafficSummary[] = []
  for (const [nodeId, nodePoints] of byNode.entries()) {
    const inbounds = summarizeNodeTraffic(nodePoints, observations, now)
    const newest = inbounds.reduce<number | null>((acc, item) => {
      if (item.observedAt === null) return acc
      return acc === null || item.observedAt > acc ? item.observedAt : acc
    }, null)
    let state: TrafficState = 'unavailable'
    if (inbounds.some((item) => item.state === 'ok')) state = 'ok'
    else if (inbounds.some((item) => item.state === 'stale')) state = 'stale'
    else if (inbounds.length > 0) state = 'unavailable'
    summaries.push({
      nodeId,
      inbounds,
      state,
      newestObservedAt: newest,
      newestAgeSeconds: newest === null ? null : Math.max(0, now - newest),
    })
  }
  return summaries.sort((a, b) => a.nodeId.localeCompare(b.nodeId))
}

export interface AggregateRate {
  kind: string
  inboundTag: string
  nodes: number
  uplinkRateBps: number
  downlinkRateBps: number
  /** Always a lower bound: the sum of per-node observed lower-bound rates. */
  lowerBound: true
  rateWindowSeconds: number | null
  newestObservedAt: number
  oldestObservedAt: number
}

export interface EventTrafficAggregation {
  aggregates: AggregateRate[]
  /** Why no aggregate could be computed for some series. */
  aggregateBlocked: string[]
  totalNodes: number
  nodesWithObservation: number
  freshNodes: number
  staleNodes: number
  unavailableNodes: number
}

/**
 * Cross-node aggregation is only allowed when every contributing observation is
 * current/fresh, quality lower_bound, and sampled inside the same window with
 * the same rate_window_seconds. Otherwise this returns no aggregate for that
 * inbound and the UI shows per-node values + coverage.
 */
export function aggregateEventTraffic(
  summaries: NodeTrafficSummary[],
  observations: TrafficObservationState[] | undefined,
  maxSkewSeconds = 90,
): EventTrafficAggregation {
  const states = observationByNode(observations)
  const result: EventTrafficAggregation = {
    aggregates: [],
    aggregateBlocked: [],
    totalNodes: summaries.length,
    nodesWithObservation: 0,
    freshNodes: 0,
    staleNodes: 0,
    unavailableNodes: 0,
  }
  for (const summary of summaries) {
    if (summary.inbounds.length > 0) result.nodesWithObservation += 1
    if (summary.state === 'ok') result.freshNodes += 1
    else if (summary.state === 'stale') result.staleNodes += 1
    else result.unavailableNodes += 1
  }
  const groups = new Map<string, TrafficInboundSummary[]>()
  for (const summary of summaries) {
    for (const inbound of summary.inbounds) {
      const key = `${inbound.kind}\u0000${inbound.inboundTag}`
      const list = groups.get(key) ?? []
      list.push(inbound)
      groups.set(key, list)
    }
  }
  for (const [key, list] of groups.entries()) {
    const [kind, inboundTag] = key.split('\u0000')
    const windowValue = states.get(list[0].nodeId)?.rate_window_seconds ?? null
    if (list.some((item) => item.state !== 'ok')) {
      result.aggregateBlocked.push(`${kind}/${inboundTag}: 存在非 fresh/ok 观测`)
      continue
    }
    if (list.some((item) => item.quality !== 'lower_bound')) {
      result.aggregateBlocked.push(`${kind}/${inboundTag}: 观测质量不是 lower_bound`)
      continue
    }
    const windows = new Set(list.map((item) => states.get(item.nodeId)?.rate_window_seconds ?? null))
    if (windows.size !== 1 || windows.has(null)) {
      result.aggregateBlocked.push(
        windows.has(null)
          ? `${kind}/${inboundTag}: 采样窗口未知（历史行未提供），不做跨节点合计`
          : `${kind}/${inboundTag}: 采样窗口不一致`,
      )
      continue
    }
    const observedAts = list.map((item) => item.observedAt ?? 0)
    const newest = Math.max(...observedAts)
    const oldest = Math.min(...observedAts)
    // Compatible means the observation instants fit inside the same measuring
    // window; a 90 s cap is only an absolute fallback.
    const allowedSkew = Math.min(maxSkewSeconds, windowValue ?? maxSkewSeconds)
    if (newest - oldest > allowedSkew) {
      result.aggregateBlocked.push(`${kind}/${inboundTag}: 各节点观测时间跨度 ${newest - oldest}s 超出采样窗口 ${allowedSkew}s`)
      continue
    }
    const upSum = list.reduce((acc, item) => acc + (item.uplinkRateBps ?? 0), 0)
    const downSum = list.reduce((acc, item) => acc + (item.downlinkRateBps ?? 0), 0)
    result.aggregates.push({
      kind,
      inboundTag,
      nodes: list.length,
      uplinkRateBps: upSum,
      downlinkRateBps: downSum,
      lowerBound: true,
      rateWindowSeconds: [...windows][0] ?? null,
      newestObservedAt: newest,
      oldestObservedAt: oldest,
    })
  }
  result.aggregates.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind.localeCompare(b.kind)
    return a.inboundTag.localeCompare(b.inboundTag)
  })
  return result
}

/** Coverage of the event's node inventory by rev-7 observations. */
export interface TrafficCoverage {
  reported: number
  total: number
  percent: number | null
}

export function trafficCoverage(
  summaries: NodeTrafficSummary[],
  eventNodeTotal: number | null | undefined,
): TrafficCoverage {
  const total = typeof eventNodeTotal === 'number' && eventNodeTotal > 0 ? eventNodeTotal : summaries.length
  const reported = summaries.filter((summary) => summary.inbounds.length > 0).length
  return {
    reported,
    total,
    percent: total > 0 ? Math.round((reported / total) * 1000) / 10 : null,
  }
}

/** Human labels for lower-bound values; never call these exact totals. */
export function formatLowerBoundBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return `≥ ${formatBytes(value)}`
}

export function formatObservedRate(value: number | null | undefined, unit: 'bytes' | 'bits' = 'bytes'): string {
  if (value === null || value === undefined) return '—'
  return formatRateFromBytes(value, unit)
}
