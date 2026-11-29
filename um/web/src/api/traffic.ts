/**
 * UM-LT rev-7 normalized traffic API client (`/web/api/traffic/*`).
 *
 * Canonical units (frozen contract): `*_observed_rate_bps` are BYTES per second,
 * `*_observed_lower_bound_bytes` are cumulative observation-epoch lower bounds,
 * and `observed_at` is the traffic clock. Nothing here converts or summarizes
 * across epochs; the UI must keep lower bounds labelled and non-exact.
 */

import { getJson } from './http'

export interface TrafficPoint {
  event_id: string
  node_id: string
  inbound_tag: string
  kind: string
  observed_at: number
  collected_at: number
  availability: string
  freshness: string
  quality: string
  source_epoch: string
  sequence: number
  counter_scope: string
  exactness: string
  active_connections: number
  uplink_observed_lower_bound_bytes: number | null
  downlink_observed_lower_bound_bytes: number | null
  uplink_observed_rate_bps: number | null
  downlink_observed_rate_bps: number | null
  /** Producer's real rate window; null for older bucket rows that never stored it. */
  rate_window_seconds: number | null
  gap_before_seconds: number | null
}

export interface TrafficObservationState {
  event_id: string
  node_id: string
  source_epoch: string
  sequence: number
  observed_at: number
  collected_at: number
  availability: string
  freshness: string
  active_connections: number | null
  rate_window_seconds: number | null
  counter_scope: string
  exactness: string
}

export interface TrafficResponse {
  points: TrafficPoint[]
  observations?: TrafficObservationState[]
  truncated: boolean
  limit: number
  from: number | null
  to: number | null
}

export interface TrafficQueryBase {
  eventId?: string
  nodeId?: string
  inboundTag?: string
  kind?: string
  limit?: number
}

export interface TrafficHistoryQuery extends TrafficQueryBase {
  from: number
  to: number
  stepSeconds?: number
}

export const TRAFFIC_MAX_RANGE_SECONDS = 30 * 24 * 60 * 60
export const TRAFFIC_MAX_LIMIT = 2000
export const TRAFFIC_DEFAULT_LIMIT = 2000

function qs(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === '') continue
    search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

function baseParams(query: TrafficQueryBase): Record<string, string | number | undefined> {
  return {
    event_id: query.eventId,
    node_id: query.nodeId,
    inbound_tag: query.inboundTag,
    kind: query.kind,
    limit: query.limit ?? TRAFFIC_DEFAULT_LIMIT,
  }
}

export function fetchTrafficLatest(query: TrafficQueryBase, signal: AbortSignal): Promise<TrafficResponse> {
  return getJson<TrafficResponse>(`/web/api/traffic/latest${qs(baseParams(query))}`, { signal })
}

export function fetchTrafficHistory(query: TrafficHistoryQuery, signal: AbortSignal): Promise<TrafficResponse> {
  if (query.to <= query.from) return Promise.reject(new Error('invalid traffic history range'))
  if (query.to - query.from > TRAFFIC_MAX_RANGE_SECONDS) {
    return Promise.reject(new Error('traffic history range exceeds 30 days'))
  }
  return getJson<TrafficResponse>(
    `/web/api/traffic/history${qs({
      ...baseParams(query),
      from: query.from,
      to: query.to,
      step_seconds: query.stepSeconds,
    })}`,
    { signal },
  )
}
