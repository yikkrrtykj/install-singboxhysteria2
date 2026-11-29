import { describe, expect, it, vi, afterEach } from 'vitest'
import {
  aggregateEventTraffic,
  buildTrafficSeries,
  formatLowerBoundBytes,
  formatObservedRate,
  groupTrafficSeries,
  latestPerSeries,
  summarizeEventTraffic,
  summarizeNodeTraffic,
  observationStateFromPoints,
  trafficCoverage,
  trafficSeriesKey,
  type TrafficInboundSummary,
} from './traffic'
import type { TrafficObservationState, TrafficPoint } from '@/api/traffic'
import { fetchTrafficHistory, fetchTrafficLatest } from '@/api/traffic'

const eventId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const nodeA = '11111111-1111-4111-8111-111111111111'
const nodeB = '22222222-2222-4222-8222-222222222222'

function point(overrides: Partial<TrafficPoint>): TrafficPoint {
  return {
    event_id: eventId,
    node_id: nodeA,
    inbound_tag: 'vless-in',
    kind: 'reality',
    observed_at: 1000,
    collected_at: 1001,
    availability: 'ok',
    freshness: 'fresh',
    quality: 'lower_bound',
    source_epoch: 'abababababababababababababababab',
    sequence: 1,
    counter_scope: 'observation_epoch',
    exactness: 'lower_bound',
    active_connections: 1,
    uplink_observed_lower_bound_bytes: 1000,
    downlink_observed_lower_bound_bytes: 2000,
    uplink_observed_rate_bps: 10,
    downlink_observed_rate_bps: 20,
    rate_window_seconds: 60,
    gap_before_seconds: null,
    ...overrides,
  }
}

function state(overrides: Partial<TrafficObservationState>): TrafficObservationState {
  return {
    event_id: eventId,
    node_id: nodeA,
    source_epoch: 'abababababababababababababababab',
    sequence: 1,
    observed_at: 1000,
    collected_at: 1001,
    availability: 'ok',
    freshness: 'fresh',
    active_connections: 2,
    rate_window_seconds: 60,
    counter_scope: 'observation_epoch',
    exactness: 'lower_bound',
    ...overrides,
  }
}

describe('traffic series transform', () => {
  it('sorts out-of-order rows and keeps the newest row for duplicate timestamps', () => {
    const series = buildTrafficSeries(
      [
        point({ observed_at: 300, collected_at: 301, uplink_observed_rate_bps: 30 }),
        point({ observed_at: 100, collected_at: 101, uplink_observed_rate_bps: 10 }),
        point({ observed_at: 200, collected_at: 201, uplink_observed_rate_bps: 20 }),
        point({ observed_at: 200, collected_at: 205, uplink_observed_rate_bps: 25 }),
      ],
      'uplink_rate',
    )
    expect(series.points.map((item) => item.at)).toEqual([100, 200, 300])
    expect(series.points[1].value).toBe(25)
    expect(series.points[0].value).toBe(10)
  })

  it('breaks the line at a source-epoch change and records the marker', () => {
    const series = buildTrafficSeries(
      [
        point({ observed_at: 100, uplink_observed_rate_bps: 10 }),
        point({ observed_at: 200, source_epoch: 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd', uplink_observed_rate_bps: 99 }),
        point({ observed_at: 300, source_epoch: 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd', uplink_observed_rate_bps: 30 }),
      ],
      'uplink_rate',
    )
    expect(series.points[1].value).toBeNull()
    expect(series.points[1].epochChanged).toBe(true)
    expect(series.points[2].value).toBe(30)
    expect(series.epochChanges).toEqual([{ at: 200, epoch: 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd' }])
  })

  it('breaks the line on gaps beyond the cadence and records the gap', () => {
    const series = buildTrafficSeries(
      [
        point({ observed_at: 100, uplink_observed_rate_bps: 10 }),
        point({ observed_at: 100 + 2000, gap_before_seconds: 2000, uplink_observed_rate_bps: 99 }),
      ],
      'uplink_rate',
      { stepSeconds: 60 },
    )
    expect(series.points[1].value).toBeNull()
    expect(series.points[1].gapDetected).toBe(true)
    expect(series.gaps).toEqual([{ at: 2100, gapSeconds: 2000 }])
  })

  it('keeps sub-threshold gaps as a continuous observation', () => {
    const series = buildTrafficSeries(
      [
        point({ observed_at: 100, uplink_observed_rate_bps: 10 }),
        point({ observed_at: 220, gap_before_seconds: 120, uplink_observed_rate_bps: 12 }),
      ],
      'uplink_rate',
      { stepSeconds: 60 },
    )
    expect(series.points[1].value).toBe(12)
  })

  it('never turns unavailable/stale observations into zero', () => {
    const series = buildTrafficSeries(
      [
        point({ observed_at: 100, uplink_observed_rate_bps: 10 }),
        point({ observed_at: 200, availability: 'unavailable', uplink_observed_rate_bps: 0 }),
        point({ observed_at: 300, freshness: 'unavailable', uplink_observed_rate_bps: null }),
      ],
      'uplink_rate',
    )
    expect(series.points[1].value).toBeNull()
    expect(series.points[2].value).toBeNull()
    expect(series.cumulative.uplink).toBe(1000)
  })

  it('groups per inbound/kind and exposes cumulative lower bounds', () => {
    const series = groupTrafficSeries(
      [
        point({ observed_at: 100 }),
        point({ inbound_tag: 'hy2-in', kind: 'hysteria2', observed_at: 100, uplink_observed_lower_bound_bytes: 777 }),
        point({ node_id: nodeB, observed_at: 100 }),
      ],
      'uplink_rate',
    )
    const keys = series.map((item) => trafficSeriesKey({ node_id: item.nodeId, inbound_tag: item.inboundTag, kind: item.kind }))
    expect(new Set(keys).size).toBe(3)
    const hy2 = series.find((item) => item.kind === 'hysteria2')
    expect(hy2?.cumulative.uplink).toBe(777)
    expect(hy2?.latest?.kind).toBe('hysteria2')
  })

  it('latestPerSeries picks maximum observed_at, not array order', () => {
    const latest = latestPerSeries([
      point({ observed_at: 500, uplink_observed_rate_bps: 50 }),
      point({ observed_at: 100, uplink_observed_rate_bps: 10 }),
    ])
    expect(latest.get(trafficSeriesKey(point({})))?.uplink_observed_rate_bps).toBe(50)
  })
})

describe('traffic summaries', () => {
  it('marks stale and unavailable observations without showing them as current-normal', () => {
    const now = 2000
    const summaries = summarizeNodeTraffic(
      [
        point({ observed_at: 1000, freshness: 'stale' }),
        point({ inbound_tag: 'hy2-in', kind: 'hysteria2', observed_at: 1500, availability: 'unavailable' }),
      ],
      [state({ observed_at: 1000, freshness: 'stale' })],
      now,
    )
    const reality = summaries.find((item) => item.kind === 'reality')
    const hy2 = summaries.find((item) => item.kind === 'hysteria2')
    expect(reality?.state).toBe('stale')
    // stale observations may still be shown as stale values, but never as fresh
    expect(reality?.uplinkRateBps).toBe(10)
    expect(reality?.ageSeconds).toBe(1000)
    expect(hy2?.state).toBe('unavailable')
    expect(hy2?.uplinkRateBps).toBeNull()
  })

  it('keeps nodes and inbounds separate for the event overview', () => {
    const summaries = summarizeEventTraffic(
      [
        point({ observed_at: 1000 }),
        point({ node_id: nodeB, inbound_tag: 'hy2-in', kind: 'hysteria2', observed_at: 1000 }),
      ],
      [state({ observed_at: 1000 })],
      2000,
    )
    expect(summaries.map((item) => item.nodeId)).toEqual([nodeA, nodeB])
    expect(summaries[1].inbounds[0].kind).toBe('hysteria2')
  })

  it('aggregates rates only when quality/freshness/window/skew are compatible', () => {
    const now = 2000
    const points = [point({ observed_at: 1000 }), point({ node_id: nodeB, observed_at: 1010 })]
    const observations = [
      state({ node_id: nodeA, observed_at: 1000 }),
      state({ node_id: nodeB, observed_at: 1010 }),
    ]
    const summaries = summarizeEventTraffic(points, observations, now)
    const aggregate = aggregateEventTraffic(summaries, observations)
    expect(aggregate.aggregates).toHaveLength(1)
    expect(aggregate.aggregates[0].nodes).toBe(2)
    expect(aggregate.aggregates[0].uplinkRateBps).toBe(20)
    expect(aggregate.aggregates[0].lowerBound).toBe(true)
    expect(aggregate.aggregateBlocked).toEqual([])

    // One stale node blocks aggregation: per-node values + coverage only.
    const staleSummaries = summarizeEventTraffic(points, observations, now).map((summary) =>
      summary.nodeId === nodeB
        ? { ...summary, state: 'stale' as const, inbounds: summary.inbounds.map((item) => ({ ...item, state: 'stale' as const })) }
        : summary,
    )
    const blocked = aggregateEventTraffic(staleSummaries, observations)
    expect(blocked.aggregates).toEqual([])
    expect(blocked.aggregateBlocked.join(' ')).toContain('非 fresh/ok')
  })

  it('blocks aggregation when sampling windows differ or nodes are skewed', () => {
    const points = [point({ observed_at: 1000 }), point({ node_id: nodeB, observed_at: 1300 })]
    const observations = [
      state({ node_id: nodeA, observed_at: 1000, rate_window_seconds: 60 }),
      state({ node_id: nodeB, observed_at: 1300, rate_window_seconds: 120 }),
    ]
    const summaries = summarizeEventTraffic(points, observations, 2000)
    const aggregate = aggregateEventTraffic(summaries, observations)
    expect(aggregate.aggregates).toEqual([])
    expect(aggregate.aggregateBlocked.join(' ')).toMatch(/采样窗口|相差/)
  })

  it('labels lower-bound values explicitly', () => {
    expect(formatLowerBoundBytes(512)).toBe('≥ 512 B')
    expect(formatLowerBoundBytes(null)).toBe('—')
    expect(formatObservedRate(125000, 'bits')).toBe('1.00 Mbit/s')
    expect(formatObservedRate(1024)).toBe('1.00 KiB/s')
  })
})

describe('traffic api client', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('requests the bounded latest endpoint with filters', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ points: [], truncated: false, limit: 2000, from: null, to: null }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    const controller = new AbortController()
    await fetchTrafficLatest({ eventId, nodeId: nodeA, inboundTag: 'vless-in', kind: 'reality' }, controller.signal)
    const url = String(fetchMock.mock.calls[0][0])
    expect(url).toContain('/web/api/traffic/latest?')
    expect(url).toContain(`event_id=${eventId}`)
    expect(url).toContain(`node_id=${nodeA}`)
    expect(url).toContain('inbound_tag=vless-in')
    expect(url).toContain('kind=reality')
    expect(url).toContain('limit=2000')
  })

  it('requests history with an explicit from/to and optional step', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ points: [], truncated: true, limit: 2000, from: 1, to: 2 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    await fetchTrafficHistory({ eventId, from: 100, to: 200, stepSeconds: 900 }, new AbortController().signal)
    const url = String(fetchMock.mock.calls[0][0])
    expect(url).toContain('/web/api/traffic/history?')
    expect(url).toContain('from=100')
    expect(url).toContain('to=200')
    expect(url).toContain('step_seconds=900')
  })

  it('rejects unbounded history ranges client-side', async () => {
    await expect(
      fetchTrafficHistory({ eventId, from: 0, to: 31 * 24 * 3600 }, new AbortController().signal),
    ).rejects.toThrow(/30 days/)
  })
})

// keep the imported summary type referenced for type checking of fixtures
const _fixture: TrafficInboundSummary | null = null
void _fixture


describe('traffic coverage and aggregation compatibility', () => {
  function point(overrides: Partial<TrafficPoint>): TrafficPoint {
    return {
      node_id: 'node-a',
      event_id: 'event',
      kind: 'reality',
      inbound_tag: 'vless-in',
      observed_at: 1000,
      collected_at: 1001,
      availability: 'ok',
      freshness: 'fresh',
      quality: 'lower_bound',
      source_epoch: 'epoch-a',
      sequence: 1,
      counter_scope: 'observation_epoch',
      exactness: 'lower_bound',
      active_connections: 2,
      uplink_observed_lower_bound_bytes: 100,
      downlink_observed_lower_bound_bytes: 200,
      uplink_observed_rate_bps: 1024,
      downlink_observed_rate_bps: 2048,
      rate_window_seconds: 60,
      gap_before_seconds: null,
      ...overrides,
    }
  }
  function observation(overrides: Partial<TrafficObservationState>): TrafficObservationState {
    return {
      event_id: 'event',
      node_id: 'node-a',
      source_epoch: 'epoch-a',
      sequence: 1,
      observed_at: 1000,
      collected_at: 1001,
      availability: 'ok',
      freshness: 'fresh',
      active_connections: 2,
      rate_window_seconds: 60,
      counter_scope: 'observation_epoch',
      exactness: 'lower_bound',
      ...overrides,
    }
  }

  it('coverage uses the event node total, never the reporting-node count', () => {
    const summaries = summarizeEventTraffic([point({})], [observation({})], 1100)
    expect(trafficCoverage(summaries, 10)).toEqual({ reported: 1, total: 10, percent: 10 })
    expect(trafficCoverage(summaries, 0).total).toBe(1)
  })

  it('does not aggregate observations whose spread exceeds the measuring window', () => {
    const observations = [
      observation({ node_id: 'node-a', observed_at: 1000 }),
      observation({ node_id: 'node-b', observed_at: 1090 }),
    ] as TrafficObservationState[]
    const points = [
      point({ node_id: 'node-a', observed_at: 1000 }),
      point({ node_id: 'node-b', observed_at: 1090 }),
    ]
    const result = aggregateEventTraffic(summarizeEventTraffic(points, observations, 1100), observations)
    // 90 s spread > 60 s rate window: incompatible, so no event-level total.
    expect(result.aggregates).toHaveLength(0)
    expect(result.aggregateBlocked.join(' ')).toContain('采样窗口')
  })

  it('synthesizes usable observation state from bounded history points', () => {
    const points = [point({ observed_at: 5000, collected_at: 5001 })]
    const observations = observationStateFromPoints(points)
    expect(observations).toHaveLength(1)
    expect(observations[0].freshness).toBe('fresh')
    const summaries = summarizeEventTraffic(points, observations, 5000)
    expect(summaries[0].inbounds[0].state).toBe('ok')
    expect(summaries[0].inbounds[0].uplinkRateBps).toBe(1024)
    expect(summaries[0].state).toBe('ok')
    const aggregate = aggregateEventTraffic(summaries, observations)
    expect(aggregate.aggregates.length).toBeGreaterThan(0)
    expect(aggregate.aggregateBlocked).toHaveLength(0)
  })


  it('uses the real 5 s and 60 s windows without fabrication', () => {
    const fast = [point({ observed_at: 5000, collected_at: 5001, rate_window_seconds: 5 })]
    const fastObs = observationStateFromPoints(fast)
    expect(fastObs[0].rate_window_seconds).toBe(5)
    expect(observationStateFromPoints([point({ rate_window_seconds: 60 })])[0].rate_window_seconds).toBe(60)
  })

  it('reports unknown windows honestly and blocks aggregation', () => {
    const unknown = [point({ observed_at: 5000, collected_at: 5001, rate_window_seconds: null })]
    const observations = observationStateFromPoints(unknown)
    expect(observations[0].rate_window_seconds).toBeNull()
    const summaries = summarizeEventTraffic(unknown, observations, 5000)
    expect(summaries[0].inbounds[0].state).toBe('ok')
    expect(summaries[0].inbounds[0].rateWindowSeconds).toBeNull()
    const aggregate = aggregateEventTraffic(summaries, observations)
    expect(aggregate.aggregates).toHaveLength(0)
    expect(aggregate.aggregateBlocked.join(' ')).toContain('采样窗口未知')
  })
})

