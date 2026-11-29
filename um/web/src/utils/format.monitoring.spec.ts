import { describe, expect, it } from 'vitest'
import {
  formatAge,
  formatBytes,
  formatDuration,
  formatEpoch,
  formatNumber,
  formatPercent,
  formatRateFromBytes,
  eventKindLabel,
  routeTokenLabel,
  severityDescriptor,
  statusDescriptor,
  availabilityDescriptor,
  reasonLabel,
  sourceLabel,
  timelineTypeLabel,
} from './format'

describe('byte / rate formatters', () => {
  it('formats binary byte units and never invents a value for unknown', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(1024)).toBe('1.00 KiB')
    expect(formatBytes(1024 * 1024 * 1.5)).toBe('1.50 MiB')
    expect(formatBytes(null)).toBe('—')
    expect(formatBytes(undefined)).toBe('—')
    expect(formatBytes(-1)).toBe('—')
  })

  it('renders bytes/second without converting by default', () => {
    expect(formatRateFromBytes(512)).toBe('512 B/s')
    expect(formatRateFromBytes(1024)).toBe('1.00 KiB/s')
    expect(formatRateFromBytes(1024 * 1024 * 2)).toBe('2.00 MiB/s')
    expect(formatRateFromBytes(null)).toBe('—')
  })

  it('converts to bits/s only when asked, and says so in the unit', () => {
    // 1 MiB/s = 8.388608 Mbit/s
    expect(formatRateFromBytes(1024 * 1024, 'bits')).toBe('8.39 Mbit/s')
    expect(formatRateFromBytes(125_000, 'bits')).toBe('1.00 Mbit/s')
    expect(formatRateFromBytes(10, 'bits')).toBe('80 bit/s')
  })

  it('formats numbers and percentages deterministically', () => {
    expect(formatNumber(1234567)).toBe('1,234,567')
    expect(formatNumber(null)).toBe('—')
    expect(formatPercent(66.666)).toBe('66.7%')
    expect(formatPercent(null)).toBe('—')
  })
})

describe('duration / age formatters', () => {
  it('renders compact durations', () => {
    expect(formatDuration(42)).toBe('42 秒')
    expect(formatDuration(90)).toBe('1 分钟')
    expect(formatDuration(3660)).toBe('1 小时 1 分')
    expect(formatDuration(90000)).toBe('1 天 1 小时')
    expect(formatDuration(null)).toBe('—')
  })

  it('renders relative ages without sub-second precision claims', () => {
    expect(formatAge(2)).toBe('刚刚')
    expect(formatAge(42)).toBe('42 秒前')
    expect(formatAge(600)).toBe('10 分钟前')
    expect(formatAge(null)).toBe('—')
  })

  it('formats epoch seconds and rejects invalid input', () => {
    expect(formatEpoch(0)).toBe('—')
    expect(formatEpoch(null)).toBe('—')
    expect(formatEpoch(1700000000, { utc: true })).toContain('2023')
  })
})

describe('closed label vocabularies', () => {
  it('maps derived statuses with a glyph and a tone (colour is never the only cue)', () => {
    expect(statusDescriptor('online')).toEqual({ label: '在线', glyph: '●', tone: 'ok' })
    expect(statusDescriptor('stale').tone).toBe('warn')
    expect(statusDescriptor('revoked').glyph).not.toBe('')
    expect(statusDescriptor('bogus').tone).toBe('neutral')
    expect(statusDescriptor(null).label).toBe('未知')
  })

  it('maps availability/freshness/severity descriptors', () => {
    expect(availabilityDescriptor('partial')).toEqual({ label: '部分', glyph: '◐', tone: 'warn' })
    expect(availabilityDescriptor(undefined).label).toBe('未知')
    expect(severityDescriptor('critical').tone).toBe('critical')
    expect(severityDescriptor('bogus').label).toBe('信息')
  })

  it('maps event kinds, route tokens, timeline types, sources and reasons', () => {
    expect(eventKindLabel('protocol_outage')).toBe('协议中断')
    expect(eventKindLabel('bogus')).toBe('bogus')
    expect(routeTokenLabel('a_reality')).toBe('A · Reality')
    expect(routeTokenLabel('unknown')).toBe('Unknown')
    expect(timelineTypeLabel('observation_gap')).toContain('派生')
    expect(sourceLabel('metrics_cadence')).toBe('指标采样')
    expect(reasonLabel('route_unbound')).toBe('路由未绑定')
    expect(reasonLabel('bogus_reason')).toBe('bogus_reason')
  })
})
