import type { Timestamp } from '@/api/types'

const dateTimeFormatter = new Intl.DateTimeFormat('zh-CN', {
  dateStyle: 'medium',
  timeStyle: 'short',
})

/**
 * Format a backend timestamp defensively.
 * Accepts unix seconds, unix milliseconds, ISO strings and numeric strings.
 * Unknown/invalid values render an em dash, never "Invalid Date".
 */
export function formatTimestamp(value: Timestamp | undefined): string {
  if (value === null || value === undefined || value === '') return '—'

  let date: Date
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) return '—'
    date = new Date(value < 1_000_000_000_000 ? value * 1000 : value)
  } else {
    const trimmed = value.trim()
    if (trimmed === '') return '—'
    if (/^\d+$/.test(trimmed)) {
      const numeric = Number(trimmed)
      if (!Number.isFinite(numeric) || numeric <= 0) return '—'
      date = new Date(numeric < 1_000_000_000_000 ? numeric * 1000 : numeric)
    } else {
      date = new Date(trimmed)
    }
  }

  if (Number.isNaN(date.getTime())) return '—'
  return dateTimeFormatter.format(date)
}

/** Truncate long opaque IDs for compact tables while keeping a stable prefix. */
export function shortId(id: string, length = 12): string {
  if (id.length <= length) return id
  return `${id.slice(0, length)}…`
}

/** Compact user-agent label for session tables. */
export function shortUserAgent(userAgent: string | null, maxLength = 60): string {
  if (!userAgent) return '未知客户端'
  return userAgent.length <= maxLength ? userAgent : `${userAgent.slice(0, maxLength)}…`
}

export function pluralize(count: number, singular: string, plural: string): string {
  return count === 1 ? singular : plural
}

/* ==========================================================================
 * UM-D monitoring formatters.
 *
 * One implementation for every unit conversion. The rev-7 `*_rate_bps` fields
 * are BYTES per second (see um/docs/um-lt-umd-consumption-contract.md): the UI
 * converts to bits/s only through `formatRateFromBytes(...)` with unit='bits'
 * and always prints the unit it actually rendered.
 * ========================================================================== */

export const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const

function finiteOrNull(value: number | null | undefined): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

/** Format a byte count with binary units; null/unknown renders an em dash. */
export function formatBytes(value: number | null | undefined, digits = 2): string {
  const numeric = finiteOrNull(value)
  if (numeric === null || numeric < 0) return '—'
  if (numeric < 1024) return `${Math.round(numeric)} B`
  let scaled = numeric
  let unit = 0
  while (scaled >= 1024 && unit < BYTE_UNITS.length - 1) {
    scaled /= 1024
    unit += 1
  }
  const precision = scaled >= 100 ? 0 : scaled >= 10 ? 1 : digits
  return `${scaled.toFixed(precision)} ${BYTE_UNITS[unit]}`
}

/**
 * Format an observed rate whose canonical unit is BYTES/second.
 *
 * - unit 'bytes': renders B/s, KiB/s, MiB/s, GiB/s (no conversion).
 * - unit 'bits': multiplies by 8 and renders bit/s, Kbit/s, Mbit/s, Gbit/s, and
 *   the rendered unit label always says so.
 */
export function formatRateFromBytes(value: number | null | undefined, unit: 'bytes' | 'bits' = 'bytes'): string {
  const numeric = finiteOrNull(value)
  if (numeric === null || numeric < 0) return '—'
  if (unit === 'bits') {
    const bits = numeric * 8
    if (bits < 1000) return `${Math.round(bits)} bit/s`
    const units = ['Kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s']
    let scaled = bits
    let index = -1
    while (scaled >= 1000 && index < units.length - 1) {
      scaled /= 1000
      index += 1
    }
    const precision = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2
    return `${scaled.toFixed(precision)} ${units[index]}`
  }
  if (numeric < 1024) return `${Math.round(numeric)} B/s`
  const units = ['KiB/s', 'MiB/s', 'GiB/s', 'TiB/s']
  let scaled = numeric
  let index = -1
  while (scaled >= 1024 && index < units.length - 1) {
    scaled /= 1024
    index += 1
  }
  const precision = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2
  return `${scaled.toFixed(precision)} ${units[index]}`
}

export function formatNumber(value: number | null | undefined, digits = 0): string {
  const numeric = finiteOrNull(value)
  if (numeric === null) return '—'
  return numeric.toLocaleString('zh-CN', {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  const numeric = finiteOrNull(value)
  if (numeric === null) return '—'
  return `${numeric.toFixed(digits)}%`
}

/** Compact duration for uptime / age / window labels. */
export function formatDuration(seconds: number | null | undefined): string {
  const numeric = finiteOrNull(seconds)
  if (numeric === null || numeric < 0) return '—'
  if (numeric < 60) return `${Math.round(numeric)} 秒`
  if (numeric < 3600) return `${Math.floor(numeric / 60)} 分钟`
  if (numeric < 86400) {
    const hours = Math.floor(numeric / 3600)
    const minutes = Math.floor((numeric % 3600) / 60)
    return minutes > 0 ? `${hours} 小时 ${minutes} 分` : `${hours} 小时`
  }
  const days = Math.floor(numeric / 86400)
  const hours = Math.floor((numeric % 86400) / 3600)
  return hours > 0 ? `${days} 天 ${hours} 小时` : `${days} 天`
}

/** Age relative label for freshness; never invents sub-second precision. */
export function formatAge(seconds: number | null | undefined): string {
  const numeric = finiteOrNull(seconds)
  if (numeric === null) return '—'
  if (numeric < 5) return '刚刚'
  if (numeric < 60) return `${Math.round(numeric)} 秒前`
  return `${formatDuration(numeric)}前`
}

export function formatEpoch(
  value: number | null | undefined,
  options: { utc?: boolean; withSeconds?: boolean } = {},
): string {
  const numeric = finiteOrNull(value)
  if (numeric === null || numeric <= 0) return '—'
  const date = new Date(numeric * 1000)
  if (Number.isNaN(date.getTime())) return '—'
  const formatter = new Intl.DateTimeFormat('zh-CN', {
    timeZone: options.utc ? 'UTC' : undefined,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...(options.withSeconds ? { second: '2-digit' as const } : {}),
    hour12: false,
  })
  return formatter.format(date)
}

export function localTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || '本地时区'
  } catch {
    return '本地时区'
  }
}

export function formatWindow(from: number | null | undefined, to: number | null | undefined, utc = false): string {
  const left = formatEpoch(from, { utc })
  const right = formatEpoch(to, { utc })
  return `${left} → ${right}`
}

/* --------------------------------------------------------------------------
 * Closed label / tone vocabularies (status color is never the only carrier:
 * every StatusPill also renders its glyph and text label).
 * -------------------------------------------------------------------------- */

export type Tone = 'ok' | 'warn' | 'critical' | 'info' | 'neutral'

export interface StatusDescriptor {
  label: string
  glyph: string
  tone: Tone
}

const DERIVED_STATUS: Record<string, StatusDescriptor> = {
  online: { label: '在线', glyph: '●', tone: 'ok' },
  stale: { label: '数据陈旧', glyph: '◐', tone: 'warn' },
  offline: { label: '离线', glyph: '○', tone: 'critical' },
  never_reported: { label: '从未上报', glyph: '◌', tone: 'neutral' },
  unavailable: { label: '数据不可用', glyph: '◍', tone: 'warn' },
  revoked: { label: '已撤销', glyph: '⨯', tone: 'critical' },
}

export function statusDescriptor(status: string | null | undefined): StatusDescriptor {
  if (!status) return { label: '未知', glyph: '?', tone: 'neutral' }
  return DERIVED_STATUS[status] ?? { label: status, glyph: '?', tone: 'neutral' }
}

const AVAILABILITY: Record<string, StatusDescriptor> = {
  ok: { label: '可用', glyph: '✓', tone: 'ok' },
  partial: { label: '部分', glyph: '◐', tone: 'warn' },
  unavailable: { label: '不可用', glyph: '✕', tone: 'critical' },
  unknown: { label: '未知', glyph: '?', tone: 'neutral' },
}

export function availabilityDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return AVAILABILITY.unknown
  return AVAILABILITY[value] ?? { label: value, glyph: '?', tone: 'neutral' }
}

const FRESHNESS: Record<string, StatusDescriptor> = {
  fresh: { label: '新鲜', glyph: '●', tone: 'ok' },
  stale: { label: '陈旧', glyph: '◐', tone: 'warn' },
  unavailable: { label: '不可用', glyph: '✕', tone: 'critical' },
}

export function freshnessDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return AVAILABILITY.unknown
  return FRESHNESS[value] ?? { label: value, glyph: '?', tone: 'neutral' }
}

const SEVERITY: Record<string, StatusDescriptor> = {
  info: { label: '信息', glyph: 'ℹ', tone: 'info' },
  warning: { label: '警告', glyph: '▲', tone: 'warn' },
  critical: { label: '严重', glyph: '■', tone: 'critical' },
}

export function severityDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return SEVERITY.info
  return SEVERITY[value] ?? SEVERITY.info
}

const SERVICE_STATE: Record<string, StatusDescriptor> = {
  active: { label: '运行中', glyph: '●', tone: 'ok' },
  inactive: { label: '未运行', glyph: '○', tone: 'neutral' },
  failed: { label: '失败', glyph: '■', tone: 'critical' },
  unknown: { label: '未知', glyph: '?', tone: 'neutral' },
}

export function serviceStateDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return SERVICE_STATE.unknown
  return SERVICE_STATE[value] ?? SERVICE_STATE.unknown
}

const PROTOCOL_STATE: Record<string, StatusDescriptor> = {
  up: { label: '可用', glyph: '●', tone: 'ok' },
  down: { label: '故障', glyph: '■', tone: 'critical' },
  unknown: { label: '未知', glyph: '?', tone: 'neutral' },
}

export function protocolStateDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return PROTOCOL_STATE.unknown
  return PROTOCOL_STATE[value] ?? PROTOCOL_STATE.unknown
}

const ROUTE_LABELS: Record<string, string> = {
  a_reality: 'A · Reality',
  a_hy2: 'A · Hysteria2',
  b_reality: 'B · Reality',
  b_hy2: 'B · Hysteria2',
  direct: 'Direct',
  unknown: 'Unknown',
}

export function routeTokenLabel(token: string | null | undefined): string {
  if (!token) return '—'
  return ROUTE_LABELS[token] ?? token
}

export const ROUTE_TOKENS = ['a_reality', 'a_hy2', 'b_reality', 'b_hy2', 'direct', 'unknown'] as const

const EVENT_KIND_LABELS: Record<string, string> = {
  service_restart: '服务重启',
  service_failure: '服务故障',
  protocol_outage: '协议中断',
  protocol_recovery: '协议恢复',
  agent_started: 'Agent 启动',
  agent_error: 'Agent 错误',
  config_update: '配置更新',
  clock_skew: '时钟偏移',
  spool_overflow: '缓存溢出',
  terminal_route_changed: '终端路由切换',
  terminal_source_unavailable: '终端数据源不可用',
}

export function eventKindLabel(kind: string | null | undefined): string {
  if (!kind) return '事件'
  return EVENT_KIND_LABELS[kind] ?? kind
}

const TIMELINE_TYPE_LABELS: Record<string, string> = {
  agent_event: 'Agent 事件',
  config_change: '配置变更',
  node_revoked: '节点撤销',
  monitor_epoch_reset: 'Monitor 观测纪元重置',
  mapping_change: '路由映射变更',
  observation_gap: '观测缺口（派生）',
}

export function timelineTypeLabel(type: string | null | undefined): string {
  if (!type) return '事件'
  return TIMELINE_TYPE_LABELS[type] ?? type
}

const SOURCE_LABELS: Record<string, string> = {
  plain: '直接上报',
  agent_event: 'Agent 事件',
  config_change: '配置历史',
  node_state: '节点状态',
  monitor_epoch: '观测纪元',
  route_mapping: '路由映射',
  metrics_cadence: '指标采样',
}

export function sourceLabel(source: string | null | undefined): string {
  if (!source) return '未知来源'
  return SOURCE_LABELS[source] ?? source
}

export function reasonLabel(reason: string | null | undefined): string {
  switch (reason) {
    case 'ok':
      return '正常'
    case 'timeout':
      return '超时'
    case 'tls_failed':
      return 'TLS 失败'
    case 'auth_failed':
      return '认证失败'
    case 'service_inactive':
      return '服务未运行'
    case 'source_unavailable':
      return '数据源不可用'
    case 'unavailable':
      return '不可用'
    case 'unknown':
      return '未知'
    case 'controller_unreachable':
      return '控制器不可达'
    case 'controller_auth':
      return '控制器认证失败'
    case 'malformed_response':
      return '响应格式错误'
    case 'route_unbound':
      return '路由未绑定'
    case 'source_authorization_unproven':
      return '数据源授权未证明'
    default:
      return reason ?? '—'
  }
}

export function int64PointerValue(value: number | null | undefined): number | null {
  return finiteOrNull(value)
}