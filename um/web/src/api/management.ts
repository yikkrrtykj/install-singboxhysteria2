/**
 * UM-D management client over the existing B4 API (`/api/v1/*` through the
 * session bridge). All mutations require the UM-C CSRF token (attached by the
 * HTTP layer) and are independent of the monitoring read plane. The UI never
 * performs client-side authorization: every call is authorized server-side.
 */

import { b4Get, b4Request, b4Mutate } from './http'

export interface B4Event {
  event_id: string
  display_name: string
  state: string
  created_at: number
  archived_at?: number | null
  purge_after?: number | null
  data_purged_at?: number | null
  node_count: number
  active_nodes: number
  linux_nodes: number
  windows_nodes: number
}

export interface B4EventList {
  events: B4Event[]
  total: number
  limit: number
  offset: number
}

export interface B4NodeKey {
  key_id: string
  state: string
  created_at?: number | null
  activated_at?: number | null
  revoked_at?: number | null
}

export interface B4Rotation {
  old_key_id: string
  new_key_id: string
  state: string
  expires_at?: number | null
  created_at?: number | null
}

export interface B4Node {
  node_id: string
  event_id: string
  node_class: string
  state: string
  derived_status: string
  display_alias?: string
  created_at: number
  last_seen_at?: number | null
  retired_at?: number | null
  config_version?: number | null
  cadence_seconds?: number | null
  latest_report_id?: string
  latest_snapshot_at?: number | null
  latest_snapshot?: unknown
  keys?: B4NodeKey[]
  rotation?: B4Rotation | null
}

export interface B4NodeList {
  nodes: B4Node[]
  total: number
  limit: number
  offset: number
}

export interface B4InboundTag {
  inbound_tag: string
  kind: string
}

export interface B4Config {
  node_id: string
  event_id: string
  node_class: string
  config_version: number
  cadence_seconds: number
  sources: Record<string, boolean>
  expected_inbound_tags: B4InboundTag[]
  updated_at: number
}

export interface B4ConfigHistory {
  config_version: number
  effective_from: number
  cadence_seconds: number
  sources: Record<string, boolean>
  expected_inbound_tags: B4InboundTag[]
}

export interface B4Token {
  token_id: string
  event_id: string
  node_class: string
  status: string
  created_at?: number | null
  expires_at?: number | null
  used_at?: number | null
  revoked_at?: number | null
}

export interface B4TokenList {
  tokens: B4Token[]
  total: number
  limit: number
  offset: number
}

export interface B4TokenCreated {
  token: string
  token_id: string
  event_id: string
  node_class: string
  expires_at: number
}

export interface B4Alias {
  event_id: string
  target_type: string
  target_key: string
  display_name: string
  version: number
  updated_at: number
  updated_by: string
}

export interface B4MappingEntry {
  route_token: string
  target_node_id: string
}

export interface B4MappingVersion {
  version: number
  effective_from: number
  created_by: string
  created_at: number
  entries: B4MappingEntry[]
}

export interface B4MappingResolution {
  windows_node_id: string
  at: number
  version?: number
  entries: Record<string, string>
}

export interface B4PurgePreview {
  event_id: string
  state: string
  table_counts: Record<string, number>
  total_rows: number
  data_purged: boolean
  incomplete: boolean
  irreversible: boolean
  confirm_phrase: string
  preview_id: string
  preview_expires_at: number
}

export interface B4PurgeStatus {
  event_id: string
  state: string
  phase: string
  deleted_rows: number
  error?: string
  graveyard: boolean
  data_purged: boolean
  tombstone_until?: number | null
}

export interface B4RetentionState {
  degraded: boolean
  failure_count: number
  last_run_at?: number | null
  last_error?: string
}

export interface B4RetentionTimeline {
  active_events: number
  archived_events: number
  archived_retained: number
  events_catalog: number
}

export interface B4Capacity {
  counts: Record<string, number>
  quotas: Record<string, number>
  planning_basis: string
}

export interface B4AuditEntry {
  id: number
  at: number
  actor: string
  role: string
  action: string
  target: string
  event_id?: string | null
  result: string
  request_id?: string | null
}

export interface B4AuditList {
  entries: B4AuditEntry[]
  total: number
  limit: number
  offset: number
}

export interface B4Health {
  ok: boolean
  service?: string
  actor?: string
  role?: string
}

function enc(value: string): string {
  return encodeURIComponent(value)
}

function paged(limit: number, offset: number): string {
  return `?limit=${limit}&offset=${offset}`
}

/* --- Events ------------------------------------------------------------- */

export function listEvents(limit = 50, offset = 0): Promise<B4EventList> {
  return b4Get<B4EventList>(`/events${paged(limit, offset)}`)
}

export function getEvent(eventId: string): Promise<B4Event> {
  return b4Get<B4Event>(`/events/${enc(eventId)}`)
}

export function createEvent(displayName: string, eventId?: string): Promise<B4Event> {
  return b4Mutate<B4Event>('/events', { display_name: displayName, event_id: eventId ?? '' })
}

export function renameEvent(eventId: string, displayName: string): Promise<B4Event> {
  return b4Request<B4Event>(`/events/${enc(eventId)}`, {
    method: 'PATCH',
    body: { display_name: displayName },
  })
}

export function archiveEvent(eventId: string): Promise<unknown> {
  return b4Mutate<unknown>(`/events/${enc(eventId)}/archive`)
}

export function purgePreview(eventId: string): Promise<B4PurgePreview> {
  return b4Get<B4PurgePreview>(`/events/${enc(eventId)}/purge/preview`)
}

export function purgeStatus(eventId: string): Promise<B4PurgeStatus> {
  return b4Get<B4PurgeStatus>(`/events/${enc(eventId)}/purge/status`)
}

export function purgeConfirm(eventId: string, confirmation: string, previewId: string): Promise<B4PurgeStatus> {
  return b4Mutate<B4PurgeStatus>(`/events/${enc(eventId)}/purge/confirm`, {
    confirmation,
    preview_id: previewId,
  })
}

/* --- Nodes / config ----------------------------------------------------- */

export function listNodes(
  eventId: string,
  params: { class?: string; state?: string; limit?: number; offset?: number } = {},
): Promise<B4NodeList> {
  const search = new URLSearchParams()
  if (params.class) search.set('class', params.class)
  if (params.state) search.set('state', params.state)
  search.set('limit', String(params.limit ?? 100))
  search.set('offset', String(params.offset ?? 0))
  return b4Get<B4NodeList>(`/events/${enc(eventId)}/nodes?${search.toString()}`)
}

export function getNode(eventId: string, nodeId: string): Promise<B4Node> {
  return b4Get<B4Node>(`/events/${enc(eventId)}/nodes/${enc(nodeId)}`)
}

export function revokeNode(eventId: string, nodeId: string): Promise<unknown> {
  return b4Mutate<unknown>(`/events/${enc(eventId)}/nodes/${enc(nodeId)}/revoke`)
}

export function getConfig(eventId: string, nodeId: string): Promise<B4Config> {
  return b4Get<B4Config>(`/events/${enc(eventId)}/nodes/${enc(nodeId)}/config`)
}

export function configHistory(eventId: string, nodeId: string): Promise<B4ConfigHistory[]> {
  return b4Get<B4ConfigHistory[]>(`/events/${enc(eventId)}/nodes/${enc(nodeId)}/config/history`)
}

export function updateConfig(
  eventId: string,
  nodeId: string,
  input: { cadence_seconds: number; sources: Record<string, boolean>; expected_inbound_tags: B4InboundTag[] },
): Promise<B4Config> {
  return b4Request<B4Config>(`/events/${enc(eventId)}/nodes/${enc(nodeId)}/config`, {
    method: 'PUT',
    body: input,
  })
}

/* --- Enrollment tokens -------------------------------------------------- */

export function listTokens(eventId: string, limit = 50, offset = 0): Promise<B4TokenList> {
  return b4Get<B4TokenList>(`/events/${enc(eventId)}/tokens${paged(limit, offset)}`)
}

export function createToken(eventId: string, nodeClass: string, ttlSeconds: number): Promise<B4TokenCreated> {
  return b4Mutate<B4TokenCreated>(`/events/${enc(eventId)}/tokens`, {
    node_class: nodeClass,
    ttl_seconds: ttlSeconds,
  })
}

export function revokeToken(eventId: string, tokenId: string): Promise<unknown> {
  return b4Mutate<unknown>(`/events/${enc(eventId)}/tokens/${enc(tokenId)}/revoke`)
}

/* --- Aliases ------------------------------------------------------------ */

export function listAliases(eventId: string, targetType?: string): Promise<B4Alias[]> {
  const suffix = targetType ? `?target_type=${enc(targetType)}` : ''
  return b4Get<B4Alias[]>(`/events/${enc(eventId)}/aliases${suffix}`)
}

export function setAlias(
  eventId: string,
  targetType: string,
  targetKey: string,
  displayName: string,
  expectedVersion: number | null,
): Promise<B4Alias> {
  return b4Request<B4Alias>(`/events/${enc(eventId)}/aliases/${enc(targetType)}/${enc(targetKey)}`, {
    method: 'PUT',
    body: { display_name: displayName, expected_version: expectedVersion },
  })
}

export function deleteAlias(eventId: string, targetType: string, targetKey: string): Promise<unknown> {
  return b4Request<unknown>(`/events/${enc(eventId)}/aliases/${enc(targetType)}/${enc(targetKey)}`, {
    method: 'DELETE',
  })
}

/* --- Route mapping ------------------------------------------------------ */

export function listMapping(eventId: string, windowsNodeId: string): Promise<B4MappingVersion[]> {
  return b4Get<B4MappingVersion[]>(`/events/${enc(eventId)}/mapping/${enc(windowsNodeId)}`)
}

export function createMapping(
  eventId: string,
  windowsNodeId: string,
  version: number,
  effectiveFrom: number,
  entries: B4MappingEntry[],
): Promise<B4MappingVersion> {
  return b4Mutate<B4MappingVersion>(`/events/${enc(eventId)}/mapping/${enc(windowsNodeId)}`, {
    version,
    effective_from: effectiveFrom,
    entries,
  })
}

export function resolveMapping(
  eventId: string,
  windowsNodeId: string,
  at: number,
): Promise<B4MappingResolution> {
  return b4Get<B4MappingResolution>(`/events/${enc(eventId)}/mapping/${enc(windowsNodeId)}/resolve?at=${at}`)
}

/* --- System ------------------------------------------------------------- */

export function health(): Promise<B4Health> {
  return b4Get<B4Health>('/health')
}

export function retentionState(): Promise<B4RetentionState> {
  return b4Get<B4RetentionState>('/retention/state')
}

export function retentionTimeline(): Promise<B4RetentionTimeline> {
  return b4Get<B4RetentionTimeline>('/retention/timeline')
}

export function retentionRuns(limit = 20): Promise<{ runs: Array<Record<string, unknown>> }> {
  return b4Get<{ runs: Array<Record<string, unknown>> }>(`/retention/runs?limit=${limit}`)
}

export function runRetention(): Promise<Record<string, number>> {
  return b4Mutate<Record<string, number>>('/retention/run')
}

export function capacity(): Promise<B4Capacity> {
  return b4Get<B4Capacity>('/capacity')
}

export function auditList(
  params: { event?: string; action?: string; result?: string; actor?: string; limit?: number; offset?: number } = {},
): Promise<B4AuditList> {
  const search = new URLSearchParams()
  if (params.event) search.set('event', params.event)
  if (params.action) search.set('action', params.action)
  if (params.result) search.set('result', params.result)
  if (params.actor) search.set('actor', params.actor)
  search.set('limit', String(params.limit ?? 50))
  search.set('offset', String(params.offset ?? 0))
  return b4Get<B4AuditList>(`/audit?${search.toString()}`)
}

export function verifyLedger(): Promise<{ verified: boolean }> {
  return b4Get<{ verified: boolean }>('/audit/verify')
}
