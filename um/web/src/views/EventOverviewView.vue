<script setup lang="ts">
/**
 * Event overview: the entry dashboard of one event.
 *
 * Honest-data rules enforced here:
 * - missing/unavailable values render an em dash, never 0;
 * - traffic numbers are availability/freshness counts only — byte totals from
 *   observed lower bounds are never summed or presented as exact traffic;
 * - selected Windows route and active connections are shown as separate
 *   distributions (selected ≠ active path);
 * - the derived observation statuses are labelled as derived.
 */
import { computed, watch } from 'vue'
import { storeToRefs } from 'pinia'
import { RouterLink } from 'vue-router'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchOverview } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import KpiTile from '@/components/ds/KpiTile.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import MeterBar from '@/components/ds/MeterBar.vue'
import RouteDistribution from '@/components/ds/RouteDistribution.vue'
import TrafficOverviewPanel from '@/components/traffic/TrafficOverviewPanel.vue'
import type { SourceAvailability } from '@/api/monitoring'
import {
  formatAge,
  formatEpoch,
  formatNumber,
  formatPercent,
  timelineTypeLabel,
  eventKindLabel,
  statusDescriptor,
  formatDuration,
} from '@/utils/format'

const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)

const overview = useQuery(
  () => (selectedEventId.value ? `mon:overview:${selectedEventId.value}:${scope.from.value}:${scope.to.value}` : ''),
  (signal) => fetchOverview(selectedEventId.value, { from: scope.from.value, to: scope.to.value }, signal),
  { ttlMs: 10_000, refreshMs: 0, watchSources: scope.watchSources },
)

watch(overview.loading, (loading) => {
  ui.isRefreshing = loading
})
watch(overview.lastUpdatedAt, (value) => {
  if (value) ui.markRefreshed()
})

const data = computed(() => overview.data.value)

const eventState = computed(() => {
  const state = data.value?.event.state
  if (!state) return null
  if (state === 'archived') return { tone: 'warn' as const, text: '已归档（只读）' }
  if (state === 'purged') return { tone: 'critical' as const, text: '数据已清除' }
  return { tone: 'ok' as const, text: '进行中' }
})

const nodeStatusRows = computed(() => {
  const counts = data.value?.nodes.derived_status
  if (!counts) return []
  return Object.entries(counts).map(([status, value]) => ({
    status,
    ...statusDescriptor(status),
    value,
  }))
})

const sourceRows = computed<SourceAvailability[]>(() => data.value?.sources ?? [])

const serviceRows = computed(() => data.value?.services ?? [])
const protocolRows = computed(() => data.value?.protocols ?? [])

// Historical windows render as-of state; current-only panels are labelled.
const historical = computed(() => ui.mode === 'historical' || ui.timePreset === 'custom')
const coverage = computed(() => data.value?.coverage ?? null)
const freshness = computed(() => data.value?.freshness ?? null)
const windows = computed(() => data.value?.windows ?? null)
const traffic = computed(() => data.value?.traffic ?? null)

const onlineCount = computed(() => {
  const derived = data.value?.nodes.derived_status
  if (!derived) return 0
  return derived.online + derived.stale
})

const recentEvents = computed(() => data.value?.recent_events ?? [])


</script>

<template>
  <div class="page">
    <PageHeader
      title="事件总览"
      :subtitle="data ? `${data.event.display_name} · 观测窗口 ${formatEpoch(data.window?.from, { utc: ui.utc })} → ${formatEpoch(data.window?.to, { utc: ui.utc })}` : '读取事件范围内的节点、服务、流量与终端状态'"
    >
      <template #meta>
        <div class="row wrap">
          <StatusPill v-if="eventState" :status="eventState.tone === 'ok' ? 'online' : eventState.tone === 'warn' ? 'stale' : 'revoked'" :label="eventState.text" />
          <span v-if="data" class="badge badge--muted mono">{{ data.event.event_id }}</span>
          <span class="badge badge--muted">{{ ui.utc ? 'UTC' : '本地时间' }}</span>
        </div>
      </template>
      <template #actions>
        <RouterLink class="btn btn-sm" to="/vps">VPS 节点</RouterLink>
        <RouterLink class="btn btn-sm" to="/windows">Windows 终端</RouterLink>
        <RouterLink class="btn btn-sm" to="/timeline">事件时间线</RouterLink>
      </template>
    </PageHeader>

    <div v-if="!selectedEventId" class="panel">
      <EmptyState
        title="未选择事件"
        detail="平台管理员请在事件管理创建事件；被分配事件范围的账户会在这里看到自己的事件。"
      />
    </div>

    <ErrorState v-else-if="overview.error.value" :error="overview.error.value" @retry="overview.refetch()" />

    <div v-else-if="!data" class="grid grid--4">
      <div v-for="index in 4" :key="index" class="kpi">
        <span class="skeleton" style="height: 12px; width: 60%" />
        <span class="skeleton" style="height: 28px; width: 40%" />
      </div>
    </div>

    <template v-else>
      <div v-if="data.event.state === 'archived'" class="alert alert-warn">
        该事件已归档：监控数据为只读，归档保留期结束后将由保留策略清除。
      </div>
      <div v-if="data.event.data_purged_at" class="alert alert-info">
        该事件的数据已于 {{ formatEpoch(data.event.data_purged_at, { utc: ui.utc, withSeconds: true }) }} 清除；以下面板仅反映仍然存在的目录/元数据。
      </div>

      <div class="grid grid--4">
        <KpiTile
          label="节点总数"
          :value="formatNumber(data.nodes.total)"
          :hint="`Linux ${formatNumber(data.nodes.linux_vps)} · Windows ${formatNumber(data.nodes.windows_terminal)}`"
        />
        <KpiTile
          label="在线 / 陈旧"
          :value="`${formatNumber(onlineCount)} / ${formatNumber(data.nodes.derived_status.stale)}`"
          hint="派生状态：在线 = 最近上报且快照可用"
          :tone="data.nodes.derived_status.stale > 0 ? 'warn' : 'ok'"
        />
        <KpiTile
          :label="data?.coverage_basis === 'as_of' ? '时点覆盖率（as-of）' : '窗口覆盖率'"
          :value="formatPercent(coverage?.coverage_percent)"
          :hint="
            data?.coverage_basis === 'as_of'
              ? `${formatNumber(coverage?.reported_in_window)} / ${formatNumber(coverage?.total_nodes)} 节点在该时点有快照`
              : `${formatNumber(coverage?.reported_in_window)} / ${formatNumber(coverage?.total_nodes)} 节点在窗口内上报`
          "
          :tone="(coverage?.coverage_percent ?? 0) >= 90 ? 'ok' : 'warn'"
        />
        <KpiTile
          label="快照新鲜度"
          :value="formatAge(freshness?.median_snapshot_age_seconds)"
          :hint="`最新快照 ${formatEpoch(freshness?.latest_snapshot_at, { utc: ui.utc, withSeconds: true })}`"
        />
      </div>

      <TrafficOverviewPanel
        :event-id="selectedEventId"
        :event-node-total="data?.nodes.total ?? 0"
        :historical="historical"
        :at="data?.as_of ?? Math.floor(Date.now() / 1000)"
        :refresh-sources="scope.watchSources"
        :utc="ui.utc"
      />

      <div class="overview-grid">
        <div class="stack-lg">
          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">节点派生状态（当前状态）</div>
              <div class="panel__actions">
                <span class="tiny muted">派生自节点上报时间与快照</span>
                <RouterLink class="btn btn-sm" to="/vps">查看节点</RouterLink>
              </div>
            </div>
            <div class="panel__body stack">
              <div v-for="row in nodeStatusRows" :key="row.status" class="row">
                <div class="status-row__label">
                  <StatusPill :status="row.status" />
                </div>
                <MeterBar
                  class="grow"
                  :value="row.value"
                  :max="data.nodes.total"
                  :label="`${row.label}: ${row.value}`"
                  :tone="row.tone === 'ok' ? 'ok' : row.tone === 'warn' ? 'warn' : row.tone === 'critical' ? 'critical' : 'neutral'"
                />
                <span class="numeric status-row__value">{{ formatNumber(row.value) }}</span>
              </div>
              <div v-if="nodeStatusRows.length === 0" class="muted small">没有节点数据。</div>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">数据来源可用性</div>
              <span class="tiny muted">rev-5 契约 availability（partial 不等于失败）</span>
            </div>
            <div class="panel__body panel__body--flush">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>来源</th>
                    <th class="is-numeric">节点</th>
                    <th class="is-numeric">可用</th>
                    <th class="is-numeric">部分</th>
                    <th class="is-numeric">不可用</th>
                    <th class="is-numeric">未知</th>
                    <th>可用比例</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="source in sourceRows" :key="source.source">
                    <td class="cell-primary mono">{{ source.source }}</td>
                    <td class="is-numeric">{{ formatNumber(source.nodes) }}</td>
                    <td class="is-numeric">{{ formatNumber(source.ok) }}</td>
                    <td class="is-numeric">{{ formatNumber(source.partial) }}</td>
                    <td class="is-numeric">{{ formatNumber(source.unavailable) }}</td>
                    <td class="is-numeric">{{ formatNumber(source.unknown) }}</td>
                    <td>
                      <MeterBar
                        :value="source.ok"
                        :max="source.nodes || null"
                        tone="ok"
                        :show-text="true"
                      />
                    </td>
                  </tr>
                  <tr v-if="sourceRows.length === 0">
                    <td colspan="7" class="muted small">没有快照数据。</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">服务与协议观测</div>
              <span class="tiny muted">来自节点快照的冻结契约字段</span>
            </div>
            <div class="panel__body grid grid--2">
              <div>
                <div class="card-title">服务</div>
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>服务</th>
                      <th class="is-numeric">运行</th>
                      <th class="is-numeric">停止</th>
                      <th class="is-numeric">失败</th>
                      <th class="is-numeric">未知</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="service in serviceRows" :key="service.name">
                      <td class="mono">{{ service.name }}</td>
                      <td class="is-numeric">{{ formatNumber(service.active) }}</td>
                      <td class="is-numeric">{{ formatNumber(service.inactive) }}</td>
                      <td class="is-numeric">{{ formatNumber(service.failed) }}</td>
                      <td class="is-numeric">{{ formatNumber(service.unknown) }}</td>
                    </tr>
                    <tr v-if="serviceRows.length === 0">
                      <td colspan="5" class="muted small">没有服务观测。</td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <div>
                <div class="card-title">协议</div>
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>协议</th>
                      <th>入站</th>
                      <th class="is-numeric">可用</th>
                      <th class="is-numeric">故障</th>
                      <th class="is-numeric">未知</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="protocol in protocolRows" :key="`${protocol.kind}:${protocol.inbound_tag}`">
                      <td class="mono">{{ protocol.kind }}</td>
                      <td class="mono">{{ protocol.inbound_tag }}</td>
                      <td class="is-numeric">{{ formatNumber(protocol.up) }}</td>
                      <td class="is-numeric">{{ formatNumber(protocol.down) }}</td>
                      <td class="is-numeric">{{ formatNumber(protocol.unknown) }}</td>
                    </tr>
                    <tr v-if="protocolRows.length === 0">
                      <td colspan="5" class="muted small">没有协议观测。</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">最近事件</div>
              <RouterLink class="btn btn-sm" to="/timeline">完整时间线</RouterLink>
            </div>
            <div class="panel__body panel__body--flush">
              <ul class="mini-timeline">
                <li v-for="item in recentEvents" :key="item.id" class="mini-timeline__item">
                  <span class="mono tiny muted">{{ formatEpoch(item.at, { utc: ui.utc, withSeconds: true }) }}</span>
                  <StatusPill :status="item.severity" kind="severity" :label="item.derived ? '派生' : '记录'" />
                  <span class="grow truncate">{{ eventKindLabel(String(item.detail?.kind ?? item.title)) }}</span>
                  <span class="tiny muted">{{ timelineTypeLabel(item.type) }}</span>
                </li>
                <li v-if="recentEvents.length === 0" class="empty-state small">窗口内没有事件记录。</li>
              </ul>
            </div>
          </section>
        </div>

        <div class="stack-lg">
          <section class="panel">
            <div class="panel__header"><div class="panel__title">事件信息</div></div>
            <div class="panel__body">
              <dl class="facts">
                <div class="facts__row">
                  <dt>事件 ID</dt>
                  <dd class="mono small">{{ data.event.event_id }}</dd>
                </div>
                <div class="facts__row">
                  <dt>状态</dt>
                  <dd>{{ data.event.state }}</dd>
                </div>
                <div class="facts__row">
                  <dt>创建时间</dt>
                  <dd>{{ formatEpoch(data.event.created_at, { utc: ui.utc }) }}</dd>
                </div>
                <div class="facts__row">
                  <dt>生成时间</dt>
                  <dd>{{ formatEpoch(data.generated_at, { utc: ui.utc, withSeconds: true }) }}</dd>
                </div>
                <div class="facts__row">
                  <dt>窗口长度</dt>
                  <dd>{{ formatDuration(data.coverage.window_seconds) }}</dd>
                </div>
              </dl>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">流量观测覆盖（rev-7）</div>
              <StatusPill v-if="traffic" :status="traffic.unavailable > 0 ? 'partial' : 'ok'" kind="availability" />
            </div>
            <div class="panel__body stack">
              <dl class="facts">
                <div class="facts__row">
                  <dt>有观测的节点</dt>
                  <dd>{{ formatNumber(traffic?.nodes_with_observation) }}</dd>
                </div>
                <div class="facts__row">
                  <dt>观测到的入站</dt>
                  <dd>{{ formatNumber(traffic?.inbounds_observed) }}</dd>
                </div>
                <div class="facts__row">
                  <dt>观测纪元</dt>
                  <dd>{{ formatNumber(traffic?.epochs_seen) }}</dd>
                </div>
                <div class="facts__row">
                  <dt>最新观测</dt>
                  <dd>{{ formatEpoch(traffic?.latest_observed_at, { utc: ui.utc, withSeconds: true }) }}</dd>
                </div>
              </dl>
              <div class="row wrap">
                <span class="chip">新鲜 {{ formatNumber(traffic?.fresh) }}</span>
                <span class="chip">陈旧 {{ formatNumber(traffic?.stale) }}</span>
                <span class="chip">不可用 {{ formatNumber(traffic?.unavailable) }}</span>
              </div>
              <p class="tiny faint">
                字节/速率仅在节点详情与 vps 页面按“观测下界”展示；总览不汇总字节数，避免把下界误当精确流量。
              </p>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">Windows 终端路由（截至 {{ formatEpoch(data.as_of, { utc: ui.utc }) }}）</div>
              <RouterLink class="btn btn-sm" to="/windows">终端墙</RouterLink>
            </div>
            <div class="panel__body stack">
              <div class="tiny muted">选中路由（selection）</div>
              <RouteDistribution v-if="windows" :counts="windows.selected" mode="selected" />
              <div class="tiny muted">活动连接（active_connections，独立来源）</div>
              <RouteDistribution v-if="windows" :counts="windows.active" :total="windows.active_total" mode="active" />
              <div class="row wrap">
                <span class="chip">选择可用 {{ formatNumber(windows?.with_selection) }}</span>
                <span class="chip">选择不可用 {{ formatNumber(windows?.selection_unavailable) }}</span>
                <span class="chip">选择/活动不一致 {{ formatNumber(windows?.mismatch) }}</span>
                <span class="chip">路由未绑定 {{ formatNumber(windows?.route_unbound) }}</span>
              </div>
              <p class="tiny faint">选中路由与活动连接是两个独立观测，二者不一致仅表示观测差异，不等于故障。</p>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header"><div class="panel__title">最近事件（分类）</div></div>
            <div class="panel__body stack">
              <div class="row-between small">
                <span class="muted">节点撤销</span>
                <span class="numeric">{{ formatNumber(data.nodes.derived_status.revoked) }}</span>
              </div>
              <div class="row-between small">
                <span class="muted">从未上报</span>
                <span class="numeric">{{ formatNumber(data.nodes.derived_status.never_reported) }}</span>
              </div>
              <div class="row-between small">
                <span class="muted">数据不可用</span>
                <span class="numeric">{{ formatNumber(data.nodes.derived_status.unknown) }}</span>
              </div>
              <div class="row-between small">
                <span class="muted">已撤销/退役</span>
                <span class="numeric">{{ formatNumber(data.nodes.revoked) }}</span>
              </div>
            </div>
          </section>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.status-row__label {
  width: 108px;
  flex: none;
}

.status-row__value {
  width: 48px;
  flex: none;
  color: var(--text-secondary);
}

.mini-timeline {
  list-style: none;
  margin: 0;
  padding: 0;
}

.mini-timeline__item {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  padding: var(--space-2) var(--space-4);
  border-bottom: 1px solid var(--border-subtle);
  font-size: var(--text-sm);
}

.mini-timeline__item:last-child {
  border-bottom: none;
}
</style>
