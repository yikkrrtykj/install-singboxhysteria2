<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, RouterLink } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchNodeDetail, fetchNodeMetrics, fetchTimeline, type TimelineItem } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import MeterBar from '@/components/ds/MeterBar.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import TimeSeriesChart from '@/components/charts/TimeSeriesChart.vue'
import NodeTrafficPanel from '@/components/traffic/NodeTrafficPanel.vue'
import {
  formatAge,
  formatBytes,
  formatDuration,
  formatEpoch,
  formatNumber,
  formatPercent,
  formatRateFromBytes,
  timelineTypeLabel,
  eventKindLabel,
} from '@/utils/format'

const route = useRoute()
const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)
const nodeId = computed(() => String(route.params.nodeId ?? ''))
// A custom range or explicit historical mode means "show the observation at the
// selected instant"; live mode keeps showing the current latest snapshot.
const historical = computed(() => scope.ui.mode === 'historical' || scope.ui.timePreset === 'custom')
const observationAt = computed(() => (historical.value ? scope.to.value : null))

const detail = useQuery(
  () =>
    selectedEventId.value && nodeId.value
      ? `mon:node:${selectedEventId.value}:${nodeId.value}:${observationAt.value ?? 'latest'}`
      : '',
  (signal) => fetchNodeDetail(selectedEventId.value, nodeId.value, observationAt.value, signal),
  { ttlMs: 10_000, watchSources: scope.watchSources },
)

const node = computed(() => detail.data.value?.node ?? null)
const snapshot = computed(() => detail.data.value?.snapshot ?? null)
const configHistory = computed(() => detail.data.value?.config_history ?? [])

// Effective-dated configuration: the version in force at the observed instant
// (historical mode) or at the current latest observation.
const effectiveConfigVersion = computed<number | null>(() => {
  const reference = historical.value
    ? (detail.data.value?.observation_at ?? scope.to.value)
    : Math.floor(Date.now() / 1000)
  let version: number | null = null
  for (const entry of configHistory.value) {
    if (entry.effective_from <= reference) {
      if (version === null || entry.config_version > version) version = entry.config_version
    }
  }
  return version
})

const metrics = useQuery(
  () =>
    selectedEventId.value && nodeId.value
      ? `mon:node:metrics:${selectedEventId.value}:${nodeId.value}:${scope.from.value}:${scope.to.value}`
      : '',
  (signal) =>
    fetchNodeMetrics(selectedEventId.value, nodeId.value, { from: scope.from.value, to: scope.to.value }, 0, signal),
  { ttlMs: 10_000, watchSources: scope.watchSources },
)

const nodeTimeline = useQuery(
  () =>
    selectedEventId.value
      ? `mon:timeline:node:${selectedEventId.value}:${scope.from.value}:${scope.to.value}`
      : '',
  (signal) => fetchTimeline(selectedEventId.value, { from: scope.from.value, to: scope.to.value }, 200, signal),
  { ttlMs: 10_000, watchSources: scope.watchSources },
)

const nodeEvents = computed<TimelineItem[]>(() =>
  (nodeTimeline.data.value?.items ?? []).filter((item) => item.node_id === nodeId.value),
)

const markers = computed(() => {
  const list: Array<{ at: number; label: string; severity?: string }> = nodeEvents.value.map((item) => ({
    at: item.at,
    label: item.title,
    severity: item.severity,
  }))
  for (const change of metrics.data.value?.counter_epoch_changes ?? []) {
    list.push({ at: change.at, label: 'counter epoch', severity: 'info' })
  }
  return list
})

const cpuPoints = computed(() =>
  (metrics.data.value?.points ?? []).map((point) => ({ at: point.at, cpu: point.cpu_pct })),
)

const netPoints = computed(() =>
  (metrics.data.value?.points ?? []).map((point) => ({
    at: point.at,
    rx: point.net_rx_rate_bps,
    tx: point.net_tx_rate_bps,
    reset: point.reset_before,
  })),
)

const memPoints = computed(() =>
  (metrics.data.value?.points ?? []).map((point) => ({ at: point.at, mem: point.mem_used_bytes })),
)

const connPoints = computed(() =>
  (metrics.data.value?.points ?? []).map((point) => ({ at: point.at, conns: point.active_connections })),
)

const yBytes = (value: number): string => formatBytes(value)
const yRate = (value: number): string => formatRateFromBytes(value, 'bytes')
const yPercent = (value: number): string => formatPercent(value, 0)
const yCount = (value: number): string => formatNumber(value)

const services = computed(() => snapshot.value?.services ?? [])
const protocols = computed(() => snapshot.value?.protocols ?? [])
const clients = computed(() => snapshot.value?.clients ?? null)

const memUsagePercent = computed(() => {
  const system = snapshot.value?.system
  if (!system || system.mem_total_bytes === null || system.mem_used_bytes === null || system.mem_total_bytes <= 0) {
    return null
  }
  return (system.mem_used_bytes / system.mem_total_bytes) * 100
})

const diskUsagePercent = computed(() => {
  const system = snapshot.value?.system
  if (!system || system.disk_total_bytes === null || system.disk_used_bytes === null || system.disk_total_bytes <= 0) {
    return null
  }
  return (system.disk_used_bytes / system.disk_total_bytes) * 100
})

const samples = computed(() => metrics.data.value?.points.length ?? 0)
</script>

<template>
  <div class="page">
    <PageHeader
      :title="node?.display_alias || node?.node_id || '节点详情'"
      :subtitle="node ? `Linux VPS · ${historical ? `历史时点 ${formatEpoch(scope.to.value, { utc: ui.utc })}` : `当前状态（最新快照 ${formatDuration(node.snapshot_age_seconds)}前）`} · 配置 v${node.config_version ?? '—'}` : '读取节点快照、配置历史与指标'"
    >
      <template #meta>
        <div class="row wrap">
          <StatusPill v-if="historical" status="stale" label="当前节点记录（非历史）" />
          <StatusPill v-if="node" :status="node.derived_status" />
          <span v-if="node" class="badge badge--muted mono">{{ node.node_id }}</span>
          <span v-if="node?.agent_version" class="badge badge--muted">agent {{ node.agent_version }}</span>
        </div>
      </template>
      <template #actions>
        <RouterLink class="btn btn-sm" to="/vps">返回节点列表</RouterLink>
        <RouterLink class="btn btn-sm" to="/timeline">事件时间线</RouterLink>
      </template>
    </PageHeader>

    <ErrorState v-if="detail.error.value" :error="detail.error.value" @retry="detail.refetch()" />

    <template v-else-if="node">
      <div class="grid grid--4">
        <div class="kpi">
          <div class="kpi__label">最近上报</div>
          <div class="kpi__value small-mono">{{ formatEpoch(node.last_seen_at, { utc: ui.utc, withSeconds: true }) }}</div>
          <div class="kpi__hint">快照年龄 {{ formatAge(node.snapshot_age_seconds) }}</div>
        </div>
        <div class="kpi">
          <div class="kpi__label">CPU</div>
          <div class="kpi__value">{{ formatPercent(snapshot?.system?.cpu_pct ?? null) }}</div>
          <div class="kpi__hint">load1 {{ snapshot?.system?.load1 !== null && snapshot?.system?.load1 !== undefined ? snapshot.system.load1.toFixed(2) : '—' }}</div>
        </div>
        <div class="kpi">
          <div class="kpi__label">内存</div>
          <div class="kpi__value small-mono">{{ formatBytes(snapshot?.system?.mem_used_bytes ?? null) }}</div>
          <div class="kpi__hint">总量 {{ formatBytes(snapshot?.system?.mem_total_bytes ?? null) }}</div>
        </div>
        <div class="kpi">
          <div class="kpi__label">磁盘</div>
          <div class="kpi__value small-mono">{{ formatBytes(snapshot?.system?.disk_used_bytes ?? null) }}</div>
          <div class="kpi__hint">总量 {{ formatBytes(snapshot?.system?.disk_total_bytes ?? null) }}</div>
        </div>
      </div>

      <div class="node-detail-grid">
        <div class="stack-lg">
          <NodeTrafficPanel
            :event-id="selectedEventId"
            :node-id="nodeId"
            :window="scope.window.value"
            :historical="historical"
            :refresh-sources="scope.watchSources"
            :utc="ui.utc"
          />

          <div v-if="historical" class="alert alert-info">
            历史模式：指标图表按所选窗口渲染；上方“当前状态 / 当前快照”区域明确来自最新数据，不代表历史时点状态。
          </div>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">节点网卡与系统指标（metrics 采样）</div>
              <div class="panel__actions">
                <span class="tiny muted">
                  {{ samples }} 个采样点 · 步长 {{ metrics.data.value?.step_seconds ?? '—' }}s
                </span>
                <span v-if="metrics.data.value?.truncated" class="badge badge--muted" title="请求分辨率超过上限，已按服务端步长降采样">
                  已降采样
                </span>
              </div>
            </div>
            <div class="panel__body stack-lg">
              <div v-if="metrics.error.value">
                <ErrorState :error="metrics.error.value" @retry="metrics.refetch()" />
              </div>
              <template v-else>
                <div class="chart-block">
                  <div class="chart-block__title">CPU 使用率（%）</div>
                  <TimeSeriesChart
                    :series="[{ key: 'cpu', label: 'CPU %', color: 'var(--chart-1)' }]"
                    :points="cpuPoints"
                    :from="scope.from.value"
                    :to="scope.to.value"
                    :y-format="yPercent"
                    :markers="markers"
                    :height="130"
                  />
                </div>
                <div class="chart-block">
                  <div class="chart-block__title">网卡吞吐（节点 metrics 采样；字节/秒）</div>
                  <TimeSeriesChart
                    :series="[
                      { key: 'rx', label: '接收', color: 'var(--chart-1)' },
                      { key: 'tx', label: '发送', color: 'var(--chart-4)' },
                    ]"
                    :points="netPoints"
                    :from="scope.from.value"
                    :to="scope.to.value"
                    :y-format="yRate"
                    :markers="markers"
                    :height="150"
                  />
                  <p class="tiny faint">
                    网卡字节来自 cumulative counter 差分；计数器重置或采样缺口会以空值断线（reset_before 标记），不会插值。该数据不是代理观测下界流量。
                  </p>
                </div>
                <div class="grid grid--2">
                  <div class="chart-block">
                    <div class="chart-block__title">已用内存（字节）</div>
                    <TimeSeriesChart
                      :series="[{ key: 'mem', label: '已用内存', color: 'var(--chart-2)' }]"
                      :points="memPoints"
                      :from="scope.from.value"
                      :to="scope.to.value"
                      :y-format="yBytes"
                      :height="120"
                    />
                  </div>
                  <div class="chart-block">
                    <div class="chart-block__title">活动连接（节点采样）</div>
                    <TimeSeriesChart
                      :series="[{ key: 'conns', label: '活动连接', color: 'var(--chart-5)' }]"
                      :points="connPoints"
                      :from="scope.from.value"
                      :to="scope.to.value"
                      :y-format="yCount"
                      :height="120"
                    />
                  </div>
                </div>
              </template>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">最近事件（当前范围，按节点过滤）</div>
              <RouterLink class="btn btn-sm" to="/timeline">完整时间线</RouterLink>
            </div>
            <div class="panel__body panel__body--flush">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>类型</th>
                    <th>来源</th>
                    <th>严重度</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="item in nodeEvents" :key="item.id">
                    <td class="mono small">{{ formatEpoch(item.at, { utc: ui.utc, withSeconds: true }) }}</td>
                    <td>{{ timelineTypeLabel(item.type) }}</td>
                    <td>
                      <span class="tiny">{{ item.derived ? '派生' : '记录' }}</span>
                    </td>
                    <td><StatusPill :status="item.severity" kind="severity" /></td>
                    <td class="truncate">
                      {{ item.type === 'agent_event' ? eventKindLabel(String(item.detail?.kind ?? '')) : item.title }}
                    </td>
                  </tr>
                  <tr v-if="nodeEvents.length === 0">
                    <td colspan="5" class="muted small">当前范围内该节点没有事件记录。</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <div class="stack-lg">
          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">{{ historical ? '历史时点快照' : '当前状态 · 最新快照' }}</div>
              <StatusPill v-if="historical" status="stale" label="历史观测" />
            </div>
            <div class="panel__body">
              <div v-if="historical && detail.data.value?.existed_at === false" class="alert alert-warn tiny">
                该时点节点尚未注册或已撤销：历史状态不可证明，节点当前记录/状态仅作参考，不会被当作该时点状态。
              </div>
              <div v-else-if="detail.data.value?.snapshot_is_historical && detail.data.value?.observation_at" class="alert alert-info tiny">
                该快照采集于 {{ formatEpoch(detail.data.value.observation_at, { utc: ui.utc, withSeconds: true }) }}
                （{{ formatAge(detail.data.value.observation_age_seconds) }}），是所请求时点之前最近的一次观测；查询时点之后的数据不会被使用。
              </div>
              <div v-else-if="historical" class="alert alert-warn tiny">
                所请求时点没有可用快照：历史状态不可证明，显示为 unavailable，而不是用当前快照回填。
              </div>
              <dl class="facts">
                <div class="facts__row"><dt>采集时间</dt><dd>{{ formatEpoch(snapshot?.collected_at ?? null, { utc: ui.utc, withSeconds: true }) }}</dd></div>
                <div v-if="detail.data.value?.observation_at" class="facts__row">
                  <dt>观测年龄</dt><dd>{{ formatAge(detail.data.value.observation_age_seconds) }}</dd>
                </div>
                <div class="facts__row"><dt>主机</dt><dd>{{ snapshot ? `${snapshot.host_os} ${snapshot.host_arch}` : '—' }}</dd></div>
                <div class="facts__row"><dt>内核</dt><dd class="mono small">{{ snapshot?.host_kernel ?? '—' }}</dd></div>
                <div class="facts__row"><dt>Agent 运行</dt><dd>{{ snapshot ? formatDuration(snapshot.agent_uptime_s) : '—' }}</dd></div>
                <div class="facts__row"><dt>计数器纪元</dt><dd class="mono tiny">{{ snapshot?.counter_epoch ?? '—' }}</dd></div>
                <div class="facts__row">
                  <dt>契约版本</dt>
                  <dd>{{ snapshot?.contract_revision ? `rev-${snapshot.contract_revision}` : 'rev-5 基础快照' }}</dd>
                </div>
              </dl>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header"><div class="panel__title">来源可用性</div></div>
            <div class="panel__body stack">
              <div v-for="entry in [
                { label: 'system', value: snapshot?.availability.system },
                { label: 'services', value: snapshot?.availability.services },
                { label: 'protocols', value: snapshot?.availability.protocols },
                { label: 'traffic', value: snapshot?.availability.traffic },
                { label: 'clients', value: snapshot?.availability.clients },
              ]" :key="entry.label" class="row-between small">
                <span class="mono">{{ entry.label }}</span>
                <StatusPill :status="entry.value" kind="availability" />
              </div>
              <div v-if="memUsagePercent !== null" class="stack">
                <div class="row-between small"><span class="muted">内存使用</span><span>{{ formatPercent(memUsagePercent) }}</span></div>
                <MeterBar :value="snapshot?.system?.mem_used_bytes ?? null" :max="snapshot?.system?.mem_total_bytes ?? null" />
              </div>
              <div v-if="diskUsagePercent !== null" class="stack">
                <div class="row-between small"><span class="muted">磁盘使用</span><span>{{ formatPercent(diskUsagePercent) }}</span></div>
                <MeterBar :value="snapshot?.system?.disk_used_bytes ?? null" :max="snapshot?.system?.disk_total_bytes ?? null" />
                <span class="tiny faint">磁盘占用来自节点上报，不是中心侧估算。</span>
              </div>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header"><div class="panel__title">服务</div></div>
            <div class="panel__body panel__body--flush">
              <table class="data-table">
                <tbody>
                  <tr v-for="service in services" :key="service.name">
                    <td class="mono">{{ service.name }}</td>
                    <td><StatusPill :status="service.state" kind="service" /></td>
                  </tr>
                  <tr v-if="services.length === 0"><td class="muted small">不可用或无观测。</td></tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header"><div class="panel__title">协议</div></div>
            <div class="panel__body panel__body--flush">
              <table class="data-table">
                <tbody>
                  <tr v-for="protocol in protocols" :key="`${protocol.kind}:${protocol.inbound_tag}`">
                    <td class="mono small">{{ protocol.kind }}</td>
                    <td class="mono small">{{ protocol.inbound_tag }}</td>
                    <td><StatusPill :status="protocol.state" kind="protocol" /></td>
                  </tr>
                  <tr v-if="protocols.length === 0"><td class="muted small">不可用或无观测。</td></tr>
                </tbody>
              </table>
            </div>
          </section>

          <section v-if="clients" class="panel">
            <div class="panel__header"><div class="panel__title">客户端摘要</div></div>
            <div class="panel__body">
              <dl class="facts">
                <div class="facts__row"><dt>活动</dt><dd>{{ formatNumber(clients.active) }}</dd></div>
                <div class="facts__row"><dt>跟踪</dt><dd>{{ formatNumber(clients.tracked) }}</dd></div>
              </dl>
              <table v-if="clients.summaries.length" class="data-table">
                <thead><tr><th>设备引用</th><th class="is-numeric">活动</th><th class="is-numeric">上行</th><th class="is-numeric">下行</th></tr></thead>
                <tbody>
                  <tr v-for="summary in clients.summaries" :key="summary.device_ref">
                    <td class="mono tiny truncate">{{ summary.device_ref }}</td>
                    <td class="is-numeric">{{ formatNumber(summary.active) }}</td>
                    <td class="is-numeric">{{ formatBytes(summary.uplink_bytes) }}</td>
                    <td class="is-numeric">{{ formatBytes(summary.downlink_bytes) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header"><div class="panel__title">配置历史</div></div>
            <div class="panel__body panel__body--flush">
              <table class="data-table">
                <thead><tr><th>版本</th><th>生效时间</th><th>周期</th></tr></thead>
                <tbody>
                  <tr
                    v-for="entry in configHistory"
                    :key="entry.effective_from"
                    :class="{ 'is-selected': effectiveConfigVersion === entry.config_version }"
                  >
                    <td class="numeric">v{{ entry.config_version }}</td>
                    <td class="mono small">{{ formatEpoch(entry.effective_from, { utc: ui.utc, withSeconds: true }) }}</td>
                    <td class="numeric">{{ entry.cadence_seconds }}s</td>
                    <td class="tiny">
                      <span v-if="effectiveConfigVersion === entry.config_version" class="badge badge--accent">
                        {{ historical ? '所选时点生效' : '当前生效' }}
                      </span>
                    </td>
                  </tr>
                  <tr v-if="configHistory.length === 0"><td colspan="3" class="muted small">没有配置历史。</td></tr>
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </template>

    <div v-else class="panel">
      <div class="panel__body stack">
        <span class="skeleton" style="height: 14px; width: 30%" />
        <span class="skeleton" style="height: 120px" />
        <span class="skeleton" style="height: 120px" />
      </div>
    </div>

    <p class="tiny faint">
      图表同步：同一页面内所有时间序列共享十字线与缩放范围（uPlot link）。时间轴为监控时钟；CPU/内存/磁盘来自节点采样，网络吞吐来自网卡计数器差分，二者都不是代理观测下界字节。
    </p>
  </div>
</template>

<style scoped>
.small-mono {
  font-size: var(--text-lg);
  font-family: var(--font-mono);
}

.chart-block {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  min-width: 0;
}

.chart-block__title {
  font-size: var(--text-xs);
  color: var(--text-secondary);
  font-weight: var(--weight-medium);
}
</style>
