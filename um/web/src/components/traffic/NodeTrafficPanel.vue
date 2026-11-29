<script setup lang="ts">
/**
 * VPS detail rev-7 protocol traffic panel.
 *
 * Displays Reality/Hysteria2 per-inbound observed lower-bound rates, active
 * connections, cumulative lower bounds, source epoch, freshness, quality and
 * observation time, with an inbound selector and history charts that share the
 * global linked time axis (epoch/gap aware).
 */
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useQuery } from '@/composables/useQuery'
import {
  fetchTrafficHistory,
  fetchTrafficLatest,
  type TrafficObservationState,
  type TrafficPoint,
} from '@/api/traffic'
import type { TimeWindow } from '@/api/monitoring'
import {
  buildTrafficSeries,
  formatLowerBoundBytes,
  formatObservedRate,
  kindLabel,
  latestPerSeries,
  summarizeNodeTraffic,
  type TrafficInboundSummary,
} from '@/utils/traffic'
import StatusPill from '@/components/ds/StatusPill.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import TimeSeriesChart from '@/components/charts/TimeSeriesChart.vue'
import { formatAge, formatEpoch } from '@/utils/format'

const props = defineProps<{
  eventId: string
  nodeId: string
  window: TimeWindow
  historical: boolean
  refreshSources: Array<() => unknown>
  utc: boolean
}>()

const route = useRoute()
const router = useRouter()

const trafficLatest = useQuery(
  () => (props.eventId && props.nodeId ? `mon:traffic:node:${props.nodeId}` : ''),
  (signal) => fetchTrafficLatest({ eventId: props.eventId, nodeId: props.nodeId, limit: 2000 }, signal),
  { ttlMs: 10_000, watchSources: props.refreshSources },
)

const trafficHistory = useQuery(
  () =>
    props.eventId && props.nodeId
      ? `mon:traffic:history:${props.nodeId}:${props.window.from}:${props.window.to}`
      : '',
  (signal) =>
    fetchTrafficHistory(
      {
        eventId: props.eventId,
        nodeId: props.nodeId,
        from: props.window.from,
        to: props.window.to,
        limit: 2000,
      },
      signal,
    ),
  { ttlMs: 10_000, watchSources: props.refreshSources },
)

const now = computed(() => Math.floor(Date.now() / 1000))
const summaries = computed(() => {
  if (props.historical) {
    // Historical cards/summaries come from bounded history rows at or before the
    // window end; the latest endpoint is never used to fill a historical panel.
    const points = (trafficHistory.data.value?.points ?? []).filter(
      (point) => point.observed_at <= props.window.to,
    )
    // History rows carry the point-level state but no separate observation
    // object; synthesize the equivalent observation state from each series'
    // latest bounded row so the card can label freshness/rate honestly.
    const historicalObservations: TrafficObservationState[] = [...latestPerSeries(points).values()].map(
      (point) => ({
        event_id: point.event_id,
        node_id: point.node_id,
        source_epoch: point.source_epoch,
        sequence: point.sequence,
        observed_at: point.observed_at,
        collected_at: point.collected_at,
        availability: point.availability,
        freshness: point.freshness,
        active_connections: point.active_connections,
        rate_window_seconds: null,
        counter_scope: point.counter_scope,
        exactness: point.exactness,
      }),
    )
    return summarizeNodeTraffic(points, historicalObservations, props.window.to)
  }
  return summarizeNodeTraffic(
    trafficLatest.data.value?.points ?? [],
    trafficLatest.data.value?.observations,
    now.value,
  )
})

const inbounds = computed(() => {
  const seen = new Map<string, { tag: string; kind: string }>()
  for (const summary of summaries.value) {
    seen.set(summary.key, { tag: summary.inboundTag, kind: summary.kind })
  }
  return [...seen.entries()].map(([key, value]) => ({ key, ...value }))
})

const selectedKey = ref<string>('')
const requestedInbound = typeof route.query.inbound === 'string' ? route.query.inbound : ''

function reconcileSelection(): void {
  const list = inbounds.value
  if (list.length === 0) {
    selectedKey.value = ''
    return
  }
  if (requestedInbound) {
    const match = list.find((item) => item.tag === requestedInbound)
    if (match) {
      selectedKey.value = match.key
      return
    }
  }
  if (!list.some((item) => item.key === selectedKey.value)) {
    selectedKey.value = list[0].key
  }
}

watch(inbounds, reconcileSelection, { immediate: true })

function onInboundChange(event: Event): void {
  selectedKey.value = (event.target as HTMLSelectElement).value
  const selected = summaries.value.find((item) => item.key === selectedKey.value)
  if (selected) {
    void router.replace({ query: { ...route.query, inbound: selected.inboundTag } })
  }
}

const selected = computed(() => summaries.value.find((item) => item.key === selectedKey.value) ?? null)

const selectedPoints = computed<TrafficPoint[]>(() => {
  if (!selected.value) return []
  return (trafficHistory.data.value?.points ?? []).filter(
    (point) => point.node_id === selected.value?.nodeId && point.inbound_tag === selected.value?.inboundTag,
  )
})

const chartStepSeconds = computed(() => {
  const windows = (trafficLatest.data.value?.observations ?? [])
    .map((item) => item.rate_window_seconds)
    .filter((value): value is number => typeof value === 'number' && value > 0)
  if (windows.length > 0) return Math.max(...windows)
  // Historical rows carry no current rate-window; use the 60 s rev-7 window the
  // contract guarantees for daemon rate export rather than guessing from deltas.
  return 60
})
const rateSeries = computed(() =>
  buildTrafficSeries(selectedPoints.value, 'uplink_rate', { stepSeconds: chartStepSeconds.value }),
)
const downlinkSeries = computed(() =>
  buildTrafficSeries(selectedPoints.value, 'downlink_rate', { stepSeconds: chartStepSeconds.value }),
)
const cumulativeSeries = computed(() => buildTrafficSeries(selectedPoints.value, 'uplink_lower_bound'))

const rateChartPoints = computed(() => {
  const up = rateSeries.value.points
  const down = downlinkSeries.value.points
  return up.map((point, index) => ({
    at: point.at,
    uplink: point.value,
    downlink: down[index]?.value ?? null,
  }))
})

const cumulativeChartPoints = computed(() => {
  const up = cumulativeSeries.value.points
  const down = buildTrafficSeries(selectedPoints.value, 'downlink_lower_bound').points
  return up.map((point, index) => ({
    at: point.at,
    uplink: point.value,
    downlink: down[index]?.value ?? null,
  }))
})

const markers = computed(() => {
  const list: Array<{ at: number; label: string; severity?: string }> = []
  for (const change of rateSeries.value.epochChanges) {
    list.push({ at: change.at, label: 'source epoch', severity: 'info' })
  }
  for (const gap of rateSeries.value.gaps) {
    list.push({ at: gap.at, label: '观测缺口', severity: 'warning' })
  }
  return list
})

const chartFrom = computed(() => props.window.from)
const chartTo = computed(() => props.window.to)

const yRate = (value: number): string => formatObservedRate(value, 'bytes')
const yBytes = (value: number): string => formatLowerBoundBytes(value)

function stateLabel(item: TrafficInboundSummary): string {
  switch (item.state) {
    case 'ok':
      return '新鲜'
    case 'stale':
      return '陈旧'
    case 'unavailable':
      return '不可用'
    default:
      return '未知'
  }
}

const lastUpdated = computed(() => trafficLatest.lastUpdatedAt.value)
</script>

<template>
  <section class="panel">
    <div class="panel__header">
      <div class="panel__title">协议流量（rev-7 观测，观测下界）</div>
      <div class="panel__actions">
        <select
          v-if="inbounds.length > 0"
          :value="selectedKey"
          aria-label="选择协议入站"
          @change="onInboundChange"
        >
          <option v-for="inbound in inbounds" :key="inbound.key" :value="inbound.key">
            {{ kindLabel(inbound.kind) }} · {{ inbound.tag }}
          </option>
        </select>
        <span v-if="trafficHistory.data.value?.truncated" class="badge badge--muted" title="服务端行数上限 2000">
          已截断
        </span>
      </div>
    </div>

    <ErrorState v-if="trafficLatest.error.value" :error="trafficLatest.error.value" @retry="trafficLatest.refetch()" />

    <div v-else-if="summaries.length === 0" class="panel__body">
      <EmptyState
        title="该节点没有 rev-7 协议观测"
        detail="可能未启用 monitor_export、尚未上报，或数据源不可用；NIC 指标与该能力相互独立。"
      />
    </div>

    <div v-else class="panel__body stack-lg">
      <div v-if="historical" class="alert alert-info">
        历史模式：以下入站卡片、汇总与图表均只使用不晚于窗口结束
        {{ formatEpoch(window.to, { utc, withSeconds: true }) }} 的观测；节点派生状态与最新快照仍单独标注为当前状态。
      </div>

      <div class="inbound-cards">
        <div
          v-for="summary in summaries"
          :key="summary.key"
          class="inbound-card"
          :class="{ 'is-selected': summary.key === selectedKey }"
          @click="selectedKey = summary.key"
        >
          <div class="row-between">
            <span class="strong small">{{ kindLabel(summary.kind) }} · {{ summary.inboundTag }}</span>
            <StatusPill
              :status="summary.state === 'ok' ? 'fresh' : summary.state"
              :kind="summary.state === 'unavailable' ? 'availability' : 'freshness'"
              :label="stateLabel(summary)"
            />
          </div>
          <div class="inbound-card__rates">
            <span class="mono">↑ {{ formatObservedRate(summary.uplinkRateBps) }}</span>
            <span class="mono">↓ {{ formatObservedRate(summary.downlinkRateBps) }}</span>
            <span class="tiny muted">连接 {{ summary.activeConnections ?? '—' }}</span>
          </div>
          <div class="tiny muted">
            观测 {{ formatEpoch(summary.observedAt, { utc, withSeconds: true }) }}（{{ formatAge(summary.ageSeconds) }}）
            <span v-if="summary.rateWindowSeconds"> · 窗口 {{ summary.rateWindowSeconds }}s</span>
          </div>
          <div class="tiny faint mono">
            累计下界 {{ formatLowerBoundBytes(summary.uplinkLowerBoundBytes) }} /
            {{ formatLowerBoundBytes(summary.downlinkLowerBoundBytes) }}
          </div>
        </div>
      </div>

      <div v-if="selected" class="facts">
        <div class="facts__row"><dt>观测质量</dt><dd>{{ selected.quality }} · {{ selected.exactness }}</dd></div>
        <div class="facts__row"><dt>计数器范围</dt><dd class="mono small">{{ selected.counterScope }}</dd></div>
        <div class="facts__row"><dt>source epoch</dt><dd class="mono tiny">{{ selected.sourceEpoch || '—' }}</dd></div>
        <div class="facts__row"><dt>sequence</dt><dd>{{ selected.sequence ?? '—' }}</dd></div>
        <div class="facts__row"><dt>活动连接</dt><dd>{{ selected.activeConnections ?? '—' }}</dd></div>
        <div class="facts__row"><dt>最近观测</dt><dd>{{ formatEpoch(selected.observedAt, { utc, withSeconds: true }) }} · {{ formatAge(selected.ageSeconds) }}</dd></div>
      </div>

      <div class="alert alert-warn" v-if="selected?.state === 'unavailable'">
        该入站当前观测不可用（unavailable sentinel）：不展示为 0，也不沿用旧实时值；历史图表中的缺失点以断线表示。
      </div>
      <div class="alert alert-warn" v-else-if="selected?.state === 'stale'">
        该入站最近观测已陈旧（stale）：数值为最近一次观测，不代表当前正常状态。
      </div>

      <div v-if="trafficHistory.error.value" class="alert alert-error">历史流量读取失败：{{ trafficHistory.error.value.message }}</div>
      <template v-else>
        <div class="chart-block">
          <div class="chart-block__title">
            上行/下行观测速率（B/s；{{ selected ? `${kindLabel(selected.kind)} · ${selected.inboundTag}` : '全部' }}）
          </div>
          <TimeSeriesChart
            :series="[
              { key: 'uplink', label: '上行 B/s', color: 'var(--chart-1)' },
              { key: 'downlink', label: '下行 B/s', color: 'var(--chart-4)' },
            ]"
            :points="rateChartPoints"
            :from="chartFrom"
            :to="chartTo"
            :y-format="yRate"
            :markers="markers"
            :height="160"
            empty-text="该入站在所选范围内没有观测记录"
          />
          <p class="tiny faint">
            epoch 变化与观测缺口会断线并标记，不跨 epoch 差分、不插值；速率为观测下界（B/s），转 bit/s 需 ×8。
          </p>
        </div>
        <div class="chart-block">
          <div class="chart-block__title">累计观测下界字节（≥；同一 source epoch 内单调）</div>
          <TimeSeriesChart
            :series="[
              { key: 'uplink', label: '上行 ≥', color: 'var(--chart-2)' },
              { key: 'downlink', label: '下行 ≥', color: 'var(--chart-5)' },
            ]"
            :points="cumulativeChartPoints"
            :from="chartFrom"
            :to="chartTo"
            :y-format="yBytes"
            :height="150"
            empty-text="该入站在所选范围内没有累计观测"
          />
          <p class="tiny faint">
            累计值是该 source epoch 内的观测下界，不是计费流量、不是 daemon lifetime 总量、不是精确总量；epoch 重置处断线。
          </p>
        </div>
      </template>

      <p class="tiny faint">
        数据来源：GET /web/api/traffic/latest · /web/api/traffic/history（64-report raw ring + 900s bucket，最多 2000 行）；刷新于 {{ formatEpoch(lastUpdated ? Math.floor(lastUpdated / 1000) : null, { utc, withSeconds: true }) }}。NIC 吞吐与协议观测相互独立，从不相加。
      </p>
    </div>
  </section>
</template>

<style scoped>
.inbound-cards {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
  gap: var(--space-3);
}

.inbound-card {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  padding: var(--space-3);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  background: var(--bg-panel);
  cursor: pointer;
}

.inbound-card.is-selected {
  border-color: var(--accent);
  background: var(--bg-selected);
}

.inbound-card__rates {
  display: flex;
  align-items: baseline;
  gap: var(--space-3);
  flex-wrap: wrap;
  font-size: var(--text-sm);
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
