<script setup lang="ts">
/**
 * Event-level rev-7 protocol traffic panel.
 *
 * - Shows per-VPS per-inbound observed lower-bound rates and coverage.
 * - Cross-node aggregation is only rendered when the sampling window, quality
 *   and freshness are compatible (`aggregateEventTraffic`); otherwise the panel
 *   shows per-node values + the explicit reason aggregation is blocked.
 * - Drilldown: node link carries `?inbound=<tag>` so the VPS detail opens the
 *   exact protocol/inbound.
 */
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { useQuery } from '@/composables/useQuery'
import { fetchTrafficHistory, fetchTrafficLatest } from '@/api/traffic'
import {
  aggregateEventTraffic,
  formatLowerBoundBytes,
  formatObservedRate,
  kindLabel,
  observationStateFromPoints,
  summarizeEventTraffic,
  trafficCoverage,
} from '@/utils/traffic'
import StatusPill from '@/components/ds/StatusPill.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import { formatAge, formatEpoch } from '@/utils/format'

const props = defineProps<{
  eventId: string
  eventNodeTotal: number
  historical: boolean
  at: number
  refreshSources: Array<() => unknown>
  utc: boolean
}>()

const traffic = useQuery(
  () =>
    props.eventId
      ? props.historical
        ? `mon:traffic:history:event:${props.eventId}:${props.at}`
        : `mon:traffic:latest:${props.eventId}`
      : '',
  (signal) => {
    if (!props.historical) {
      return fetchTrafficLatest({ eventId: props.eventId, limit: 2000 }, signal)
    }
    // Historical panel: bounded history ending at the requested instant; rows
    // later than `at` are never requested. The traffic-history contract caps
    // step_seconds at 3600, so clamp it explicitly (otherwise the API returns
    // 400 invalid_request for long historical windows).
    const from = Math.max(0, props.at - 24 * 3600)
    const span = Math.max(60, props.at - from)
    const step = Math.min(3600, Math.max(60, Math.ceil(span / 600)))
    return fetchTrafficHistory(
      { eventId: props.eventId, from, to: props.at, limit: 2000, stepSeconds: step },
      signal,
    )
  },
  { ttlMs: 10_000, watchSources: props.refreshSources },
)

const now = computed(() => Math.floor(Date.now() / 1000))
const referenceAt = computed(() => (props.historical ? props.at : now.value))
const points = computed(() => traffic.data.value?.points ?? [])
const observations = computed(() => {
  if (!props.historical) return traffic.data.value?.observations ?? []
  // History rows carry point-level freshness/quality; synthesize the equivalent
  // observation state so fresh historical data is not reported unavailable.
  return observationStateFromPoints(points.value)
})
const summaries = computed(() => summarizeEventTraffic(points.value, observations.value, referenceAt.value))
const aggregation = computed(() => aggregateEventTraffic(summaries.value, observations.value))
const coverage = computed(() => {
  const base = trafficCoverage(summaries.value, props.eventNodeTotal)
  return {
    nodesWithObservation: base.reported,
    total: base.total,
    percent: base.percent,
    fresh: aggregation.value.freshNodes,
    stale: aggregation.value.staleNodes,
    unavailable: aggregation.value.unavailableNodes,
  }
})

function nodeLink(nodeId: string, inboundTag: string): { name: string; params: { nodeId: string }; query: { inbound: string } } {
  return { name: 'node-detail', params: { nodeId }, query: { inbound: inboundTag } }
}
</script>

<template>
  <section class="panel">
    <div class="panel__header">
      <div class="panel__title">协议流量（rev-7 观测）</div>
      <div class="panel__actions">
        <span v-if="traffic.data.value?.truncated" class="badge badge--muted" title="服务端行数上限 2000">
          已截断
        </span>
        <span class="chip">{{ historical ? `历史截至 ${formatEpoch(at, { utc })}` : '当前实时' }}</span>
        <span class="tiny muted">
          有观测的节点 {{ coverage.nodesWithObservation }} / 事件节点 {{ coverage.total }}
          <template v-if="coverage.percent !== null">（{{ coverage.percent }}%）</template>
        </span>
      </div>
    </div>

    <ErrorState v-if="traffic.error.value" :error="traffic.error.value" @retry="traffic.refetch()" />

    <div v-else-if="summaries.length === 0" class="panel__body">
      <EmptyState
        title="没有 rev-7 协议观测"
        detail="该事件在所选范围内没有正常化的 Reality/Hysteria2 观测；可能是节点未启用 monitor_export、尚未上报，或数据不可用。"
      />
    </div>

    <div v-else class="panel__body stack-lg">
      <div class="coverage-row">
        <span class="chip">有观测 {{ coverage.nodesWithObservation }} / {{ coverage.total }}</span>
        <span class="chip">fresh {{ coverage.fresh }}</span>
        <span class="chip">stale {{ coverage.stale }}</span>
        <span class="chip">unavailable {{ coverage.unavailable }}</span>
        <span class="grow" />
        <span class="tiny faint">
          速率字段按字节/秒（B/s）展示；跨节点合计仅在采样窗口、质量与观测时间口径一致时给出，且始终是观测下界。
          {{ historical ? '历史数据仅使用不晚于所选时点的观测；事件总览历史流量使用近 24 h（服务端上限），不表示完整的所选窗口。' : '' }}
        </span>
      </div>

      <div v-if="aggregation.aggregates.length" class="stack">
        <div class="card-title">可聚合的协议速率（观测下界）</div>
        <table class="data-table">
          <thead>
            <tr>
              <th>协议</th>
              <th>入站</th>
              <th class="is-numeric">节点</th>
              <th class="is-numeric">上行 ≥</th>
              <th class="is-numeric">下行 ≥</th>
              <th>采样窗口</th>
              <th>观测时间</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="aggregate in aggregation.aggregates" :key="`${aggregate.kind}:${aggregate.inboundTag}`">
              <td class="mono">{{ kindLabel(aggregate.kind) }}</td>
              <td class="mono">{{ aggregate.inboundTag }}</td>
              <td class="is-numeric">{{ aggregate.nodes }}</td>
              <td class="is-numeric">{{ formatObservedRate(aggregate.uplinkRateBps) }}</td>
              <td class="is-numeric">{{ formatObservedRate(aggregate.downlinkRateBps) }}</td>
              <td>{{ aggregate.rateWindowSeconds ? `${aggregate.rateWindowSeconds}s` : '—' }}</td>
              <td class="mono small">{{ formatEpoch(aggregate.oldestObservedAt, { utc }) }} → {{ formatEpoch(aggregate.newestObservedAt, { utc }) }}</td>
            </tr>
          </tbody>
        </table>
        <p class="tiny faint">
          “≥” 表示这些数值基于各节点观测到的 lower-bound 速率求和，是下界而非精确总量；不同采样窗口/质量/新鲜度的数据不会被合并。
        </p>
      </div>

      <div v-if="aggregation.aggregateBlocked.length" class="aggregate-blocked">
        <div class="tiny muted">未聚合的观测：</div>
        <ul class="tiny faint">
          <li v-for="reason in aggregation.aggregateBlocked" :key="reason">{{ reason }}</li>
        </ul>
        <p class="tiny faint">以下按 VPS 展示独立观测值；不做跨节点求和。</p>
      </div>

      <table class="data-table">
        <thead>
          <tr>
            <th>VPS / 节点</th>
            <th>入站</th>
            <th>状态</th>
            <th class="is-numeric">上行速率</th>
            <th class="is-numeric">下行速率</th>
            <th class="is-numeric">活动连接</th>
            <th class="is-numeric">累计下界（上/下）</th>
            <th>采样窗口</th>
            <th>观测时间</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <template v-for="summary in summaries" :key="summary.nodeId">
            <tr v-for="inbound in summary.inbounds" :key="`${summary.nodeId}:${inbound.key}`">
              <td class="mono small">
                <div class="truncate" :title="summary.nodeId">{{ summary.nodeId }}</div>
              </td>
              <td>
                <span class="mono small">{{ kindLabel(inbound.kind) }}</span>
                <span class="tiny muted"> / {{ inbound.inboundTag }}</span>
              </td>
              <td>
                <StatusPill
                  :status="inbound.state === 'ok' ? 'fresh' : inbound.state"
                  :kind="inbound.state === 'ok' || inbound.state === 'stale' || inbound.state === 'unavailable' ? 'freshness' : 'availability'"
                  :label="inbound.state === 'ok' ? '新鲜' : inbound.state === 'stale' ? '陈旧' : inbound.state === 'unavailable' ? '不可用' : '未知'"
                />
                <span v-if="inbound.quality !== 'lower_bound'" class="badge badge--muted" title="观测质量不是 lower_bound">
                  {{ inbound.quality }}
                </span>
              </td>
              <td class="is-numeric mono">{{ formatObservedRate(inbound.uplinkRateBps) }}</td>
              <td class="is-numeric mono">{{ formatObservedRate(inbound.downlinkRateBps) }}</td>
              <td class="is-numeric">{{ inbound.activeConnections ?? '—' }}</td>
              <td class="is-numeric mono tiny">
                {{ formatLowerBoundBytes(inbound.uplinkLowerBoundBytes) }} /
                {{ formatLowerBoundBytes(inbound.downlinkLowerBoundBytes) }}
              </td>
              <td class="tiny">{{ inbound.rateWindowSeconds === null ? '未知' : `${inbound.rateWindowSeconds}s` }}</td>
              <td class="mono tiny">
                {{ formatEpoch(inbound.observedAt, { utc, withSeconds: true }) }}
                <div class="faint">{{ formatAge(inbound.ageSeconds) }}</div>
              </td>
              <td>
                <RouterLink class="btn btn-ghost btn-sm" :to="nodeLink(summary.nodeId, inbound.inboundTag)">
                  详情
                </RouterLink>
              </td>
            </tr>
          </template>
        </tbody>
      </table>

      <p class="tiny faint">
        协议流量来自 monitor_readonly_export（rev-7）的观测下界，与节点网卡（metrics 采样）字节完全不同，二者不会相加；64-report raw ring 与 900s bucket 的语义以 UM-LT consumer contract 为准，跨 epoch 不做差分。
      </p>
    </div>
  </section>
</template>

<style scoped>
.coverage-row {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  flex-wrap: wrap;
}

.aggregate-blocked {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  padding: var(--space-3);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  background: var(--bg-inset);
}

.aggregate-blocked ul {
  margin: 0;
  padding-left: var(--space-5);
}
</style>
