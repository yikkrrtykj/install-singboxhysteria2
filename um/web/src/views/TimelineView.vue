<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchTimeline, type TimelineItem } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import {
  eventKindLabel,
  formatEpoch,
  formatNumber,
  reasonLabel,
  severityDescriptor,
  sourceLabel,
  timelineTypeLabel,
} from '@/utils/format'

const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)

const limit = ref(200)
const typeFilter = ref('')
const severityFilter = ref('')
const derivedFilter = ref<'all' | 'recorded' | 'derived'>('all')

const timeline = useQuery(
  () =>
    selectedEventId.value
      ? `mon:timeline:${selectedEventId.value}:${scope.from.value}:${scope.to.value}:${limit.value}`
      : '',
  (signal) => fetchTimeline(selectedEventId.value, { from: scope.from.value, to: scope.to.value }, limit.value, signal),
  { ttlMs: 10_000, watchSources: [...scope.watchSources, () => limit.value] },
)

const items = computed<TimelineItem[]>(() => {
  let list = timeline.data.value?.items ?? []
  if (typeFilter.value) list = list.filter((item) => item.type === typeFilter.value)
  if (severityFilter.value) list = list.filter((item) => item.severity === severityFilter.value)
  if (derivedFilter.value !== 'all') {
    list = list.filter((item) => (derivedFilter.value === 'derived' ? item.derived : !item.derived))
  }
  return list
})

const grouped = computed(() => {
  const groups = new Map<string, TimelineItem[]>()
  for (const item of items.value) {
    const date = new Date(item.at * 1000)
    const pad = (value: number): string => String(value).padStart(2, '0')
    const key = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
    const list = groups.get(key) ?? []
    list.push(item)
    groups.set(key, list)
  }
  return [...groups.entries()].map(([day, list]) => ({ day, items: list }))
})

const typeOptions = [
  { value: '', label: '全部类型' },
  { value: 'agent_event', label: timelineTypeLabel('agent_event') },
  { value: 'config_change', label: timelineTypeLabel('config_change') },
  { value: 'mapping_change', label: timelineTypeLabel('mapping_change') },
  { value: 'node_revoked', label: timelineTypeLabel('node_revoked') },
  { value: 'monitor_epoch_reset', label: timelineTypeLabel('monitor_epoch_reset') },
  { value: 'observation_gap', label: timelineTypeLabel('observation_gap') },
]

const severityOptions = [
  { value: '', label: '全部严重度' },
  { value: 'info', label: severityDescriptor('info').label },
  { value: 'warning', label: severityDescriptor('warning').label },
  { value: 'critical', label: severityDescriptor('critical').label },
]

function detailEntries(item: TimelineItem): Array<{ key: string; value: string }> {
  const entries: Array<{ key: string; value: string }> = []
  const detail = item.detail ?? {}
  const event = typeof detail.event === 'object' && detail.event !== null ? (detail.event as Record<string, unknown>) : null
  if (event) {
    for (const [key, value] of Object.entries(event)) {
      if (value === null || value === undefined) continue
      entries.push({ key, value: String(value) })
    }
  }
  for (const [key, value] of Object.entries(detail)) {
    if (key === 'event') continue
    if (key === 'kind') continue
    if (value === null || value === undefined) continue
    entries.push({ key, value: typeof value === 'object' ? JSON.stringify(value) : String(value) })
  }
  return entries.slice(0, 8)
}

function itemTitle(item: TimelineItem): string {
  if (item.type === 'agent_event') {
    return eventKindLabel(String(item.detail?.kind ?? ''))
  }
  return timelineTypeLabel(item.type)
}

function itemNodeId(item: TimelineItem): string | null {
  return item.node_id ?? null
}

function dayLabel(day: string): string {
  if (day === new Date().toISOString().slice(0, 10)) return `今天 · ${day}`
  return day
}
</script>

<template>
  <div class="page">
    <PageHeader
      title="事件时间线"
      subtitle="合并记录事件与派生观测缺口；派生项明确标记为 derived，不表示因果或精确故障起止时间。"
    >
      <template #actions>
        <RouterLink class="btn btn-sm" to="/">事件总览</RouterLink>
        <RouterLink class="btn btn-sm" to="/topology">A/B 关联</RouterLink>
      </template>
    </PageHeader>

    <ErrorState v-if="timeline.error.value" :error="timeline.error.value" @retry="timeline.refetch()" />

    <section v-else class="panel">
      <div class="filter-bar">
        <select v-model="typeFilter" aria-label="按类型过滤">
          <option v-for="option in typeOptions" :key="option.value" :value="option.value">{{ option.label }}</option>
        </select>
        <select v-model="severityFilter" aria-label="按严重度过滤">
          <option v-for="option in severityOptions" :key="option.value" :value="option.value">{{ option.label }}</option>
        </select>
        <select v-model="derivedFilter" aria-label="按记录/派生过滤">
          <option value="all">全部来源</option>
          <option value="recorded">仅记录事件</option>
          <option value="derived">仅派生项</option>
        </select>
        <select v-model.number="limit" aria-label="条数">
          <option :value="100">100 条</option>
          <option :value="200">200 条</option>
          <option :value="500">500 条</option>
        </select>
        <span class="grow" />
        <span v-if="timeline.data.value?.truncated" class="badge badge--muted" title="服务端返回的条目达到上限">
          已截断
        </span>
        <span class="tiny muted">
          {{ formatNumber(items.length) }} 条 · 窗口
          {{ formatEpoch(scope.from.value, { utc: ui.utc }) }} → {{ formatEpoch(scope.to.value, { utc: ui.utc }) }}
        </span>
      </div>

      <div v-if="items.length === 0" class="panel__body">
        <EmptyState title="窗口内没有时间线条目" detail="尝试扩大时间范围，或切换记录/派生过滤条件。" />
      </div>

      <div v-else class="timeline">
        <template v-for="group in grouped" :key="group.day">
          <div class="timeline-day">{{ dayLabel(group.day) }}</div>
          <div
            v-for="item in group.items"
            :key="item.id"
            class="timeline-item"
          >
            <div class="timeline-item__time">
              {{ formatEpoch(item.at, { utc: ui.utc, withSeconds: true }) }}
            </div>
            <div class="timeline-item__glyph">
              <span
                class="timeline-glyph"
                :class="`timeline-glyph--${severityDescriptor(item.severity).tone}`"
                :title="severityDescriptor(item.severity).label"
              >{{ severityDescriptor(item.severity).glyph }}</span>
            </div>
            <div class="timeline-item__body">
              <div class="timeline-item__title">{{ itemTitle(item) }}</div>
              <div class="timeline-item__meta">
                <span>{{ item.derived ? '派生' : '记录' }}</span>
                <span class="mono tiny">{{ sourceLabel(item.source) }}</span>
                <span v-if="itemNodeId(item)">{{ itemNodeId(item) }}</span>
                <span v-for="entry in detailEntries(item)" :key="entry.key" class="timeline-detail">
                  {{ entry.key }}: {{ entry.key === 'reason' || entry.key === 'reason_code' ? reasonLabel(entry.value) : entry.value }}
                </span>
              </div>
            </div>
            <div class="timeline-item__actions">
              <StatusPill :status="item.severity" kind="severity" />
              <RouterLink
                v-if="itemNodeId(item)"
                class="btn btn-ghost btn-sm"
                :to="{
                  name: 'node-detail',
                  params: { nodeId: itemNodeId(item) },
                  query: {
                    from: String(Math.max(0, item.at - 900)),
                    // The service rejects future instants; clamp the drill-down
                    // window so a recent event never links to a future range.
                    to: String(Math.min(item.at + 900, Math.floor(Date.now() / 1000))),
                  },
                }"
              >
                节点（历史范围）
              </RouterLink>
            </div>
          </div>
        </template>
      </div>
    </section>

    <p class="tiny faint">
      观测缺口（observation_gap）由 900 秒指标桶推导：相邻有采样的桶间隔超过两个桶即标记为缺口，精度为桶级，不代表精确中断起止。配置/映射变更只说明版本生效时间，不推断其影响。
    </p>
  </div>
</template>

<style scoped>
.timeline-day {
  position: sticky;
  top: 0;
  z-index: 2;
  padding: var(--space-2) var(--space-4);
  background: var(--bg-subtle);
  border-bottom: 1px solid var(--border-subtle);
  font-size: var(--text-xs);
  color: var(--text-secondary);
  font-weight: var(--weight-medium);
}

.timeline-glyph {
  font-size: 11px;
}

.timeline-glyph--ok {
  color: var(--ok);
}
.timeline-glyph--warn {
  color: var(--warn);
}
.timeline-glyph--critical {
  color: var(--critical);
}
.timeline-glyph--info {
  color: var(--info);
}
.timeline-glyph--neutral {
  color: var(--neutral);
}

.timeline-detail {
  font-family: var(--font-mono);
  font-size: var(--text-2xs);
  color: var(--text-muted);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-xs);
  padding: 0 var(--space-2);
}
</style>
