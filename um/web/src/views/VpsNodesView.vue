<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchNodes } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import DataTable, { type TableColumn, type TableRow } from '@/components/ds/DataTable.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import PaginationBar from '@/components/ds/PaginationBar.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import KpiTile from '@/components/ds/KpiTile.vue'
import MeterBar from '@/components/ds/MeterBar.vue'
import {
  formatAge,
  formatBytes,
  formatEpoch,
  formatNumber,
  statusDescriptor,
} from '@/utils/format'

const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)
const search = ref('')
const status = ref('')
const limit = ref(100)
const offset = ref(0)

const columns: TableColumn[] = [
  { key: 'derived_status', label: '状态', width: '92px', sortable: true },
  { key: 'display_alias', label: '节点 / 别名', sortable: true },
  { key: 'host', label: '主机', width: '150px' },
  { key: 'agent_version', label: 'Agent', width: '76px' },
  { key: 'config_version', label: '配置', width: '60px', numeric: true },
  { key: 'last_seen_at', label: '最近上报', width: '150px' },
  { key: 'snapshot_age_seconds', label: '快照年龄', width: '96px', numeric: true, sortable: true },
  { key: 'services', label: '服务', width: '104px' },
  { key: 'protocols', label: '协议', width: '104px' },
  { key: 'cpu', label: 'CPU', width: '96px' },
  { key: 'mem', label: '内存', width: '150px' },
  { key: 'actions', label: '', width: '60px' },
]

const nodesQuery = useQuery(
  () =>
    selectedEventId.value
      ? `mon:nodes:${selectedEventId.value}:${status.value}:${search.value}:${limit.value}:${offset.value}`
      : '',
  (signal) =>
    fetchNodes(
      {
        eventId: selectedEventId.value,
        class: 'linux_vps',
        status: status.value || undefined,
        search: search.value || undefined,
        limit: limit.value,
        offset: offset.value,
      },
      signal,
    ),
  { ttlMs: 10_000, watchSources: [...scope.watchSources, () => status.value, () => search.value, () => offset.value, () => limit.value] },
)

const rows = computed<TableRow[]>(() => {
  const list = nodesQuery.data.value?.nodes ?? []
  return list.map((node) => ({
    id: node.node_id,
    node_id: node.node_id,
    derived_status: node.derived_status,
    label: node.display_alias || node.node_id,
    display_alias: node.display_alias || node.node_id,
    host: node.host ? `${node.host.os} ${node.host.arch}` : '—',
    kernel: node.host?.kernel ?? '',
    agent_version: node.agent_version ?? '—',
    config_version: node.config_version ?? null,
    last_seen_at: node.last_seen_at,
    snapshot_age_seconds: node.snapshot_age_seconds,
    services: node.services,
    protocols: node.protocols,
    cpu: node.system?.cpu_pct ?? null,
    mem: node.system?.mem_used_bytes ?? null,
    mem_total: node.system?.mem_total_bytes ?? null,
    raw: node,
  }))
})

const totals = computed(() => nodesQuery.data.value?.totals ?? null)
const total = computed(() => nodesQuery.data.value?.total ?? 0)

function resetFilters(): void {
  search.value = ''
  status.value = ''
  offset.value = 0
}

function onSearchInput(event: Event): void {
  search.value = (event.target as HTMLInputElement).value
  offset.value = 0
}

function onStatusChange(event: Event): void {
  status.value = (event.target as HTMLSelectElement).value
  offset.value = 0
}

const statusOptions = ['', 'online', 'stale', 'never_reported', 'unavailable', 'revoked']
</script>

<template>
  <div class="page">
    <PageHeader
      title="VPS 节点"
      subtitle="Linux VPS 的派生状态、服务/协议观测与系统资源；数据来自冻结的 rev-5 快照与 rev-7 观测。"
    >
      <template #actions>
        <RouterLink class="btn btn-sm" to="/">事件总览</RouterLink>
      </template>
    </PageHeader>

    <div v-if="totals" class="grid grid--4">
      <KpiTile label="节点总数" :value="formatNumber(totals.total)" :hint="`Linux ${formatNumber(totals.linux_vps)}`" />
      <KpiTile
        label="在线"
        :value="formatNumber(totals.derived_status.online)"
        :tone="totals.derived_status.stale > 0 ? 'warn' : 'ok'"
        :hint="`陈旧 ${formatNumber(totals.derived_status.stale)} · 不可用 ${formatNumber(totals.derived_status.unknown)}`"
      />
      <KpiTile
        label="从未上报"
        :value="formatNumber(totals.derived_status.never_reported)"
        :tone="totals.derived_status.never_reported > 0 ? 'warn' : 'neutral'"
        hint="已注册但从未收到报告"
      />
      <KpiTile
        label="已撤销 / 退役"
        :value="formatNumber(totals.derived_status.revoked)"
        :hint="`退役记录 ${formatNumber(totals.retired)}`"
      />
    </div>

    <ErrorState v-if="nodesQuery.error.value" :error="nodesQuery.error.value" @retry="nodesQuery.refetch()" />

    <section v-else class="panel">
      <div class="filter-bar">
        <input
          type="search"
          :value="search"
          placeholder="搜索节点 ID 或别名"
          aria-label="搜索节点"
          @input="onSearchInput"
        />
        <select :value="status" aria-label="按派生状态过滤" @change="onStatusChange">
          <option v-for="option in statusOptions" :key="option" :value="option">
            {{ option ? statusDescriptor(option).label : '全部状态' }}
          </option>
        </select>
        <button type="button" class="btn btn-ghost btn-sm" @click="resetFilters">清除筛选</button>
        <span class="grow" />
        <span class="tiny muted">共 {{ formatNumber(total) }} 个节点</span>
      </div>

      <DataTable
        :columns="columns"
        :rows="rows"
        row-key="node_id"
        clickable
        :max-height="'calc(100vh - 360px)'"
        @row-click="(row) => $router.push({ name: 'node-detail', params: { nodeId: String(row.node_id) } })"
      >
        <template #cell="{ row, column }">
          <template v-if="column.key === 'derived_status'">
            <StatusPill :status="String(row.derived_status)" />
          </template>
          <template v-else-if="column.key === 'display_alias'">
            <div class="cell-primary truncate">{{ row.label }}</div>
            <div class="cell-sub mono truncate">{{ row.node_id }}</div>
          </template>
          <template v-else-if="column.key === 'last_seen_at'">
            <span class="mono small">{{ formatEpoch(row.last_seen_at as number | null, { utc: ui.utc, withSeconds: true }) }}</span>
          </template>
          <template v-else-if="column.key === 'snapshot_age_seconds'">
            <span class="mono small">{{ formatAge(row.snapshot_age_seconds as number | null) }}</span>
          </template>
          <template v-else-if="column.key === 'services'">
            <span v-if="row.services" class="tiny">
              <span class="ok-text">{{ (row.services as { active: number }).active }}✓</span>
              <span class="muted"> / </span>
              <span class="crit-text">{{ (row.services as { failed: number }).failed }}✕</span>
            </span>
            <span v-else class="faint">—</span>
          </template>
          <template v-else-if="column.key === 'protocols'">
            <span v-if="row.protocols" class="tiny">
              <span class="ok-text">{{ (row.protocols as { up: number }).up }}↑</span>
              <span class="muted"> / </span>
              <span class="crit-text">{{ (row.protocols as { down: number }).down }}↓</span>
            </span>
            <span v-else class="faint">—</span>
          </template>
          <template v-else-if="column.key === 'cpu'">
            <MeterBar
              v-if="typeof row.cpu === 'number'"
              :value="row.cpu as number"
              :max="100"
              :tone="(row.cpu as number) > 85 ? 'critical' : (row.cpu as number) > 65 ? 'warn' : 'ok'"
            />
            <span v-else class="faint">—</span>
          </template>
          <template v-else-if="column.key === 'mem'">
            <div v-if="typeof row.mem === 'number' && typeof row.mem_total === 'number'" class="mem-cell">
              <span class="tiny mono">{{ formatBytes(row.mem as number) }}</span>
              <MeterBar
                :value="row.mem as number"
                :max="row.mem_total as number"
                :tone="(row.mem as number) / (row.mem_total as number) > 0.9 ? 'critical' : 'accent'"
                :show-text="false"
              />
            </div>
            <span v-else class="faint">—</span>
          </template>
          <template v-else-if="column.key === 'actions'">
            <RouterLink
              class="btn btn-ghost btn-sm"
              :to="{ name: 'node-detail', params: { nodeId: String(row.node_id) } }"
              @click.stop
            >
              详情
            </RouterLink>
          </template>
          <template v-else>
            <span :class="{ mono: column.key === 'agent_version' }">{{ row[column.key] ?? '—' }}</span>
          </template>
        </template>
        <template #empty>
          <EmptyState title="没有匹配的节点" detail="调整筛选条件，或确认该事件下已注册 Linux VPS 节点。" />
        </template>
      </DataTable>

      <PaginationBar
        :total="total"
        :limit="limit"
        :offset="offset"
        unit="个节点"
        @update:offset="(value) => (offset = value)"
      />
    </section>

    <p class="tiny faint">
      状态为派生值（online/stale/unavailable/never_reported/revoked）；可用比例与百分比均由 formatter 统一格式化。缺失的 CPU/内存显示为“—”，不会被当作 0。
    </p>
  </div>
</template>

<style scoped>
.ok-text {
  color: var(--ok);
}

.crit-text {
  color: var(--critical);
}

.mem-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 110px;
}
</style>
