<script setup lang="ts">
import { computed, ref } from 'vue'
import { useQuery } from '@/composables/useQuery'
import {
  auditList,
  capacity,
  health,
  retentionRuns,
  retentionState,
  retentionTimeline,
  runRetention,
  verifyLedger,
} from '@/api/management'
import { toApiError } from '@/api/http'
import { queryClient } from '@/api/query'
import { useUiStore } from '@/stores/ui'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import KpiTile from '@/components/ds/KpiTile.vue'
import PaginationBar from '@/components/ds/PaginationBar.vue'
import MeterBar from '@/components/ds/MeterBar.vue'
import { formatEpoch, formatNumber } from '@/utils/format'

const ui = useUiStore()
const busy = ref('')
const auditOffset = ref(0)
const auditLimit = ref(50)
const auditAction = ref('')
const ledgerResult = ref<boolean | null>(null)

const healthQuery = useQuery(() => 'sys:health', () => health(), { ttlMs: 15_000 })
const retentionQuery = useQuery(() => 'sys:retention', () => retentionState(), { ttlMs: 15_000 })
const timelineQuery = useQuery(() => 'sys:retention-timeline', () => retentionTimeline(), { ttlMs: 15_000 })
const capacityQuery = useQuery(() => 'sys:capacity', () => capacity(), { ttlMs: 30_000 })
const runsQuery = useQuery(() => 'sys:retention-runs', () => retentionRuns(20), { ttlMs: 15_000 })
const auditQuery = useQuery(
  () => `sys:audit:${auditAction.value}:${auditLimit.value}:${auditOffset.value}`,
  () => auditList({ action: auditAction.value || undefined, limit: auditLimit.value, offset: auditOffset.value }),
  { ttlMs: 5_000, watchSources: [() => auditAction.value, () => auditLimit.value, () => auditOffset.value] },
)

const audit = computed(() => auditQuery.data.value ?? null)
const auditEntries = computed(() => audit.value?.entries ?? [])

const ACTION_OPTIONS = [
  { value: '', label: '全部动作' },
  { value: 'event_create', label: 'event_create' },
  { value: 'event_archive', label: 'event_archive' },
  { value: 'node_config', label: 'node_config' },
  { value: 'node_revoke', label: 'node_revoke' },
  { value: 'mapping_create', label: 'mapping_create' },
  { value: 'token_create', label: 'token_create' },
  { value: 'token_revoke', label: 'token_revoke' },
  { value: 'alias_set', label: 'alias_set' },
  { value: 'purge', label: 'purge' },
  { value: 'retention_run', label: 'retention_run' },
  { value: 'umd_monitoring_denied', label: 'umd_monitoring_denied' },
]

const runRetentionDisabled = computed(() => busy.value === 'retention')

async function refreshSystem(): Promise<void> {
  queryClient.invalidate('sys:')
  await Promise.all([
    healthQuery.refetch(),
    retentionQuery.refetch(),
    timelineQuery.refetch(),
    capacityQuery.refetch(),
    runsQuery.refetch(),
    auditQuery.refetch(),
  ])
}

async function triggerRetention(): Promise<void> {
  busy.value = 'retention'
  try {
    const result = await runRetention()
    const summary = Object.entries(result)
      .map(([key, value]) => `${key}=${value}`)
      .join(' · ')
    ui.pushToast('ok', '保留策略已执行', summary || '无删除')
    await refreshSystem()
  } catch (error) {
    ui.pushToast('critical', '执行保留策略失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

async function checkLedger(): Promise<void> {
  busy.value = 'ledger'
  try {
    const result = await verifyLedger()
    ledgerResult.value = result.verified
    ui.pushToast(result.verified ? 'ok' : 'critical', '安全账本校验', result.verified ? '哈希链一致' : '校验发现不一致')
  } catch (error) {
    ui.pushToast('critical', '账本校验失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

const capacityRows = computed(() => {
  const data = capacityQuery.data.value
  if (!data) return []
  return Object.keys({ ...data.counts, ...data.quotas }).sort().map((key) => ({
    key,
    count: data.counts[key],
    quota: data.quotas[key],
  }))
})
</script>

<template>
  <div class="page">
    <PageHeader
      title="系统状态"
      subtitle="平台健康、保留策略、容量计数与安全审计。容量数字是规划基准，不是磁盘硬限制，也不构成 UM-E 容量验收。"
    >
      <template #actions>
        <button type="button" class="btn btn-sm" @click="refreshSystem">刷新</button>
        <button type="button" class="btn btn-sm" :disabled="runRetentionDisabled" @click="triggerRetention">
          {{ runRetentionDisabled ? '执行中…' : '立即执行保留策略' }}
        </button>
      </template>
    </PageHeader>

    <ErrorState v-if="healthQuery.error.value" :error="healthQuery.error.value" @retry="healthQuery.refetch()" />

    <div class="grid grid--4">
      <KpiTile
        label="管理面健康"
        :value="healthQuery.data.value?.ok ? '正常' : '异常'"
        :tone="healthQuery.data.value?.ok ? 'ok' : 'critical'"
        :hint="healthQuery.data.value?.service ?? '—'"
      />
      <KpiTile
        label="保留策略"
        :value="retentionQuery.data.value?.degraded ? '降级' : '正常'"
        :tone="retentionQuery.data.value?.degraded ? 'critical' : 'ok'"
        :hint="`失败次数 ${formatNumber(retentionQuery.data.value?.failure_count)}`"
      />
      <KpiTile
        label="最近保留运行"
        :value="formatEpoch(retentionQuery.data.value?.last_run_at ?? null, { utc: ui.utc })"
        :hint="retentionQuery.data.value?.last_error || '无错误'"
        :tone="retentionQuery.data.value?.last_error ? 'warn' : 'neutral'"
      />
      <KpiTile
        label="事件计数"
        :value="formatNumber(timelineQuery.data.value?.events_catalog)"
        :hint="`活动 ${formatNumber(timelineQuery.data.value?.active_events)} · 归档 ${formatNumber(timelineQuery.data.value?.archived_events)}`"
      />
    </div>

    <div class="overview-grid">
      <div class="stack-lg">
        <section class="panel">
          <div class="panel__header">
            <div class="panel__title">容量计数</div>
            <span class="tiny muted">来自 B4 capacity 只读接口</span>
          </div>
          <div class="panel__body panel__body--flush">
            <table class="data-table">
              <thead><tr><th>指标</th><th class="is-numeric">当前</th><th class="is-numeric">配额</th><th>占用</th></tr></thead>
              <tbody>
                <tr v-for="row in capacityRows" :key="row.key">
                  <td class="mono small">{{ row.key }}</td>
                  <td class="is-numeric">{{ formatNumber(row.count) }}</td>
                  <td class="is-numeric">{{ formatNumber(row.quota) }}</td>
                  <td><MeterBar :value="row.count" :max="row.quota || null" :tone="row.quota && row.count / row.quota > 0.9 ? 'critical' : 'accent'" /></td>
                </tr>
                <tr v-if="capacityRows.length === 0"><td colspan="4" class="muted small">没有容量数据。</td></tr>
              </tbody>
            </table>
          </div>
          <div v-if="capacityQuery.data.value" class="panel__foot">{{ capacityQuery.data.value.planning_basis }}</div>
        </section>

        <section class="panel">
          <div class="panel__header">
            <div class="panel__title">最近保留运行</div>
            <span class="tiny muted">仅展示服务端记录的运行结果</span>
          </div>
          <div class="panel__body panel__body--flush">
            <table class="data-table">
              <thead><tr><th>时间</th><th>结果</th><th>明细</th></tr></thead>
              <tbody>
                <tr v-for="(run, index) in runsQuery.data.value?.runs ?? []" :key="index">
                  <td class="mono small">{{ formatEpoch(Number(run.at ?? 0), { utc: ui.utc, withSeconds: true }) }}</td>
                  <td class="small">{{ run.result ?? run.state ?? '—' }}</td>
                  <td class="tiny mono truncate">{{ JSON.stringify(run).slice(0, 160) }}</td>
                </tr>
                <tr v-if="(runsQuery.data.value?.runs ?? []).length === 0"><td colspan="3" class="muted small">没有运行记录。</td></tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel__header">
            <div class="panel__title">安全审计</div>
            <div class="panel__actions">
              <select v-model="auditAction" aria-label="按动作过滤" @change="auditOffset = 0">
                <option v-for="option in ACTION_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option>
              </select>
              <button type="button" class="btn btn-sm" :disabled="busy === 'ledger'" @click="checkLedger">
                {{ busy === 'ledger' ? '校验中…' : '校验账本哈希链' }}
              </button>
              <StatusPill
                v-if="ledgerResult !== null"
                :status="ledgerResult ? 'ok' : 'failed'"
                kind="availability"
                :label="ledgerResult ? '账本一致' : '账本不一致'"
              />
            </div>
          </div>
          <div class="panel__body panel__body--flush">
            <table class="data-table">
              <thead><tr><th>时间</th><th>actor</th><th>角色</th><th>动作</th><th>目标</th><th>事件</th><th>结果</th></tr></thead>
              <tbody>
                <tr v-for="entry in auditEntries" :key="entry.id">
                  <td class="mono small">{{ formatEpoch(entry.at, { utc: ui.utc, withSeconds: true }) }}</td>
                  <td class="small">{{ entry.actor }}</td>
                  <td class="small">{{ entry.role }}</td>
                  <td class="mono small">{{ entry.action }}</td>
                  <td class="mono small truncate">{{ entry.target }}</td>
                  <td class="mono tiny truncate">{{ entry.event_id ?? '—' }}</td>
                  <td class="small">{{ entry.result }}</td>
                </tr>
                <tr v-if="auditEntries.length === 0"><td colspan="7"><EmptyState title="没有审计记录" /></td></tr>
              </tbody>
            </table>
          </div>
          <PaginationBar
            :total="audit?.total ?? 0"
            :limit="auditLimit"
            :offset="auditOffset"
            unit="条审计"
            @update:offset="(value) => (auditOffset = value)"
          />
        </section>
      </div>

      <div class="stack-lg">
        <section class="panel">
          <div class="panel__header"><div class="panel__title">保留时间线</div></div>
          <div class="panel__body">
            <dl class="facts">
              <div class="facts__row"><dt>活动事件</dt><dd>{{ formatNumber(timelineQuery.data.value?.active_events) }}</dd></div>
              <div class="facts__row"><dt>归档事件</dt><dd>{{ formatNumber(timelineQuery.data.value?.archived_events) }}</dd></div>
              <div class="facts__row"><dt>归档保留</dt><dd>{{ formatNumber(timelineQuery.data.value?.archived_retained) }}</dd></div>
              <div class="facts__row"><dt>事件目录</dt><dd>{{ formatNumber(timelineQuery.data.value?.events_catalog) }}</dd></div>
            </dl>
          </div>
        </section>

        <section class="panel">
          <div class="panel__header"><div class="panel__title">边界声明</div></div>
          <div class="panel__body stack small">
            <div class="alert alert-info">
              UM-E 容量结论仍为“仅报告”：rev-5 快照最坏 30 天约 13.5 GiB，rev-7 流量约 1.40–3.10 GiB，合计约 16.6 GiB，高于 5 GiB 规划基准。本页展示的计数不构成容量 PASS。
            </div>
            <p class="faint">
              所有计数为只读展示；保留策略执行是 B4 既有能力，不新增数据路径。审计账本校验只读，不修改链。
            </p>
            <p class="faint">
              singbox_api 仍为 DISABLED（P1-10 NOT PROVEN）；UM-D 不改变任何生产边界。
            </p>
          </div>
        </section>
      </div>
    </div>
  </div>
</template>
