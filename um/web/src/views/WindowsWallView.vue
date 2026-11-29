<script setup lang="ts">
import { computed, ref } from 'vue'
import { storeToRefs } from 'pinia'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchWindowsWall, type WindowsNode } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import KpiTile from '@/components/ds/KpiTile.vue'
import RouteDistribution from '@/components/ds/RouteDistribution.vue'
import DrawerPanel from '@/components/ds/DrawerPanel.vue'
import {
  ROUTE_TOKENS,
  formatAge,
  formatEpoch,
  formatNumber,
  reasonLabel,
  routeTokenLabel,
} from '@/utils/format'

const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)

const status = ref('')
const search = ref('')
const viewMode = ref<'wall' | 'table'>('wall')
const fullscreen = ref(false)
const selected = ref<WindowsNode | null>(null)

const historical = computed(() => ui.mode === 'historical' || ui.timePreset === 'custom')
// Historical wall uses the snapshot at-or-before the window end; live mode uses
// the current node_latest observation. Current state is never substituted for a
// missing historical observation (the API returns availability metadata).
const observationAt = computed(() => (historical.value ? scope.to.value : null))

const wallQuery = useQuery(
  () =>
    selectedEventId.value
      ? `mon:windows:${selectedEventId.value}:${status.value}:${search.value}:${observationAt.value ?? 'latest'}`
      : '',
  (signal) =>
    fetchWindowsWall(
      {
        eventId: selectedEventId.value,
        status: status.value || undefined,
        search: search.value || undefined,
        limit: 500,
        at: observationAt.value,
      },
      signal,
    ),
  { ttlMs: 10_000, watchSources: [...scope.watchSources, () => status.value, () => search.value] },
)

const wall = computed(() => wallQuery.data.value)
const nodes = computed(() => wall.value?.nodes ?? [])
const summary = computed(() => wall.value?.summary ?? null)

const statusOptions = ['', 'online', 'stale', 'never_reported', 'unavailable', 'revoked']

function onSearchInput(event: Event): void {
  search.value = (event.target as HTMLInputElement).value
}

function onStatusChange(event: Event): void {
  status.value = (event.target as HTMLSelectElement).value
}

function routeFor(node: WindowsNode): string | null {
  const selection = node.selection
  if (!selection || selection.availability !== 'ok') return null
  return selection.route
}

function activeChips(node: WindowsNode): Array<{ token: string; value: number }> {
  const byRoute = node.active_connections?.by_route
  if (!byRoute || node.active_connections?.availability !== 'ok') return []
  return ROUTE_TOKENS.filter((token) => (byRoute[token] ?? 0) > 0).map((token) => ({
    token,
    value: byRoute[token] ?? 0,
  }))
}

function nodeTitle(node: WindowsNode): string {
  return node.display_alias || node.node_id
}

const selectedSelection = computed(() => selected.value?.selection ?? null)
const selectedActive = computed(() => selected.value?.active_connections ?? null)
</script>

<template>
  <div class="page">
    <PageHeader
      title="Windows 终端"
      :subtitle="historical ? `历史观测时点 ${formatEpoch(scope.to.value, { utc: ui.utc })}：展示该时点之前最近的终端快照；派生状态仍标注为当前状态。` : '当前实时状态：Windows 终端的选中路由与活动连接观测；选中路由（selection）≠ 实际活动路径，两者分别展示。'"
    >
      <template #actions>
        <button type="button" class="btn btn-sm" @click="viewMode = viewMode === 'wall' ? 'table' : 'wall'">
          {{ viewMode === 'wall' ? '表格视图' : '终端墙' }}
        </button>
        <button type="button" class="btn btn-sm" @click="fullscreen = true">全屏墙</button>
      </template>
    </PageHeader>

    <ErrorState v-if="wallQuery.error.value" :error="wallQuery.error.value" @retry="wallQuery.refetch()" />

    <template v-else>
      <div class="grid grid--4">
        <KpiTile label="终端总数" :value="formatNumber(summary?.nodes)" :hint="`有选择观测 ${formatNumber(summary?.with_selection)}`" />
        <KpiTile
          label="选择/活动不一致"
          :value="formatNumber(summary?.mismatch)"
          :tone="(summary?.mismatch ?? 0) > 0 ? 'warn' : 'ok'"
          hint="仅在两者都可用时判定"
        />
        <KpiTile
          label="路由未绑定"
          :value="formatNumber(summary?.route_unbound)"
          :tone="(summary?.route_unbound ?? 0) > 0 ? 'warn' : 'neutral'"
          hint="selection reason_code = route_unbound"
        />
        <KpiTile
          label="选择不可用"
          :value="formatNumber(summary?.selection_unavailable)"
          :tone="(summary?.selection_unavailable ?? 0) > 0 ? 'warn' : 'neutral'"
          hint="Windows v1 无独立指标；不可用不当作 0"
        />
      </div>

      <div class="overview-grid">
        <section class="panel">
          <div class="filter-bar">
            <input
              type="search"
              :value="search"
              placeholder="搜索终端 ID 或别名"
              aria-label="搜索终端"
              @input="onSearchInput"
            />
            <select :value="status" aria-label="按派生状态过滤" @change="onStatusChange">
              <option v-for="option in statusOptions" :key="option" :value="option">
                {{ option || '全部状态' }}
              </option>
            </select>
            <button type="button" class="btn btn-ghost btn-sm" @click="status = ''; search = ''">清除筛选</button>
            <span class="grow" />
            <span class="tiny muted">{{ formatNumber(wall?.total) }} 个终端</span>
          </div>

          <div v-if="nodes.length === 0" class="panel__body">
            <EmptyState title="没有匹配的 Windows 终端" detail="调整筛选条件，或确认该事件下已注册 Windows 终端。" />
          </div>

          <div v-else-if="viewMode === 'wall'" class="panel__body">
            <div class="wall-grid">
              <button
                v-for="node in nodes"
                :key="node.node_id"
                type="button"
                class="wall-tile"
                :class="{
                  'is-mismatch': node.selected_active_mismatch,
                  'is-selected': selected?.node_id === node.node_id,
                }"
                @click="selected = node"
              >
                <div class="wall-tile__head">
                  <span class="wall-tile__name" :title="nodeTitle(node)">{{ nodeTitle(node) }}</span>
                  <StatusPill :status="node.derived_status" />
                </div>
                <div class="wall-tile__routes">
                  <span v-if="routeFor(node)" class="route-token route-token--selected" :title="'选中路由'">
                    ▲ {{ routeTokenLabel(routeFor(node)) }}
                  </span>
                  <span v-else class="route-token">未选择</span>
                  <span
                    v-for="chip in activeChips(node)"
                    :key="chip.token"
                    class="route-token route-token--active"
                    :title="'活动连接'"
                  >
                    {{ routeTokenLabel(chip.token) }} · {{ chip.value }}
                  </span>
                  <span v-if="node.selected_active_mismatch" class="badge badge--muted" title="选中路由没有活动连接，但存在其他活动路由">
                    ⚠ 不一致
                  </span>
                  <span v-if="node.route_unbound" class="badge badge--muted">路由未绑定</span>
                  <span v-if="node.source_unavailable" class="badge badge--muted">数据源不可用</span>
                </div>
                <div class="row-between tiny muted">
                  <span>
                    {{ node.existed_at === false ? '该时点未注册/已撤销' : node.observation_at ? `观测 ${formatEpoch(node.observation_at, { utc: ui.utc, withSeconds: true })}（${formatAge(node.observation_age_seconds)}）` : '无历史观测' }}
                  </span>
                  <span v-if="node.stale_observation" class="badge badge--muted">观测陈旧</span>
                </div>
              </button>
            </div>
          </div>

          <div v-else class="panel__body panel__body--flush">
            <table class="data-table">
              <thead>
                <tr>
                  <th>终端</th>
                  <th>状态</th>
                  <th>选中路由</th>
                  <th>活动连接</th>
                  <th class="is-numeric">活动总计</th>
                  <th>标记</th>
                  <th>最近快照</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="node in nodes" :key="node.node_id" class="is-clickable" @click="selected = node">
                  <td>
                    <div class="cell-primary">{{ nodeTitle(node) }}</div>
                    <div class="cell-sub mono truncate">{{ node.node_id }}</div>
                  </td>
                  <td><StatusPill :status="node.derived_status" /></td>
                  <td>
                    <span v-if="routeFor(node)" class="route-token route-token--selected">{{ routeTokenLabel(routeFor(node)) }}</span>
                    <span v-else class="faint small">—</span>
                  </td>
                  <td>
                    <span v-for="chip in activeChips(node)" :key="chip.token" class="route-token route-token--active">
                      {{ routeTokenLabel(chip.token) }} {{ chip.value }}
                    </span>
                    <span v-if="activeChips(node).length === 0" class="faint small">—</span>
                  </td>
                  <td class="is-numeric">{{ formatNumber(node.active_connections?.total ?? null) }}</td>
                  <td class="small">
                    <span v-if="node.selected_active_mismatch" class="badge">不一致</span>
                    <span v-if="node.route_unbound" class="badge">未绑定</span>
                    <span v-if="node.source_unavailable" class="badge">不可用</span>
                  </td>
                  <td class="mono small">
                    {{ node.existed_at === false ? '未注册/已撤销' : formatEpoch(node.observation_at, { utc: ui.utc, withSeconds: true }) }}
                    <div v-if="node.observation_age_seconds !== null" class="faint">{{ formatAge(node.observation_age_seconds) }}</div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <div class="stack-lg">
          <section class="panel">
            <div class="panel__header"><div class="panel__title">选中路由分布</div></div>
            <div class="panel__body">
              <RouteDistribution v-if="summary" :counts="summary.selected" mode="selected" />
              <p class="tiny faint">仅统计 selection.availability = ok 的观测。</p>
            </div>
          </section>
          <section class="panel">
            <div class="panel__header"><div class="panel__title">活动连接分布</div></div>
            <div class="panel__body">
              <RouteDistribution v-if="summary" :counts="summary.active" :total="summary.active_total" mode="active" />
              <p class="tiny faint">
                活动连接总数 {{ formatNumber(summary?.active_total ?? null) }}；不可用节点 {{ formatNumber(summary?.active_unavailable_nodes) }}。两个分布来自不同观测字段，不合并。
              </p>
            </div>
          </section>
        </div>
      </div>
    </template>

    <DrawerPanel :open="selected !== null" :title="selected ? nodeTitle(selected) : '终端详情'" @close="selected = null">
      <template v-if="selected">
        <div class="row wrap">
          <StatusPill :status="selected.derived_status" />
          <span class="badge badge--muted mono">{{ selected.node_id }}</span>
        </div>
        <dl class="facts">
          <div class="facts__row"><dt>最近上报（当前）</dt><dd>{{ formatEpoch(selected.last_seen_at, { utc: ui.utc, withSeconds: true }) }}</dd></div>
          <div class="facts__row">
            <dt>{{ historical ? '历史观测' : '最新快照' }}</dt>
            <dd>
              {{ selected.existed_at === false ? '该时点未注册/已撤销' : formatEpoch(selected.observation_at, { utc: ui.utc, withSeconds: true }) }}
              <span v-if="selected.observation_age_seconds !== null" class="tiny faint">（{{ formatAge(selected.observation_age_seconds) }}）</span>
            </dd>
          </div>
          <div class="facts__row"><dt>观测是否陈旧</dt><dd>{{ selected.stale_observation ? '是（历史观测，不作为当前正常值）' : '否' }}</dd></div>
          <div class="facts__row"><dt>Agent</dt><dd>{{ selected.agent_version ?? '—' }}</dd></div>
          <div class="facts__row"><dt>选中路由</dt><dd>{{ routeFor(selected) ? routeTokenLabel(routeFor(selected)) : '—' }}</dd></div>
          <div class="facts__row"><dt>选择可用性</dt><dd>{{ selectedSelection?.availability ?? '不可用' }}</dd></div>
          <div class="facts__row"><dt>选择原因</dt><dd>{{ reasonLabel(selectedSelection?.reason_code ?? null) }}</dd></div>
          <div class="facts__row"><dt>活动观测可用性</dt><dd>{{ selectedActive?.availability ?? '不可用' }}</dd></div>
          <div class="facts__row"><dt>活动连接总计</dt><dd>{{ formatNumber(selectedActive?.total ?? null) }}</dd></div>
        </dl>
        <div>
          <div class="card-title">活动连接（六个冻结 token）</div>
          <table class="data-table">
            <tbody>
              <tr v-for="token in ROUTE_TOKENS" :key="token">
                <td class="mono">{{ token }}</td>
                <td>{{ routeTokenLabel(token) }}</td>
                <td class="is-numeric">{{ formatNumber(selectedActive?.by_route?.[token] ?? null) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="tiny faint">
          Windows v1 契约没有独立指标数据：本抽屉不展示 CPU/内存/磁盘或每路由带宽，缺失字段不会被填充。
        </p>
      </template>
    </DrawerPanel>

    <div v-if="fullscreen" class="fullscreen-wall">
      <div class="fullscreen-wall__bar">
        <div class="strong">Windows 终端墙 · 全屏</div>
        <span class="grow" />
        <span class="tiny muted">{{ nodes.length }} 个终端 · {{ formatEpoch(scope.to.value, { utc: ui.utc }) }}</span>
        <button type="button" class="btn btn-sm" @click="fullscreen = false">退出全屏</button>
      </div>
      <div class="fullscreen-wall__body">
        <div class="wall-grid">
          <button
            v-for="node in nodes"
            :key="node.node_id"
            type="button"
            class="wall-tile"
            :class="{ 'is-mismatch': node.selected_active_mismatch }"
            @click="selected = node"
          >
            <div class="wall-tile__head">
              <span class="wall-tile__name">{{ nodeTitle(node) }}</span>
              <StatusPill :status="node.derived_status" />
            </div>
            <div class="wall-tile__routes">
              <span v-if="routeFor(node)" class="route-token route-token--selected">{{ routeTokenLabel(routeFor(node)) }}</span>
              <span v-for="chip in activeChips(node)" :key="chip.token" class="route-token route-token--active">
                {{ routeTokenLabel(chip.token) }} · {{ chip.value }}
              </span>
            </div>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
