<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useMonitoringScope } from '@/composables/useMonitoringScope'
import { useQuery } from '@/composables/useQuery'
import { fetchTopology } from '@/api/monitoring'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import KpiTile from '@/components/ds/KpiTile.vue'
import {
  ROUTE_TOKENS,
  formatAge,
  formatEpoch,
  formatNumber,
  routeTokenLabel,
} from '@/utils/format'

const scope = useMonitoringScope()
const { ui } = scope
const { selectedEventId } = storeToRefs(ui)

const historical = computed(() => ui.mode === 'historical' || ui.timePreset === 'custom')
const at = computed(() => scope.window.value.to)

const topology = useQuery(
  () => (selectedEventId.value ? `mon:topology:${selectedEventId.value}:${at.value}` : ''),
  (signal) => fetchTopology(selectedEventId.value, at.value, signal),
  { ttlMs: 10_000, watchSources: scope.watchSources },
)

const data = computed(() => topology.data.value)
const windows = computed(() => data.value?.windows ?? [])
const linux = computed(() => data.value?.linux ?? [])
const summary = computed(() => data.value?.summary ?? null)
const edges = computed(() => data.value?.edges ?? [])

function linuxById(nodeId: string): string {
  const node = linux.value.find((entry) => entry.node_id === nodeId)
  return node?.display_alias || nodeId
}


</script>

<template>
  <div class="page">
    <PageHeader
      title="A/B 关联"
      :subtitle="historical ? `历史时点 ${formatEpoch(at, { utc: ui.utc })}：使用该时点之前最近的终端快照，并按每条观测自己的 sampled_at 解析映射版本；派生状态仍为当前状态。` : '按当前观测解析不可变的路由映射版本，展示逻辑关联；它不是物理网络拓扑，也不代表端到端路径或每终端带宽。'"
    >
      <template #meta>
        <div class="row wrap">
          <span class="badge badge--muted">解析时刻 {{ formatEpoch(at, { utc: ui.utc }) }}</span>
          <span class="badge badge--muted">平台管理员全局范围；其余角色按事件范围</span>
        </div>
      </template>
      <template #actions>
        <RouterLink class="btn btn-sm" to="/windows">Windows 终端</RouterLink>
        <RouterLink class="btn btn-sm" to="/vps">VPS 节点</RouterLink>
      </template>
    </PageHeader>

    <ErrorState v-if="topology.error.value" :error="topology.error.value" @retry="topology.refetch()" />

    <template v-else-if="data">
      <div class="grid grid--4">
        <KpiTile label="Windows 终端" :value="formatNumber(summary?.windows_nodes)" />
        <KpiTile label="Linux VPS" :value="formatNumber(summary?.linux_nodes)" />
        <KpiTile label="已映射终端" :value="formatNumber(summary?.mapped)" :hint="`未映射 ${formatNumber(summary?.unmapped)}`" />
        <KpiTile
          label="选择/活动不一致"
          :value="formatNumber(summary?.mismatch)"
          :tone="(summary?.mismatch ?? 0) > 0 ? 'warn' : 'ok'"
          :hint="`路由未绑定 ${formatNumber(summary?.route_unbound)}`"
        />
      </div>

      <div v-if="windows.length === 0" class="panel">
        <EmptyState title="没有 Windows 终端" detail="该事件下没有可展示的 Windows 终端节点。" />
      </div>

      <template v-else>
        <div class="topology-columns">
          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">终端侧（Windows）</div>
              <span class="tiny muted">选中路由来自快照；映射来自映射版本</span>
            </div>
            <div class="panel__body stack">
              <div v-for="node in windows" :key="node.node_id" class="topology-node">
                <div class="topology-node__head">
                  <div class="topology-node__title">
                    <span class="strong">{{ node.display_alias || node.node_id }}</span>
                    <span class="tiny faint mono">
                      selection 映射 v{{ node.selection_mapping_version || '—' }} ·
                      active 映射 v{{ node.active_connections_mapping_version || '—' }}
                    </span>
                  </div>
                  <div class="row">
                    <StatusPill :status="node.derived_status" title="当前状态" />
                    <span v-if="node.existed_at === false" class="badge">该时点未注册/已撤销</span>
                    <span v-if="node.stale_observation" class="badge">观测陈旧</span>
                    <span v-if="node.selected_active_mismatch" class="badge">不一致</span>
                    <span v-if="node.route_unbound" class="badge">未绑定</span>
                  </div>
                </div>
                <div class="row wrap">
                  <span v-if="node.selected_route" class="route-token route-token--selected">
                    选中 {{ routeTokenLabel(node.selected_route) }}
                  </span>
                  <span v-else class="route-token">选中 —</span>
                  <span v-for="token in ROUTE_TOKENS" :key="token" class="route-token" :title="routeTokenLabel(token)">
                    {{ routeTokenLabel(token) }}:
                    {{ node.resolved_routes[token] ? linuxById(node.resolved_routes[token]) : '未映射' }}
                  </span>
                </div>
                <div class="tiny muted">
                  观测 {{ node.observation_at ? formatEpoch(node.observation_at, { utc: ui.utc, withSeconds: true }) : '不可用' }}
                  <template v-if="node.observation_age_seconds !== null">（{{ formatAge(node.observation_age_seconds) }}）</template>
                  · selection sampled {{ node.selection_sampled_at ? formatEpoch(node.selection_sampled_at, { utc: ui.utc, withSeconds: true }) : '—' }}
                  · active sampled {{ node.active_connections_sampled_at ? formatEpoch(node.active_connections_sampled_at, { utc: ui.utc, withSeconds: true }) : '—' }}
                </div>
                <div class="tiny muted">
                  活动连接总计 {{ formatNumber(node.active_total) }} · 未映射 token
                  {{ node.unmapped_tokens.length ? node.unmapped_tokens.map(routeTokenLabel).join('、') : '无' }}
                </div>
              </div>
            </div>
          </section>

          <section class="panel">
            <div class="panel__header">
              <div class="panel__title">节点侧（Linux）</div>
              <span class="tiny muted">角色 = 被映射到的 token 集合</span>
            </div>
            <div class="panel__body stack">
              <div v-for="node in linux" :key="node.node_id" class="topology-node">
                <div class="topology-node__head">
                  <div class="topology-node__title">
                    <span class="strong">{{ node.display_alias || node.node_id }}</span>
                    <span class="tiny faint mono">{{ node.node_id }}</span>
                  </div>
                  <StatusPill :status="node.derived_status" />
                </div>
                <div class="topology-node__roles">
                  <span v-for="role in node.roles" :key="role" class="chip">{{ role }}</span>
                  <span v-if="node.roles.length === 0" class="tiny faint">未被任何映射引用</span>
                </div>
                <div class="tiny muted">被 {{ formatNumber(node.referenced_by) }} 个终端路由引用</div>
              </div>
            </div>
          </section>
        </div>

        <section class="panel">
          <div class="panel__header">
            <div class="panel__title">逻辑关联边</div>
            <span class="tiny muted">{{ edges.length }} 条</span>
          </div>
          <div class="panel__body panel__body--flush">
            <table class="data-table">
              <thead>
                <tr>
                  <th>终端</th>
                  <th>路由 token</th>
                  <th>目标 Linux 节点</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="edge in edges" :key="`${edge.windows_node_id}:${edge.route_token}`">
                  <td class="mono small">{{ edge.windows_node_id }}</td>
                  <td>
                    <span class="route-token">{{ routeTokenLabel(edge.route_token) }}</span>
                  </td>
                  <td>
                    <RouterLink :to="{ name: 'node-detail', params: { nodeId: edge.linux_node_id } }" class="mono small">
                      {{ linuxById(edge.linux_node_id) }}
                    </RouterLink>
                  </td>
                </tr>
                <tr v-if="edges.length === 0">
                  <td colspan="3" class="muted small">没有已解析的映射边。</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <p class="tiny faint">
          映射版本按窗口结束时刻解析：历史窗口展示当时生效的版本，不会用“当前”映射回写历史。未映射的 token 显示为“未映射”，不会被推测为某个节点。
        </p>
      </template>
    </template>

    <div v-else class="panel">
      <div class="panel__body stack">
        <span class="skeleton" style="height: 14px; width: 30%" />
        <span class="skeleton" style="height: 200px" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.topology-node__title {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}
</style>
