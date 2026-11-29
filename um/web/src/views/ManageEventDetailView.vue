<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import {
  configHistory,
  createMapping,
  createToken,
  deleteAlias,
  getConfig,
  listAliases,
  listMapping,
  listNodes,
  listTokens,
  resolveMapping,
  revokeNode,
  revokeToken,
  setAlias,
  updateConfig,
  type B4Alias,
  type B4Config,
  type B4ConfigHistory,
  type B4MappingVersion,
  type B4Node,
  type B4Token,
  type B4TokenCreated,
} from '@/api/management'
import { toApiError } from '@/api/http'
import { useUiStore } from '@/stores/ui'
import { useAuthStore } from '@/stores/auth'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import DsDialog from '@/components/ds/DsDialog.vue'
import {
  formatEpoch,
  formatNumber,
  formatDuration,
  routeTokenLabel,
} from '@/utils/format'

const route = useRoute()
const ui = useUiStore()
const auth = useAuthStore()
const eventId = computed(() => String(route.params.eventId ?? ''))
const canMutate = computed(() => auth.isPlatformAdmin || auth.role === 'event_admin')

const tab = ref<'nodes' | 'tokens' | 'config' | 'mapping' | 'aliases'>('nodes')
const busy = ref('')
const loadError = ref('')

/* --- Nodes -------------------------------------------------------------- */
const nodes = ref<B4Node[]>([])
const nodesLoading = ref(false)
const classFilter = ref('')

async function loadNodes(): Promise<void> {
  nodesLoading.value = true
  loadError.value = ''
  try {
    const response = await listNodes(eventId.value, { class: classFilter.value || undefined, limit: 100 })
    nodes.value = response.nodes
  } catch (error) {
    loadError.value = toApiError(error).message

  } finally {
    nodesLoading.value = false
  }
}

const revokeOpen = ref(false)
const revokeTarget = ref<B4Node | null>(null)

function openRevoke(node: B4Node): void {
  revokeTarget.value = node
  revokeOpen.value = true
}

async function submitRevoke(): Promise<void> {
  const target = revokeTarget.value
  if (!target) return
  busy.value = 'revoke'
  try {
    await revokeNode(eventId.value, target.node_id)
    revokeOpen.value = false
    await loadNodes()
    ui.pushToast('ok', '节点已撤销', target.node_id)
  } catch (error) {
    ui.pushToast('critical', '撤销节点失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Aliases (shared) --------------------------------------------------- */
const aliases = ref<B4Alias[]>([])
const aliasOpen = ref(false)
const aliasTargetType = ref<'node' | 'windows_node'>('node')
const aliasTargetKey = ref('')
const aliasDisplay = ref('')

async function loadAliases(): Promise<void> {
  try {
    aliases.value = await listAliases(eventId.value)
  } catch (error) {
    loadError.value = toApiError(error).message
  }
}

function openAlias(targetType: 'node' | 'windows_node', targetKey: string, current?: string): void {
  aliasTargetType.value = targetType
  aliasTargetKey.value = targetKey
  aliasDisplay.value = current ?? ''
  aliasOpen.value = true
}

async function submitAlias(): Promise<void> {
  if (!aliasTargetKey.value) return
  busy.value = 'alias'
  try {
    await setAlias(eventId.value, aliasTargetType.value, aliasTargetKey.value, aliasDisplay.value.trim(), null)
    aliasOpen.value = false
    await Promise.all([loadAliases(), loadNodes()])
    ui.pushToast('ok', '别名已保存')
  } catch (error) {
    ui.pushToast('critical', '保存别名失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

async function removeAlias(alias: B4Alias): Promise<void> {
  busy.value = 'alias-delete'
  try {
    await deleteAlias(eventId.value, alias.target_type, alias.target_key)
    await loadAliases()
    ui.pushToast('ok', '别名已删除')
  } catch (error) {
    ui.pushToast('critical', '删除别名失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

function aliasFor(targetType: string, targetKey: string): B4Alias | undefined {
  return aliases.value.find((alias) => alias.target_type === targetType && alias.target_key === targetKey)
}

/* --- Tokens ------------------------------------------------------------- */
const tokens = ref<B4Token[]>([])
const tokenNodeClass = ref('linux_vps')
const tokenTTL = ref(900)
const tokenCreated = ref<B4TokenCreated | null>(null)
const tokenDialogOpen = ref(false)

async function loadTokens(): Promise<void> {
  try {
    tokens.value = (await listTokens(eventId.value, 100, 0)).tokens
  } catch (error) {
    loadError.value = toApiError(error).message
  }
}

async function submitCreateToken(): Promise<void> {
  busy.value = 'token'
  try {
    tokenCreated.value = await createToken(eventId.value, tokenNodeClass.value, tokenTTL.value)
    tokenDialogOpen.value = true
    await loadTokens()
  } catch (error) {
    ui.pushToast('critical', '创建注册令牌失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

async function copyToken(): Promise<void> {
  const token = tokenCreated.value?.token
  if (!token) return
  try {
    await navigator.clipboard.writeText(token)
    ui.pushToast('ok', '令牌已复制', '令牌只显示这一次；关闭后无法再次查看明文。')
  } catch {
    ui.pushToast('warn', '无法访问剪贴板', '请手动选中并复制令牌。')
  }
}

async function submitRevokeToken(token: B4Token): Promise<void> {
  busy.value = 'token-revoke'
  try {
    await revokeToken(eventId.value, token.token_id)
    await loadTokens()
    ui.pushToast('ok', '令牌已撤销')
  } catch (error) {
    ui.pushToast('critical', '撤销令牌失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Config ------------------------------------------------------------- */
const configNodeId = ref('')
const config = ref<B4Config | null>(null)
const configHistoryRows = ref<B4ConfigHistory[]>([])
const configSources = ref<Record<string, boolean>>({})
const configCadence = ref(60)
const configTags = ref<Array<{ inbound_tag: string; kind: string }>>([])

const SOURCE_KEYS = ['system', 'services', 'singbox_api', 'mihomo_api', 'terminal', 'events', 'monitor_export'] as const

const configCandidates = computed(() => nodes.value)

async function loadConfig(nodeId: string): Promise<void> {
  if (!nodeId) {
    config.value = null
    return
  }
  busy.value = 'config-load'
  try {
    config.value = await getConfig(eventId.value, nodeId)
    configSources.value = { ...config.value.sources }
    configCadence.value = config.value.cadence_seconds
    configTags.value = config.value.expected_inbound_tags.map((tag) => ({ ...tag }))
    configHistoryRows.value = await configHistory(eventId.value, nodeId)
  } catch (error) {
    ui.pushToast('critical', '读取节点配置失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

async function submitConfig(): Promise<void> {
  const nodeId = configNodeId.value
  if (!nodeId) return
  busy.value = 'config-save'
  try {
    config.value = await updateConfig(eventId.value, nodeId, {
      cadence_seconds: configCadence.value,
      sources: configSources.value,
      expected_inbound_tags: configTags.value,
    })
    configHistoryRows.value = await configHistory(eventId.value, nodeId)
    await loadNodes()
    ui.pushToast('ok', '节点配置已更新', `配置版本 v${config.value.config_version}`)
  } catch (error) {
    ui.pushToast('critical', '更新节点配置失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

function addTag(): void {
  configTags.value = [...configTags.value, { inbound_tag: '', kind: 'reality' }]
}

function removeTag(index: number): void {
  configTags.value = configTags.value.filter((_, position) => position !== index)
}

/* --- Mapping ------------------------------------------------------------ */
const windowsNodes = computed(() => nodes.value.filter((node) => node.node_class === 'windows_terminal'))
const linuxNodes = computed(() => nodes.value.filter((node) => node.node_class === 'linux_vps'))
const mappingNodeId = ref('')
const mappingVersions = ref<B4MappingVersion[]>([])
const mappingResolved = ref<Record<string, string>>({})
const mappingVersionInput = ref(1)
const mappingEffectiveFrom = ref('')
const mappingEntries = ref<Record<string, string>>({})

const MAPPABLE_TOKENS = ['a_reality', 'a_hy2', 'b_reality', 'b_hy2'] as const

function defaultEffectiveFrom(): string {
  const date = new Date(Date.now() + 60_000)
  const pad = (value: number): string => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

async function loadMapping(nodeId: string): Promise<void> {
  if (!nodeId) {
    mappingVersions.value = []
    return
  }
  busy.value = 'mapping-load'
  try {
    mappingVersions.value = await listMapping(eventId.value, nodeId)
    const resolution = await resolveMapping(eventId.value, nodeId, Math.floor(Date.now() / 1000))
    mappingResolved.value = resolution.entries ?? {}
    const latest = mappingVersions.value.reduce((max, version) => Math.max(max, version.version), 0)
    mappingVersionInput.value = latest + 1
    mappingEffectiveFrom.value = defaultEffectiveFrom()
    mappingEntries.value = {}
    for (const token of MAPPABLE_TOKENS) {
      mappingEntries.value[token] = mappingResolved.value[token] ?? ''
    }
  } catch (error) {
    ui.pushToast('critical', '读取路由映射失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

async function submitMapping(): Promise<void> {
  const nodeId = mappingNodeId.value
  if (!nodeId) return
  const effectiveFrom = Math.floor(Date.parse(mappingEffectiveFrom.value) / 1000)
  if (!Number.isFinite(effectiveFrom) || effectiveFrom <= 0) {
    ui.pushToast('warn', '生效时间无效', '请选择有效的生效时间。')
    return
  }
  const entries: Array<{ route_token: string; target_node_id: string }> = []
  for (const token of MAPPABLE_TOKENS) {
    const target = mappingEntries.value[token]
    if (!target) continue
    entries.push({ route_token: token, target_node_id: target })
  }
  busy.value = 'mapping-save'
  try {
    await createMapping(eventId.value, nodeId, mappingVersionInput.value, effectiveFrom, entries)
    await loadMapping(nodeId)
    ui.pushToast('ok', '路由映射版本已创建', '映射版本不可修改；如需变更请创建新版本。')
  } catch (error) {
    ui.pushToast('critical', '创建映射版本失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Lifecycle ---------------------------------------------------------- */
function reloadTab(): void {
  loadError.value = ''
  if (tab.value === 'nodes') void loadNodes()
  if (tab.value === 'tokens') void loadTokens()
  if (tab.value === 'config') void loadConfig(configNodeId.value)
  if (tab.value === 'mapping') void loadMapping(mappingNodeId.value)
  if (tab.value === 'aliases') void loadAliases()
}

watch(tab, reloadTab)
watch(eventId, () => {
  nodes.value = []
  aliases.value = []
  tokens.value = []
  config.value = null
  mappingVersions.value = []
  void loadNodes()
  void loadAliases()
})

onMounted(async () => {
  await Promise.all([loadNodes(), loadAliases(), loadTokens()])
})

watch(configCandidates, (list) => {
  if (!configNodeId.value && list.length > 0) configNodeId.value = list[0].node_id
  if (!mappingNodeId.value && windowsNodes.value.length > 0) mappingNodeId.value = windowsNodes.value[0].node_id
})
watch(configNodeId, (nodeId) => void loadConfig(nodeId))
watch(mappingNodeId, (nodeId) => void loadMapping(nodeId))
</script>

<template>
  <div class="page">
    <PageHeader
      :title="`事件管理 · ${eventId.slice(0, 8)}`"
      subtitle="针对当前事件的节点、注册令牌、节点配置、路由映射与显示别名。所有变更由服务端 RBAC 与 CSRF 保护。"
    >
      <template #meta>
        <span class="badge badge--muted mono">{{ eventId }}</span>
        <span v-if="!canMutate" class="badge badge--muted">只读账户：变更操作不可用</span>
      </template>
      <template #actions>
        <RouterLink class="btn btn-sm" to="/manage/events">事件目录</RouterLink>
        <RouterLink class="btn btn-sm" to="/">事件总览</RouterLink>
        <button type="button" class="btn btn-sm" @click="reloadTab">刷新</button>
      </template>
    </PageHeader>

    <div v-if="loadError" class="alert alert-error">{{ loadError }}</div>

    <div class="tabs">
      <button type="button" class="tab" :class="{ 'tab--active': tab === 'nodes' }" @click="tab = 'nodes'">节点</button>
      <button type="button" class="tab" :class="{ 'tab--active': tab === 'tokens' }" @click="tab = 'tokens'">注册令牌</button>
      <button type="button" class="tab" :class="{ 'tab--active': tab === 'config' }" @click="tab = 'config'">节点配置</button>
      <button type="button" class="tab" :class="{ 'tab--active': tab === 'mapping' }" @click="tab = 'mapping'">路由映射</button>
      <button type="button" class="tab" :class="{ 'tab--active': tab === 'aliases' }" @click="tab = 'aliases'">显示别名</button>
    </div>

    <!-- Nodes -->
    <section v-if="tab === 'nodes'" class="panel">
      <div class="filter-bar">
        <select v-model="classFilter" aria-label="按节点类过滤" @change="loadNodes">
          <option value="">全部节点类</option>
          <option value="linux_vps">Linux VPS</option>
          <option value="windows_terminal">Windows 终端</option>
        </select>
        <span class="grow" />
        <span class="tiny muted">{{ formatNumber(nodes.length) }} 个节点</span>
      </div>
      <div class="panel__body panel__body--flush">
        <table class="data-table">
          <thead>
            <tr><th>节点</th><th>类型</th><th>状态</th><th>最近上报</th><th>配置</th><th>操作</th></tr>
          </thead>
          <tbody>
            <tr v-for="node in nodes" :key="node.node_id">
              <td>
                <div class="cell-primary">{{ aliasFor(node.node_class === 'windows_terminal' ? 'windows_node' : 'node', node.node_id)?.display_name || node.node_id }}</div>
                <div class="cell-sub mono truncate">{{ node.node_id }}</div>
              </td>
              <td class="small">{{ node.node_class }}</td>
              <td><StatusPill :status="node.derived_status" /></td>
              <td class="mono small">{{ formatEpoch(node.last_seen_at ?? null, { utc: ui.utc }) }}</td>
              <td class="small">v{{ node.config_version ?? '—' }} · {{ node.cadence_seconds ?? '—' }}s</td>
              <td>
                <div class="inline-actions">
                  <button
                    v-if="canMutate"
                    type="button"
                    class="btn btn-ghost btn-sm"
                    @click="openAlias(node.node_class === 'windows_terminal' ? 'windows_node' : 'node', node.node_id, aliasFor(node.node_class === 'windows_terminal' ? 'windows_node' : 'node', node.node_id)?.display_name)"
                  >
                    别名
                  </button>
                  <button
                    v-if="canMutate && node.state === 'active'"
                    type="button"
                    class="btn btn-ghost btn-sm"
                    @click="openRevoke(node)"
                  >
                    撤销
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="nodes.length === 0"><td colspan="6"><EmptyState title="没有节点" detail="通过注册令牌接入节点后再管理。" /></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Tokens -->
    <section v-else-if="tab === 'tokens'" class="panel">
      <div class="panel__header">
        <div class="panel__title">注册令牌</div>
        <div class="panel__actions">
          <span class="tiny muted">明文只显示一次，服务端只存储哈希</span>
        </div>
      </div>
      <div v-if="canMutate" class="panel__body form-grid">
        <div class="field">
          <label for="token-class">节点类</label>
          <select id="token-class" v-model="tokenNodeClass">
            <option value="linux_vps">Linux VPS</option>
            <option value="windows_terminal">Windows 终端</option>
          </select>
        </div>
        <div class="field">
          <label for="token-ttl">有效期（秒）</label>
          <input id="token-ttl" v-model.number="tokenTTL" type="number" min="60" max="86400" />
          <span class="field__help">默认 900 秒；令牌是一次性、短时的接入凭证。</span>
        </div>
        <div class="row">
          <button type="button" class="btn btn-primary btn-sm" :disabled="busy === 'token'" @click="submitCreateToken">
            {{ busy === 'token' ? '创建中…' : '创建令牌' }}
          </button>
        </div>
      </div>
      <div class="panel__body panel__body--flush">
        <table class="data-table">
          <thead><tr><th>令牌 ID</th><th>节点类</th><th>状态</th><th>创建</th><th>过期</th><th>使用</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="token in tokens" :key="token.token_id">
              <td class="mono small">{{ token.token_id }}</td>
              <td class="small">{{ token.node_class }}</td>
              <td>
                <StatusPill
                  :status="token.status === 'unused' || token.status === 'active' ? 'online' : token.status === 'used' || token.status === 'expired' ? 'stale' : 'revoked'"
                  :label="token.status === 'unused' ? '未使用' : token.status === 'active' ? '未使用' : token.status === 'used' ? '已使用' : token.status === 'expired' ? '已过期' : '已撤销'"
                />
              </td>
              <td class="mono small">{{ formatEpoch(token.created_at ?? null, { utc: ui.utc }) }}</td>
              <td class="mono small">{{ formatEpoch(token.expires_at ?? null, { utc: ui.utc }) }}</td>
              <td class="mono small">{{ formatEpoch(token.used_at ?? null, { utc: ui.utc }) }}</td>
              <td>
                <button
                  v-if="canMutate && (token.status === 'unused' || token.status === 'active')"
                  type="button"
                  class="btn btn-ghost btn-sm"
                  :disabled="busy === 'token-revoke'"
                  @click="submitRevokeToken(token)"
                >
                  撤销
                </button>
              </td>
            </tr>
            <tr v-if="tokens.length === 0"><td colspan="7"><EmptyState title="没有注册令牌" /></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Config -->
    <section v-else-if="tab === 'config'" class="panel">
      <div class="filter-bar">
        <select v-model="configNodeId" aria-label="选择节点">
          <option value="">选择节点…</option>
          <option v-for="node in configCandidates" :key="node.node_id" :value="node.node_id">
            {{ node.node_id }}
          </option>
        </select>
        <span v-if="config" class="tiny muted">当前 v{{ config.config_version }} · 更新于 {{ formatEpoch(config.updated_at, { utc: ui.utc }) }}</span>
      </div>
      <div v-if="!config" class="panel__body">
        <EmptyState title="选择节点" detail="选择节点后可查看并更新采集源、周期与期望入站。" />
      </div>
      <div v-else class="panel__body stack-lg">
        <div class="form-grid">
          <div class="field">
            <span class="field__label">采集源</span>
            <div class="stack">
              <label v-for="source in SOURCE_KEYS" :key="source" class="checkbox">
                <input v-model="configSources[source]" type="checkbox" :disabled="!canMutate" />
                <span class="mono">{{ source }}</span>
              </label>
            </div>
            <span class="field__help">singbox_api 保持禁用（P1-10 NOT PROVEN）；monitor_export 仅 Linux VPS 可开启。</span>
          </div>
          <div class="stack">
            <div class="field">
              <label for="cadence">上报周期（秒，30–300）</label>
              <input id="cadence" v-model.number="configCadence" type="number" min="30" max="300" :disabled="!canMutate" />
            </div>
            <div class="field">
              <span class="field__label">期望入站</span>
              <div v-for="(tag, index) in configTags" :key="index" class="row">
                <input v-model="tag.inbound_tag" type="text" placeholder="inbound tag" :disabled="!canMutate" />
                <select v-model="tag.kind" :disabled="!canMutate">
                  <option value="reality">reality</option>
                  <option value="hysteria2">hysteria2</option>
                  <option value="other">other</option>
                </select>
                <button v-if="canMutate" type="button" class="btn btn-ghost btn-sm" @click="removeTag(index)">移除</button>
              </div>
              <button v-if="canMutate" type="button" class="btn btn-sm" @click="addTag">添加入站</button>
            </div>
            <button
              v-if="canMutate"
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="busy === 'config-save'"
              @click="submitConfig"
            >
              {{ busy === 'config-save' ? '保存中…' : '保存配置（生成新版本）' }}
            </button>
          </div>
        </div>
        <div>
          <div class="card-title">配置历史</div>
          <table class="data-table">
            <thead><tr><th>版本</th><th>生效时间</th><th>周期</th><th>来源</th><th>期望入站</th></tr></thead>
            <tbody>
              <tr v-for="entry in configHistoryRows" :key="entry.effective_from">
                <td class="numeric">v{{ entry.config_version }}</td>
                <td class="mono small">{{ formatEpoch(entry.effective_from, { utc: ui.utc, withSeconds: true }) }}</td>
                <td class="numeric">{{ entry.cadence_seconds }}s</td>
                <td class="tiny mono">
                  {{ Object.entries(entry.sources).filter(([, enabled]) => enabled).map(([key]) => key).join(', ') || '全部关闭' }}
                </td>
                <td class="tiny mono">{{ entry.expected_inbound_tags.map((tag) => `${tag.inbound_tag}:${tag.kind}`).join(', ') || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Mapping -->
    <section v-else-if="tab === 'mapping'" class="panel">
      <div class="filter-bar">
        <select v-model="mappingNodeId" aria-label="选择 Windows 终端">
          <option value="">选择 Windows 终端…</option>
          <option v-for="node in windowsNodes" :key="node.node_id" :value="node.node_id">{{ node.node_id }}</option>
        </select>
        <span class="grow" />
        <span class="tiny muted">共 {{ mappingVersions.length }} 个版本</span>
      </div>
      <div v-if="!mappingNodeId" class="panel__body">
        <EmptyState title="选择 Windows 终端" detail="路由映射按终端 + 生效时间解析，版本不可修改。" />
      </div>
      <div v-else class="panel__body stack-lg">
        <div>
          <div class="card-title">当前解析（now）</div>
          <div class="row wrap">
            <span v-for="token in MAPPABLE_TOKENS" :key="token" class="chip">
              {{ routeTokenLabel(token) }}:
              {{ mappingResolved[token] ? mappingResolved[token].slice(0, 8) : '未映射' }}
            </span>
          </div>
        </div>
        <div v-if="canMutate">
          <div class="card-title">创建新版本</div>
          <div class="form-grid">
            <div class="field">
              <label for="mapping-version">版本号</label>
              <input id="mapping-version" v-model.number="mappingVersionInput" type="number" min="1" />
              <span class="field__help">必须是下一个版本（不可回填历史）。</span>
            </div>
            <div class="field">
              <label for="mapping-effective">生效时间</label>
              <input id="mapping-effective" v-model="mappingEffectiveFrom" type="datetime-local" />
              <span class="field__help">服务端拒绝过去的生效时间；未来时间在到达后生效。</span>
            </div>
            <div v-for="token in MAPPABLE_TOKENS" :key="token" class="field">
              <label :for="`mapping-${token}`">{{ routeTokenLabel(token) }} 目标节点</label>
              <select :id="`mapping-${token}`" v-model="mappingEntries[token]">
                <option value="">未绑定</option>
                <option v-for="node in linuxNodes" :key="node.node_id" :value="node.node_id">{{ node.node_id }}</option>
              </select>
            </div>
            <div class="row">
              <button type="button" class="btn btn-primary btn-sm" :disabled="busy === 'mapping-save'" @click="submitMapping">
                {{ busy === 'mapping-save' ? '创建中…' : '创建映射版本' }}
              </button>
            </div>
          </div>
        </div>
        <div>
          <div class="card-title">版本历史</div>
          <table class="data-table">
            <thead><tr><th>版本</th><th>生效时间</th><th>创建者</th><th>条目</th></tr></thead>
            <tbody>
              <tr v-for="version in mappingVersions" :key="version.version">
                <td class="numeric">v{{ version.version }}</td>
                <td class="mono small">{{ formatEpoch(version.effective_from, { utc: ui.utc, withSeconds: true }) }}</td>
                <td class="mono small">{{ version.created_by }}</td>
                <td class="tiny mono">
                  {{ version.entries.map((entry) => `${entry.route_token}→${entry.target_node_id.slice(0, 8)}`).join(', ') || '全部未绑定' }}
                </td>
              </tr>
              <tr v-if="mappingVersions.length === 0"><td colspan="4" class="muted small">没有映射版本。</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Aliases -->
    <section v-else class="panel">
      <div class="panel__header">
        <div class="panel__title">显示别名</div>
        <div class="panel__actions"><span class="tiny muted">{{ aliases.length }} 个</span></div>
      </div>
      <div class="panel__body panel__body--flush">
        <table class="data-table">
          <thead><tr><th>类型</th><th>目标</th><th>显示名称</th><th>版本</th><th>更新</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="alias in aliases" :key="`${alias.target_type}:${alias.target_key}`">
              <td class="small">{{ alias.target_type }}</td>
              <td class="mono small">{{ alias.target_key }}</td>
              <td>{{ alias.display_name }}</td>
              <td class="numeric">v{{ alias.version }}</td>
              <td class="mono small">{{ formatEpoch(alias.updated_at, { utc: ui.utc }) }}</td>
              <td>
                <div class="inline-actions">
                  <button
                    v-if="canMutate"
                    type="button"
                    class="btn btn-ghost btn-sm"
                    @click="openAlias(alias.target_type as 'node' | 'windows_node', alias.target_key, alias.display_name)"
                  >
                    编辑
                  </button>
                  <button
                    v-if="canMutate"
                    type="button"
                    class="btn btn-ghost btn-sm"
                    :disabled="busy === 'alias-delete'"
                    @click="removeAlias(alias)"
                  >
                    删除
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="aliases.length === 0"><td colspan="6"><EmptyState title="没有别名" detail="别名只影响显示，不改变节点身份或授权。" /></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <DsDialog :open="revokeOpen" title="撤销节点" @close="revokeOpen = false">
      <p class="small">
        撤销后该节点立即失去上报能力并标记为 revoked；历史数据保留。该操作不可通过重新注册恢复原节点。
      </p>
      <p class="mono small">{{ revokeTarget?.node_id }}</p>
      <template #footer>
        <button type="button" class="btn" @click="revokeOpen = false">取消</button>
        <button type="button" class="btn btn-danger" :disabled="busy === 'revoke'" @click="submitRevoke">
          {{ busy === 'revoke' ? '撤销中…' : '确认撤销' }}
        </button>
      </template>
    </DsDialog>

    <DsDialog :open="aliasOpen" title="设置显示别名" @close="aliasOpen = false">
      <div class="field">
        <label for="alias-target">目标（{{ aliasTargetType }}）</label>
        <input id="alias-target" :value="aliasTargetKey" type="text" disabled />
      </div>
      <div class="field">
        <label for="alias-name">显示名称</label>
        <input id="alias-name" v-model="aliasDisplay" type="text" maxlength="64" placeholder="例如：A 线 · Reality" />
        <span class="field__help">别名只用于展示，不改变授权与统计归属。</span>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="aliasOpen = false">取消</button>
        <button type="button" class="btn btn-primary" :disabled="busy === 'alias'" @click="submitAlias">
          {{ busy === 'alias' ? '保存中…' : '保存' }}
        </button>
      </template>
    </DsDialog>

    <DsDialog :open="tokenDialogOpen" title="注册令牌（仅显示一次）" @close="tokenDialogOpen = false">
      <div class="alert alert-warn">关闭后无法再次查看明文令牌。请立即复制并通过安全渠道交给节点。</div>
      <div v-if="tokenCreated" class="field">
        <span class="field__label">令牌</span>
        <textarea :value="tokenCreated.token" readonly rows="3" class="mono" />
        <span class="field__help">
          节点类 {{ tokenCreated.node_class }} · 过期
          {{ formatEpoch(tokenCreated.expires_at, { utc: ui.utc, withSeconds: true }) }} ·
          有效期 {{ formatDuration(tokenCreated.expires_at - Math.floor(Date.now() / 1000)) }}
        </span>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="tokenDialogOpen = false">关闭</button>
        <button type="button" class="btn btn-primary" @click="copyToken">复制令牌</button>
      </template>
    </DsDialog>
  </div>
</template>
