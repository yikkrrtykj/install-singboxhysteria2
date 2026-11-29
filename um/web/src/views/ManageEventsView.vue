<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { useQuery } from '@/composables/useQuery'
import {
  archiveEvent,
  createEvent,
  listEvents,
  purgeConfirm,
  purgePreview,
  purgeStatus,
  renameEvent,
  type B4Event,
  type B4PurgePreview,
  type B4PurgeStatus,
} from '@/api/management'
import { useAuthStore } from '@/stores/auth'
import { useUiStore } from '@/stores/ui'
import { toApiError } from '@/api/http'
import PageHeader from '@/components/ds/PageHeader.vue'
import StatusPill from '@/components/ds/StatusPill.vue'
import ErrorState from '@/components/ds/ErrorState.vue'
import EmptyState from '@/components/ds/EmptyState.vue'
import DsDialog from '@/components/ds/DsDialog.vue'
import { formatEpoch, formatNumber } from '@/utils/format'
import { queryClient } from '@/api/query'

const auth = useAuthStore()
const ui = useUiStore()
const isPlatformAdmin = computed(() => auth.isPlatformAdmin)
const canManage = computed(() => auth.isPlatformAdmin || auth.role === 'event_admin')

const eventsQuery = useQuery(() => 'mgmt:events:list', () => listEvents(100, 0), {
  ttlMs: 15_000,
})

const events = computed(() => eventsQuery.data.value?.events ?? [])
const busy = ref('')

/* --- Create ------------------------------------------------------------- */
const createOpen = ref(false)
const createName = ref('')
const createId = ref('')

function openCreate(): void {
  createName.value = ''
  createId.value = ''
  createOpen.value = true
}

async function submitCreate(): Promise<void> {
  const name = createName.value.trim()
  if (name.length < 1 || name.length > 80) {
    ui.pushToast('warn', '事件名称无效', '名称长度需在 1–80 字符之间。')
    return
  }
  const eventId = createId.value.trim()
  if (eventId && !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(eventId)) {
    ui.pushToast('warn', '事件 ID 无效', '事件 ID 必须为空（服务端生成）或为 UUIDv4。')
    return
  }
  busy.value = 'create'
  try {
    await createEvent(name, eventId || undefined)
    createOpen.value = false
    queryClient.invalidate('mgmt:events')
    await eventsQuery.refetch()
    ui.pushToast('ok', '事件已创建', name)
  } catch (error) {
    ui.pushToast('critical', '创建事件失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Rename ------------------------------------------------------------- */
const renameOpen = ref(false)
const renameTarget = ref<B4Event | null>(null)
const renameName = ref('')

function openRename(event: B4Event): void {
  renameTarget.value = event
  renameName.value = event.display_name
  renameOpen.value = true
}

async function submitRename(): Promise<void> {
  const target = renameTarget.value
  if (!target) return
  const name = renameName.value.trim()
  if (!name || name.length > 80) {
    ui.pushToast('warn', '名称无效', '名称长度需在 1–80 字符之间。')
    return
  }
  busy.value = 'rename'
  try {
    await renameEvent(target.event_id, name)
    renameOpen.value = false
    await eventsQuery.refetch()
    ui.pushToast('ok', '事件已重命名', name)
  } catch (error) {
    ui.pushToast('critical', '重命名失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Archive ------------------------------------------------------------ */
const archiveOpen = ref(false)
const archiveTarget = ref<B4Event | null>(null)

function openArchive(event: B4Event): void {
  archiveTarget.value = event
  archiveOpen.value = true
}

async function submitArchive(): Promise<void> {
  const target = archiveTarget.value
  if (!target) return
  busy.value = 'archive'
  try {
    await archiveEvent(target.event_id)
    archiveOpen.value = false
    await eventsQuery.refetch()
    ui.pushToast('ok', '事件已归档', '归档后监控数据只读，保留期结束后由保留策略清除。')
  } catch (error) {
    ui.pushToast('critical', '归档失败', toApiError(error).message)
  } finally {
    busy.value = ''
  }
}

/* --- Purge -------------------------------------------------------------- */
const purgeOpen = ref(false)
const purgeTarget = ref<B4Event | null>(null)
const purgePreviewData = ref<B4PurgePreview | null>(null)
const purgeConfirmText = ref('')
const purgeStatusData = ref<B4PurgeStatus | null>(null)
const purgeStage = ref<'preview' | 'confirm' | 'running' | 'done' | 'error'>('preview')
const purgeError = ref('')
let purgePoll: number | null = null

async function openPurge(event: B4Event): Promise<void> {
  purgeTarget.value = event
  purgeOpen.value = true
  purgeStage.value = 'preview'
  purgeConfirmText.value = ''
  purgePreviewData.value = null
  purgeStatusData.value = null
  purgeError.value = ''
  busy.value = 'purge-preview'
  try {
    purgePreviewData.value = await purgePreview(event.event_id)
    const status = await purgeStatus(event.event_id)
    purgeStatusData.value = status
    if (status.state === 'completed' || status.state === 'purged') purgeStage.value = 'done'
  } catch (error) {
    purgeError.value = toApiError(error).message
    purgeStage.value = 'error'
  } finally {
    busy.value = ''
  }
}

function closePurge(): void {
  if (purgePoll !== null) {
    window.clearInterval(purgePoll)
    purgePoll = null
  }
  purgeOpen.value = false
}

async function pollPurge(): Promise<void> {
  const target = purgeTarget.value
  if (!target) return
  try {
    const status = await purgeStatus(target.event_id)
    purgeStatusData.value = status
    if (status.state === 'completed' || status.state === 'purged') {
      purgeStage.value = 'done'
      if (purgePoll !== null) {
        window.clearInterval(purgePoll)
        purgePoll = null
      }
      await eventsQuery.refetch()
    }
  } catch (error) {
    purgeError.value = toApiError(error).message
    purgeStage.value = 'error'
  }
}

async function submitPurge(): Promise<void> {
  const target = purgeTarget.value
  const preview = purgePreviewData.value
  if (!target || !preview) return
  if (purgeConfirmText.value !== preview.confirm_phrase) {
    ui.pushToast('warn', '确认短语不匹配', '请输入预览中显示的确认短语。')
    return
  }
  busy.value = 'purge-confirm'
  try {
    purgeStatusData.value = await purgeConfirm(target.event_id, purgeConfirmText.value, preview.preview_id)
    purgeStage.value = 'running'
    purgePoll = window.setInterval(() => void pollPurge(), 2000)
    void pollPurge()
  } catch (error) {
    purgeError.value = toApiError(error).message
    purgeStage.value = 'error'
  } finally {
    busy.value = ''
  }
}


</script>

<template>
  <div class="page">
    <PageHeader
      title="事件管理"
      subtitle="事件目录、生命周期与数据清除流程。清除是不可逆操作，需要预览 + 输入确认短语。"
    >
      <template #actions>
        <button v-if="isPlatformAdmin" type="button" class="btn btn-primary btn-sm" @click="openCreate">
          新建事件
        </button>
        <RouterLink
          v-if="canManage && ui.selectedEventId"
          class="btn btn-sm"
          :to="{ name: 'manage-event-detail', params: { eventId: ui.selectedEventId } }"
        >
          当前事件的节点与映射
        </RouterLink>
      </template>
    </PageHeader>

    <ErrorState v-if="eventsQuery.error.value" :error="eventsQuery.error.value" @retry="eventsQuery.refetch()" />

    <section v-else class="panel">
      <div class="panel__header">
        <div class="panel__title">事件目录</div>
        <div class="panel__actions">
          <span class="tiny muted">{{ formatNumber(events.length) }} 个事件（最多显示 100）</span>
          <button type="button" class="btn btn-sm" @click="eventsQuery.refetch()">刷新</button>
        </div>
      </div>
      <div class="panel__body panel__body--flush">
        <table class="data-table">
          <thead>
            <tr>
              <th>事件</th>
              <th>状态</th>
              <th>节点</th>
              <th>创建时间</th>
              <th>归档 / 清除</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="event in events" :key="event.event_id">
              <td>
                <div class="cell-primary">{{ event.display_name }}</div>
                <div class="cell-sub mono truncate">{{ event.event_id }}</div>
              </td>
              <td>
                <StatusPill
                  :status="event.state === 'active' ? 'online' : event.state === 'archived' ? 'stale' : 'revoked'"
                  :label="event.state"
                  :title="event.state"
                />
              </td>
              <td class="small">
                {{ formatNumber(event.node_count) }} 总数 · 活动 {{ formatNumber(event.active_nodes) }}
              </td>
              <td class="mono small">{{ formatEpoch(event.created_at, { utc: ui.utc }) }}</td>
              <td class="small">
                <span v-if="event.archived_at">归档 {{ formatEpoch(event.archived_at, { utc: ui.utc }) }}</span>
                <span v-else class="faint">—</span>
                <span v-if="event.data_purged_at" class="badge badge--muted">数据已清除</span>
              </td>
              <td>
                <div class="inline-actions">
                  <RouterLink
                    v-if="canManage"
                    class="btn btn-ghost btn-sm"
                    :to="{ name: 'manage-event-detail', params: { eventId: event.event_id } }"
                  >
                    节点/映射
                  </RouterLink>
                  <button v-if="isPlatformAdmin && event.state === 'active'" type="button" class="btn btn-ghost btn-sm" @click="openRename(event)">
                    重命名
                  </button>
                  <button v-if="isPlatformAdmin && event.state === 'active'" type="button" class="btn btn-ghost btn-sm" @click="openArchive(event)">
                    归档
                  </button>
                  <button
                    v-if="isPlatformAdmin"
                    type="button"
                    class="btn btn-ghost btn-sm"
                    :disabled="event.state === 'active'"
                    :title="event.state === 'active' ? '需先归档才能清除数据' : '打开清除预览'"
                    @click="openPurge(event)"
                  >
                    数据清除
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="events.length === 0">
              <td colspan="6">
                <EmptyState
                  title="没有事件"
                  detail="平台管理员可以创建第一个事件；事件管理员会看到被分配的事件。"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <DsDialog :open="createOpen" title="新建事件" @close="createOpen = false">
      <div class="field">
        <label for="event-name">事件名称</label>
        <input id="event-name" v-model="createName" type="text" maxlength="80" placeholder="例如：生产 A 组" />
        <span class="field__help">显示在事件切换器与所有监控页面。</span>
      </div>
      <div class="field">
        <label for="event-id">事件 ID（可选）</label>
        <input id="event-id" v-model="createId" type="text" placeholder="留空由服务端生成 UUIDv4" />
        <span class="field__help">仅支持 UUIDv4；事件 ID 是不可变标识。</span>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="createOpen = false">取消</button>
        <button type="button" class="btn btn-primary" :disabled="busy === 'create'" @click="submitCreate">
          {{ busy === 'create' ? '创建中…' : '创建' }}
        </button>
      </template>
    </DsDialog>

    <DsDialog :open="renameOpen" title="重命名事件" @close="renameOpen = false">
      <div class="field">
        <label for="rename-name">新名称</label>
        <input id="rename-name" v-model="renameName" type="text" maxlength="80" />
      </div>
      <template #footer>
        <button type="button" class="btn" @click="renameOpen = false">取消</button>
        <button type="button" class="btn btn-primary" :disabled="busy === 'rename'" @click="submitRename">
          {{ busy === 'rename' ? '保存中…' : '保存' }}
        </button>
      </template>
    </DsDialog>

    <DsDialog :open="archiveOpen" title="归档事件" @close="archiveOpen = false">
      <p class="small">
        归档后该事件进入只读状态，监控数据保留至归档保留期结束。归档不会立即删除数据；数据清除是独立且不可逆的操作。
      </p>
      <p class="small muted">事件：{{ archiveTarget?.display_name }}（{{ archiveTarget?.event_id }}）</p>
      <template #footer>
        <button type="button" class="btn" @click="archiveOpen = false">取消</button>
        <button type="button" class="btn btn-danger" :disabled="busy === 'archive'" @click="submitArchive">
          {{ busy === 'archive' ? '归档中…' : '确认归档' }}
        </button>
      </template>
    </DsDialog>

    <DsDialog :open="purgeOpen" title="数据清除（不可逆）" wide @close="closePurge">
      <div v-if="purgeStage === 'error'" class="alert alert-error">{{ purgeError }}</div>

      <template v-else-if="purgeStage === 'preview'">
        <p class="small">
          预览由服务端计算并返回短期回执（preview_id）。清除会永久删除该事件的历史遥测数据，无法恢复。
        </p>
        <div v-if="purgePreviewData" class="stack">
          <dl class="facts">
            <div class="facts__row"><dt>事件</dt><dd>{{ purgeTarget?.display_name }}</dd></div>
            <div class="facts__row"><dt>状态</dt><dd>{{ purgePreviewData.state }}</dd></div>
            <div class="facts__row"><dt>预计删除行数</dt><dd>{{ formatNumber(purgePreviewData.total_rows) }}</dd></div>
            <div class="facts__row"><dt>可逆</dt><dd>{{ purgePreviewData.irreversible ? '否（不可逆）' : '是' }}</dd></div>
            <div class="facts__row"><dt>回执有效期至</dt><dd>{{ formatEpoch(purgePreviewData.preview_expires_at, { utc: ui.utc, withSeconds: true }) }}</dd></div>
          </dl>
          <div>
            <div class="card-title">按表统计</div>
            <table class="data-table">
              <tbody>
                <tr v-for="(count, table) in purgePreviewData.table_counts" :key="table">
                  <td class="mono small">{{ table }}</td>
                  <td class="is-numeric">{{ formatNumber(count) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>

      <template v-else-if="purgeStage === 'confirm'">
        <div class="alert alert-warn">
          这是不可逆操作。请输入下方确认短语以确认删除 {{ purgeTarget?.display_name }} 的历史数据。
        </div>
        <div class="field">
          <label for="purge-confirm">确认短语</label>
          <input
            id="purge-confirm"
            v-model="purgeConfirmText"
            type="text"
            autocomplete="off"
            :placeholder="purgePreviewData?.confirm_phrase"
            class="mono"
          />
          <span class="field__help">必须与服务端预览返回的短语完全一致。</span>
        </div>
      </template>

      <div v-else-if="purgeStatusData" class="stack">
        <div class="row-between">
          <span>清除状态：{{ purgeStatusData.state }} / {{ purgeStatusData.phase }}</span>
          <StatusPill
            :status="purgeStatusData.state === 'completed' ? 'online' : purgeStatusData.state === 'failed' ? 'revoked' : 'stale'"
            :label="purgeStatusData.state"
          />
        </div>
        <dl class="facts">
          <div class="facts__row"><dt>已删除行</dt><dd>{{ formatNumber(purgeStatusData.deleted_rows) }}</dd></div>
          <div class="facts__row"><dt>数据已清除</dt><dd>{{ purgeStatusData.data_purged ? '是' : '否' }}</dd></div>
          <div class="facts__row"><dt>Graveyard</dt><dd>{{ purgeStatusData.graveyard ? '是' : '否' }}</dd></div>
          <div class="facts__row"><dt>错误</dt><dd>{{ purgeStatusData.error || '—' }}</dd></div>
        </dl>
        <p class="tiny faint">清除为持久任务；离开页面不会取消服务端任务。可稍后重新打开状态检查。</p>
      </div>

      <template #footer>
        <button type="button" class="btn" @click="closePurge">
          {{ purgeStage === 'preview' || purgeStage === 'confirm' ? '取消' : '关闭' }}
        </button>
        <button
          v-if="purgeStage === 'preview'"
          type="button"
          class="btn btn-danger"
          :disabled="!purgePreviewData || busy === 'purge-preview'"
          @click="purgeStage = 'confirm'"
        >
          继续清除
        </button>
        <button
          v-if="purgeStage === 'confirm'"
          type="button"
          class="btn btn-danger"
          :disabled="busy === 'purge-confirm' || purgeConfirmText !== purgePreviewData?.confirm_phrase"
          @click="submitPurge"
        >
          {{ busy === 'purge-confirm' ? '提交中…' : '确认清除' }}
        </button>
        <button
          v-if="purgeStage === 'running' || purgeStage === 'done'"
          type="button"
          class="btn"
          @click="pollPurge"
        >
          刷新状态
        </button>
      </template>
    </DsDialog>
  </div>
</template>
