<script setup lang="ts">
/**
 * UM-D application shell.
 *
 * One persistent sidebar + topbar around every authenticated page:
 * collapsible navigation, event switcher (server-scoped catalog), global time
 * range, live/historical mode, refresh cadence, UTC/local toggle, theme,
 * role badge and sign-out.
 *
 * Security notes:
 * - the sidebar only hides what the role cannot do; the backend enforces RBAC
 *   on every request and the monitoring API resolves event scope server-side;
 * - changing event, logout and session expiry reset the query cache so no data
 *   from a previous scope can be rendered.
 */
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { useUiStore } from '@/stores/ui'
import { queryClient } from '@/api/query'
import EventSwitcher from '@/components/ds/EventSwitcher.vue'
import TimeRangePicker from '@/components/ds/TimeRangePicker.vue'
import RefreshControl from '@/components/ds/RefreshControl.vue'
import ToastStack from '@/components/ds/ToastStack.vue'
import { useQuery } from '@/composables/useQuery'
import { listEvents } from '@/api/management'
import type { EventScope } from '@/api/types'

const auth = useAuthStore()
const ui = useUiStore()
const route = useRoute()
const router = useRouter()
const { sidebarCollapsed, mobileNavOpen, selectedEventId } = storeToRefs(ui)

const signingOut = ref(false)
let leaving = false
const MONITORING_ROUTES = new Set(['dashboard', 'event-overview', 'vps-nodes', 'node-detail', 'windows-wall', 'topology', 'timeline'])
const isMonitoringRoute = computed(() => MONITORING_ROUTES.has(String(route.name)))

const canManage = computed(() => auth.role === 'platform_admin' || auth.role === 'event_admin')
const canAdminister = computed(() => auth.isPlatformAdmin)

// The B4 event catalogue is already server-scoped (platform_admin global, other
// roles only their assigned events) and carries display names, which
// /auth/context does not return for scoped roles.
const catalogQuery = useQuery<{ events: Array<{ event_id: string; display_name: string; state: string }> }>(
  () => 'mgmt:events:catalog',
  (_signal) => listEvents(100, 0),
  { ttlMs: 30_000, refreshMs: 0 },
)

const eventOptions = computed<EventScope[]>(() => {
  const permitted = new Set(auth.allowedEvents.map((event) => event.id))
  const catalog = (catalogQuery.data.value?.events ?? []).filter(
    (event) => event.state === 'active' || event.state === 'archived',
  )
  if (catalog.length > 0) {
    const visible = auth.isPlatformAdmin ? catalog : catalog.filter((event) => permitted.has(event.event_id))
    return visible.map((event) => ({ id: event.event_id, name: event.display_name }))
  }
  return auth.allowedEvents
})

// A hard scope reset clears cached data. The event catalogue must be reloaded
// for an event switch, but must NOT be reloaded during logout/session expiry
// (that would issue protected requests while the session is being cleared).
const unsubscribeCatalogReset = queryClient.onReset(() => {
  if (auth.isAuthenticated) {
    void catalogQuery.refetch(true)
  }
})

const roleLabel = computed(() => {
  switch (auth.role) {
    case 'platform_admin':
      return '平台管理员'
    case 'event_admin':
      return '事件管理员'
    case 'viewer':
      return '只读'
    default:
      return auth.role || '未知角色'
  }
})

const navSections = computed(() => {
  const monitoring = [
    { name: 'dashboard', label: '事件总览', glyph: '◫' },
    { name: 'vps-nodes', label: 'VPS 节点', glyph: '▤' },
    { name: 'windows-wall', label: 'Windows 终端', glyph: '▦' },
    { name: 'topology', label: 'A/B 关联', glyph: '⇄' },
    { name: 'timeline', label: '事件时间线', glyph: '◷' },
  ]
  const management = canManage.value
    ? [
        { name: 'manage-events', label: '事件管理', glyph: '⚙' },
        { name: 'manage-event-detail', label: '节点与映射', glyph: '⛁' },
      ]
    : [{ name: 'manage-events', label: '事件目录', glyph: '⚙' }]
  const system = canAdminister.value
    ? [
        { name: 'admin-users', label: '用户管理', glyph: '♟' },
        { name: 'system', label: '系统状态', glyph: '⌁' },
      ]
    : []
  const account = [
    { name: 'account-sessions', label: '登录会话', glyph: '◫' },
    { name: 'account-security', label: '账户安全', glyph: '⌘' },
    { name: 'account-password', label: '修改密码', glyph: '✦' },
  ]
  return [
    { title: '监控', items: monitoring },
    { title: '管理', items: management },
    ...(system.length ? [{ title: '平台', items: system }] : []),
    { title: '账户', items: account },
  ]
})

/** Resolve the event from URL first, then the store, then the catalog. */
function reconcileEvent(preferred?: string | null): void {
  const options = eventOptions.value
  // An empty catalog while the scoped catalog query is reloading must not clear
  // the selection (that would bounce the user back to the first event).
  if (options.length === 0) return
  const candidate = preferred || selectedEventId.value || String(route.query.event ?? '')
  const allowed = options.some((event) => event.id === candidate)
  const next = allowed ? candidate : options[0].id
  if (next !== selectedEventId.value) {
    selectedEventId.value = next
  }
}

function applyUrlScope(): void {
  const queryEvent = typeof route.query.event === 'string' ? route.query.event : ''
  const preset = typeof route.query.preset === 'string' ? route.query.preset : ''
  const from = Number(route.query.from)
  const to = Number(route.query.to)
  const queryMode = route.query.mode === 'historical' ? 'historical' : 'live'
  if (from > 0 && to > from) ui.setCustomWindow(from, to)
  else if (preset) {
    const presets = ['15m', '1h', '6h', '24h', '7d', '30d'] as const
    if ((presets as readonly string[]).includes(preset)) ui.setTimePreset(preset as (typeof presets)[number])
  }
  ui.setMode(queryMode)
  reconcileEvent(queryEvent)
}

function syncUrlScope(): void {
  // Only monitoring pages carry global event/time scope in the URL. Management /
  // account pages must keep a clean URL so logout redirects and bookmarks stay
  // canonical.
  if (leaving || !isMonitoringRoute.value) return
  // Canonical scope query: rebuild from scratch so stale from/to keys never
  // survive a switch back to a preset window (or vice versa).
  const query: Record<string, string> = {}
  if (selectedEventId.value) query.event = selectedEventId.value
  if (ui.timePreset === 'custom') {
    query.from = String(ui.window.from)
    query.to = String(ui.window.to)
  } else if (ui.timePreset !== '6h') {
    query.preset = ui.timePreset
  }
  if (ui.mode === 'historical') query.mode = 'historical'
  const current = route.query
  const unchanged =
    String(current.event ?? '') === String(query.event ?? '') &&
    String(current.preset ?? '') === String(query.preset ?? '') &&
    String(current.from ?? '') === String(query.from ?? '') &&
    String(current.to ?? '') === String(query.to ?? '') &&
    String(current.mode ?? '') === String(query.mode ?? '')
  if (unchanged) return
  void router.replace({ query })
}

function onEventChange(eventId: string): void {
  if (!eventId || eventId === selectedEventId.value) return
  selectedEventId.value = eventId
  queryClient.resetScope()
  ui.requestRefresh()
  ui.pushToast('info', '已切换事件范围', '所有面板已按新事件范围重新加载。')
}

watch(
  () => [route.query.event, route.query.preset, route.query.from, route.query.to, route.query.mode],
  () => {
    if (!String(route.name).startsWith('manage') && isMonitoringRoute.value) applyUrlScope()
  },
)

watch(eventOptions, () => reconcileEvent())
watch(selectedEventId, () => syncUrlScope())
watch(
  () => [ui.timePreset, ui.customFrom, ui.customTo, ui.mode],
  () => syncUrlScope(),
)
watch(
  () => route.name,
  () => {
    if (isMonitoringRoute.value) syncUrlScope()
  },
)

function signOut(): void {
  if (signingOut.value) return
  signingOut.value = true
  leaving = true
  void (async () => {
    try {
      await auth.logout()
    } catch {
      // A failed server logout must not keep protected data visible: the local
      // session state, query cache and page state are cleared regardless.
    } finally {
      queryClient.resetScope()
      ui.resetSessionContext()
      signingOut.value = false
      await router.replace({ name: 'login' })
    }
  })()
}

function closeMobileNav(): void {
  ui.setMobileNav(false)
}

onMounted(() => {
  applyUrlScope()
  reconcileEvent()
  void syncUrlScope()
})

const mediaQuery = window.matchMedia('(max-width: 1024px)')
function onBreakpoint(): void {
  if (!mediaQuery.matches) ui.setMobileNav(false)
}
onMounted(() => mediaQuery.addEventListener('change', onBreakpoint))
onBeforeUnmount(() => {
  mediaQuery.removeEventListener('change', onBreakpoint)
  unsubscribeCatalogReset()
})
</script>

<template>
  <div
    class="app-shell"
    :class="{
      'is-collapsed': sidebarCollapsed,
      'is-mobile-open': mobileNavOpen,
    }"
  >
    <div v-if="mobileNavOpen" class="sidebar__scrim" @click="closeMobileNav" />
    <aside class="sidebar">
      <RouterLink class="brand" to="/" @click="closeMobileNav">
        <span class="brand__mark">UM</span>
        <span class="brand__text">
          <strong>UNIFIED MONITOR</strong>
          <small>UM-D · 统一监控</small>
        </span>
      </RouterLink>

      <nav class="nav" aria-label="主导航">
        <template v-for="section in navSections" :key="section.title">
          <div class="nav__section">{{ section.title }}</div>
          <RouterLink
            v-for="item in section.items"
            :key="item.name"
            :to="{ name: item.name }"
            class="nav-link"
            :class="{ 'is-active': route.name === item.name }"
            :title="item.label"
            @click="closeMobileNav"
          >
            <span class="nav-link__glyph" aria-hidden="true">{{ item.glyph }}</span>
            <span class="nav-link__label">{{ item.label }}</span>
          </RouterLink>
        </template>
      </nav>

      <div class="sidebar__foot">
        <span class="edge-note">UM-D · READ-ONLY 监控查询</span>
        <span class="edge-note">数据边界：rev-5/6/7 冻结契约</span>
      </div>
    </aside>

    <div class="app-main">
      <header class="topbar">
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          :aria-label="sidebarCollapsed ? '展开侧边栏' : '折叠侧边栏'"
          :title="sidebarCollapsed ? '展开侧边栏' : '折叠侧边栏'"
          @click="sidebarCollapsed ? ui.toggleSidebar() : ui.setMobileNav(true)"
        >
          ☰
        </button>

        <EventSwitcher
          :events="eventOptions"
          :model-value="selectedEventId"
          :loading="catalogQuery.loading.value"
          @update:model-value="onEventChange"
        />

        <TimeRangePicker v-if="isMonitoringRoute" />
        <RefreshControl v-if="isMonitoringRoute" />

        <div class="topbar__user">
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            :title="`切换主题（当前：${ui.theme}）`"
            :aria-label="`切换主题（当前：${ui.theme}）`"
            @click="ui.toggleTheme()"
          >
            {{ ui.theme === 'dark' ? '☾' : '☀' }}
          </button>
          <div class="user-chip">
            <span class="badge badge--accent" :title="`角色：${roleLabel}`">{{ roleLabel }}</span>
            <span class="user-chip__name" :title="auth.displayName">{{ auth.displayName }}</span>
          </div>
          <button type="button" class="btn btn-sm" :disabled="signingOut" @click="signOut">退出登录</button>
        </div>
      </header>

      <main class="content">
        <RouterView />
        <footer class="app-footer">
          <span>事件范围 {{ auth.allowedEvents.length }} 个</span>
          <ul v-if="auth.allowedEvents.length" class="chip-list">
            <li v-for="event in auth.allowedEvents" :key="event.id" class="chip mono" :title="event.name">
              {{ event.id }}
            </li>
          </ul>
          <span class="grow" />
          <span class="tiny faint">UM-D · 监控只读视图不改变授权边界</span>
        </footer>
      </main>
    </div>
  </div>
  <ToastStack />
</template>

<style scoped>
.app-shell {
  height: 100%;
}

.content :deep(> *) {
  min-width: 0;
}
</style>
