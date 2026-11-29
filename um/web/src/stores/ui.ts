import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

/**
 * Global UI / monitoring-context store.
 *
 * Holds the operator's event selection, global time window, live-vs-historical
 * mode, refresh cadence, UTC/local preference, theme and the toast queue.
 *
 * It never stores credentials. The selected event must always be checked
 * against `auth.allowedEvents` by the consumer; the backend independently
 * enforces scope on every request.
 */

export type TimePreset = '15m' | '1h' | '6h' | '24h' | '7d' | '30d' | 'custom'
export type DisplayMode = 'live' | 'historical'
export type ThemeMode = 'dark' | 'light' | 'system'
export type ToastKind = 'ok' | 'warn' | 'critical' | 'info'

export interface ToastMessage {
  id: number
  kind: ToastKind
  title: string
  detail?: string
  at: number
}

export interface TimeWindow {
  from: number
  to: number
}

const PRESET_SECONDS: Record<Exclude<TimePreset, 'custom'>, number> = {
  '15m': 15 * 60,
  '1h': 60 * 60,
  '6h': 6 * 60 * 60,
  '24h': 24 * 60 * 60,
  '7d': 7 * 24 * 60 * 60,
  '30d': 30 * 24 * 60 * 60,
}

export const TIME_PRESETS: Array<{ value: TimePreset; label: string }> = [
  { value: '15m', label: '最近 15 分钟' },
  { value: '1h', label: '最近 1 小时' },
  { value: '6h', label: '最近 6 小时' },
  { value: '24h', label: '最近 24 小时' },
  { value: '7d', label: '最近 7 天' },
  { value: '30d', label: '最近 30 天' },
  { value: 'custom', label: '自定义范围' },
]

export const REFRESH_OPTIONS: Array<{ value: number; label: string }> = [
  { value: 0, label: '关闭自动刷新' },
  { value: 10_000, label: '每 10 秒' },
  { value: 15_000, label: '每 15 秒' },
  { value: 30_000, label: '每 30 秒' },
  { value: 60_000, label: '每分钟' },
]

const THEME_KEY = 'um-d.theme'
const UTC_KEY = 'um-d.utc'
const REFRESH_KEY = 'um-d.refresh-ms'

function readStorage(key: string): string | null {
  try {
    return window.localStorage.getItem(key)
  } catch {
    return null
  }
}

function writeStorage(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    /* storage may be disabled; the preference then lasts for this session only */
  }
}

function initialTheme(): ThemeMode {
  const stored = readStorage(THEME_KEY)
  if (stored === 'dark' || stored === 'light' || stored === 'system') return stored
  return 'system'
}

export const useUiStore = defineStore('um-d-ui', () => {
  const theme = ref<ThemeMode>(initialTheme())
  const utc = ref(readStorage(UTC_KEY) === '1')
  const sidebarCollapsed = ref(false)
  const mobileNavOpen = ref(false)

  const selectedEventId = ref<string>('')
  const timePreset = ref<TimePreset>('6h')
  const customFrom = ref<number | null>(null)
  const customTo = ref<number | null>(null)
  const mode = ref<DisplayMode>('live')
  const refreshIntervalMs = ref<number>(Number(readStorage(REFRESH_KEY) ?? '15000') || 15_000)
  const lastRefreshAt = ref<number>(0)
  const isRefreshing = ref(false)
  const refreshNonce = ref(0)

  const toasts = ref<ToastMessage[]>([])
  let toastSeq = 0

  const timeWindow = computed<TimeWindow>(() => {
    if (timePreset.value === 'custom' && customFrom.value && customTo.value) {
      return { from: customFrom.value, to: customTo.value }
    }
    const seconds = PRESET_SECONDS[timePreset.value === 'custom' ? '6h' : timePreset.value]
    const to = Math.floor(Date.now() / 1000)
    return { from: to - seconds, to }
  })

  const windowSeconds = computed(() => timeWindow.value.to - timeWindow.value.from)
  const isCustomWindow = computed(() => timePreset.value === 'custom')
  const utcLabel = computed(() => (utc.value ? 'UTC' : '本地时间'))

  function applyTheme(next: ThemeMode): void {
    theme.value = next
    writeStorage(THEME_KEY, next)
    const root = document.documentElement
    if (next === 'system') root.removeAttribute('data-theme')
    else root.setAttribute('data-theme', next)
  }

  function toggleTheme(): void {
    applyTheme(theme.value === 'dark' ? 'light' : 'dark')
  }

  function initTheme(): void {
    applyTheme(theme.value)
  }

  function setUtc(next: boolean): void {
    utc.value = next
    writeStorage(UTC_KEY, next ? '1' : '0')
  }

  function toggleUtc(): void {
    setUtc(!utc.value)
  }

  function toggleSidebar(): void {
    sidebarCollapsed.value = !sidebarCollapsed.value
  }

  function setMobileNav(open: boolean): void {
    mobileNavOpen.value = open
  }

  function selectEvent(eventId: string): void {
    selectedEventId.value = eventId
  }

  function setTimePreset(preset: TimePreset): void {
    timePreset.value = preset
    if (preset !== 'custom') {
      customFrom.value = null
      customTo.value = null
    }
  }

  function setCustomWindow(from: number, to: number): void {
    if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) return
    customFrom.value = from
    customTo.value = to
    timePreset.value = 'custom'
  }

  function setMode(next: DisplayMode): void {
    mode.value = next
  }

  function setRefreshInterval(ms: number): void {
    refreshIntervalMs.value = ms
    writeStorage(REFRESH_KEY, String(ms))
  }

  function markRefreshed(): void {
    lastRefreshAt.value = Date.now()
  }

  function requestRefresh(): void {
    refreshNonce.value += 1
  }

  function pushToast(kind: ToastKind, title: string, detail?: string): void {
    toastSeq += 1
    const toast: ToastMessage = { id: toastSeq, kind, title, detail, at: Date.now() }
    toasts.value = [...toasts.value.slice(-4), toast]
    window.setTimeout(() => dismissToast(toast.id), kind === 'critical' ? 9000 : 5000)
  }

  function dismissToast(id: number): void {
    toasts.value = toasts.value.filter((toast) => toast.id !== id)
  }

  /** Reset per-user monitoring context on logout / session expiry. */
  function resetSessionContext(): void {
    selectedEventId.value = ''
    timePreset.value = '6h'
    customFrom.value = null
    customTo.value = null
    mode.value = 'live'
    lastRefreshAt.value = 0
    toasts.value = []
  }

  return {
    theme,
    utc,
    utcLabel,
    sidebarCollapsed,
    mobileNavOpen,
    selectedEventId,
    timePreset,
    customFrom,
    customTo,
    mode,
    refreshIntervalMs,
    lastRefreshAt,
    isRefreshing,
    refreshNonce,
    window: timeWindow,
    toasts,
    windowSeconds,
    isCustomWindow,
    initTheme,
    applyTheme,
    toggleTheme,
    setUtc,
    toggleUtc,
    toggleSidebar,
    setMobileNav,
    selectEvent,
    setTimePreset,
    setCustomWindow,
    setMode,
    setRefreshInterval,
    markRefreshed,
    requestRefresh,
    pushToast,
    dismissToast,
    resetSessionContext,
  }
})
