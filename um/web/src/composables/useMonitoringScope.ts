import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { storeToRefs } from 'pinia'
import { useUiStore } from '@/stores/ui'
import type { TimeWindow } from '@/api/monitoring'

/**
 * Shared monitoring scope for every page:
 * - the selected event id (server enforces scope; this is only the query key);
 * - the effective time window. Live mode advances the window only on a refresh
 *   tick (never per render), so charts and queries stay stable between ticks;
 *   historical mode freezes the window at the moment the operator switched;
 * - the refresh cadence and a manual-refresh watch source.
 */
export function useMonitoringScope() {
  const ui = useUiStore()
  const { selectedEventId, timePreset, mode, refreshIntervalMs } = storeToRefs(ui)

  const anchor = ref(Math.floor(Date.now() / 1000))
  const frozenWindow = ref<TimeWindow | null>(null)
  let timer: number | null = null

  const isLive = computed(() => mode.value === 'live')

  const timeWindow = computed<TimeWindow>(() => {
    if (mode.value === 'historical' && frozenWindow.value) return frozenWindow.value
    const preset = ui.timePreset
    if (preset === 'custom' && ui.customFrom && ui.customTo) {
      return { from: ui.customFrom, to: ui.customTo }
    }
    const seconds = ui.windowSeconds
    return { from: anchor.value - seconds, to: anchor.value }
  })

  function tick(): void {
    anchor.value = Math.floor(Date.now() / 1000)
  }

  function schedule(): void {
    if (timer !== null) window.clearInterval(timer)
    timer = null
    if (mode.value !== 'live' || refreshIntervalMs.value <= 0) return
    timer = window.setInterval(tick, refreshIntervalMs.value)
  }

  watch(
    () => mode.value,
    (next) => {
      if (next === 'historical') {
        frozenWindow.value = { from: ui.window.from, to: ui.window.to }
      } else {
        frozenWindow.value = null
        tick()
      }
      schedule()
    },
  )
  watch(refreshIntervalMs, schedule)
  watch(
    () => ui.refreshNonce,
    () => {
      if (mode.value === 'live') tick()
    },
  )

  schedule()

  onBeforeUnmount(() => {
    if (timer !== null) window.clearInterval(timer)
    timer = null
  })

  /** Reactive sources a query should watch to re-run on scope/tick changes. */
  const watchSources = [
    () => selectedEventId.value,
    () => timeWindow.value.from,
    () => timeWindow.value.to,
    () => ui.refreshNonce,
  ]

  const autoRefreshMs = computed(() => (mode.value === 'live' ? 0 : 0))
  const windowLabel = computed(() => (timePreset.value === 'custom' ? '自定义' : timePreset.value))
  const from = computed(() => timeWindow.value.from)
  const to = computed(() => timeWindow.value.to)

  return {
    ui,
    selectedEventId,
    window: timeWindow,
    windowLabel,
    from,
    to,
    isLive,
    autoRefreshMs,
    watchSources,
  }
}
