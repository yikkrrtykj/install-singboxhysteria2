import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface ZoomRange {
  from: number
  to: number
}

/**
 * Link state shared by every time-series chart on screen:
 * - a single hovered timestamp drives a synchronized crosshair;
 * - a single zoom range drives synchronized x-axis zoom (drag-select on any
 *   linked chart zooms all of them; "reset" clears it).
 *
 * Times are Unix seconds in the monitoring clock, never local wall-clock.
 */
export const useChartLinkStore = defineStore('um-d-chart-link', () => {
  const hoverAt = ref<number | null>(null)
  const zoom = ref<ZoomRange | null>(null)

  function setHover(at: number | null): void {
    hoverAt.value = at
  }

  function clearHover(): void {
    hoverAt.value = null
  }

  function setZoom(range: ZoomRange | null): void {
    if (!range || range.to <= range.from) {
      zoom.value = null
      return
    }
    zoom.value = { from: range.from, to: range.to }
  }

  function resetZoom(): void {
    zoom.value = null
  }

  return { hoverAt, zoom, setHover, clearHover, setZoom, resetZoom }
})
