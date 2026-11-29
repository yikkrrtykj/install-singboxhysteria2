<script setup lang="ts">
/**
 * Linked uPlot time-series chart (the only chart library in the console).
 *
 * - All charts using the same `syncKey` share the x cursor and x zoom natively
 *   (uPlot cursor sync), so hovering or drag-selecting one chart moves the
 *   crosshair/range of every linked chart on screen.
 * - `null` values are rendered as line breaks (uPlot default), which is how the
 *   backend expresses "no sample / counter reset" — the chart never
 *   interpolates a fabricated value across a gap.
 * - Event markers are drawn as dashed vertical lines; they are annotations, not
 *   causal claims.
 * - Reset-zoom restores the requested window on every linked chart.
 */
import uPlot from 'uplot'
import 'uplot/dist/uPlot.min.css'
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'

export interface ChartSeries {
  key: string
  label: string
  color: string
  /** Draw as a sparse/derived series (dashed). */
  dashed?: boolean
  /** Hide from the default tooltip/readout (e.g. secondary axis data). */
  muted?: boolean
}

export interface ChartMarker {
  at: number
  label: string
  severity?: string
}

const props = withDefaults(
  defineProps<{
    series: ChartSeries[]
    /** Point rows; `at` is epoch seconds, every series key maps to number|null. */
    points: Array<Record<string, unknown>>
    from: number
    to: number
    height?: number
    yFormat?: (value: number) => string
    markers?: ChartMarker[]
    syncKey?: string
    emptyText?: string
    linked?: boolean
  }>(),
  {
    height: 150,
    yFormat: (value: number) => String(value),
    markers: () => [],
    syncKey: 'um-d-monitoring',
    emptyText: '所选范围内没有采样点',
    linked: true,
  },
)

const container = ref<HTMLDivElement | null>(null)
const chart = shallowRef<uPlot | null>(null)
const width = ref(640)
const zoomed = ref(false)
const hoverLabel = ref<string>('')
let resizeObserver: ResizeObserver | null = null
let applyingScale = false

const markerColor: Record<string, string> = {
  warning: 'var(--warn)',
  critical: 'var(--critical)',
  info: 'var(--info)',
}

function hexColor(value: string): string {
  if (value.startsWith('var(')) {
    const name = value.slice(4, -1).trim()
    const resolved = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
    return resolved || '#58a6ff'
  }
  return value
}

const chartColors = computed(() =>
  props.series.map((serie) => ({ ...serie, color: hexColor(serie.color) })),
)

function buildData(): uPlot.AlignedData {
  const times = props.points.map((point) => Number(point.at))
  const columns = props.series.map((serie) =>
    props.points.map((point) => {
      const value = point[serie.key]
      return typeof value === 'number' && Number.isFinite(value) ? value : null
    }),
  )
  return [times, ...columns] as uPlot.AlignedData
}

function timeValues(_u: uPlot, splits: number[]): string[] {
  return splits.map((value) => {
    const date = new Date(value * 1000)
    const pad = (n: number): string => String(n).padStart(2, '0')
    return `${pad(date.getHours())}:${pad(date.getMinutes())}`
  })
}

function yValues(_u: uPlot, splits: number[]): string[] {
  return splits.map((value) => props.yFormat(value))
}

function drawMarkers(u: uPlot): void {
  const { ctx, bbox } = u
  ctx.save()
  for (const marker of props.markers) {
    if (marker.at < u.scales.x.min! || marker.at > u.scales.x.max!) continue
    const x = Math.round(u.valToPos(marker.at, 'x', true))
    ctx.strokeStyle = hexColor(markerColor[marker.severity ?? 'info'] ?? markerColor.info)
    ctx.lineWidth = 1
    ctx.setLineDash([3, 3])
    ctx.beginPath()
    ctx.moveTo(x, bbox.top)
    ctx.lineTo(x, bbox.top + bbox.height)
    ctx.stroke()
  }
  ctx.restore()
}

function readHover(u: uPlot): void {
  const idx = u.cursor.idx
  if (idx === null || idx === undefined) {
    hoverLabel.value = ''
    return
  }
  const at = u.data[0][idx]
  if (at === undefined || at === null) {
    hoverLabel.value = ''
    return
  }
  const date = new Date(Number(at) * 1000)
  const pad = (n: number): string => String(n).padStart(2, '0')
  const stamp = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  const parts = props.series
    .filter((serie) => !serie.muted)
    .map((serie, index) => {
      const value = u.data[index + 1]?.[idx]
      return `${serie.label} ${typeof value === 'number' ? props.yFormat(value) : '—'}`
    })
  hoverLabel.value = `${stamp} · ${parts.join(' · ')}`
}

function buildOptions(): uPlot.Options {
  const series: uPlot.Series[] = [{ label: '时间' }]
  chartColors.value.forEach((serie) => {
    series.push({
      label: serie.label,
      stroke: serie.color,
      width: 1.5,
      dash: serie.dashed ? [4, 3] : undefined,
      spanGaps: false,
      points: { show: false },
    })
  })
  return {
    width: width.value,
    height: props.height,
    padding: [6, 8, 0, 0],
    legend: { show: false },
    cursor: {
      drag: { setScale: true, x: true, y: false, dist: 6 },
      sync: props.linked ? { key: props.syncKey, setSeries: false, scales: ['x', null] } : undefined,
    },
    scales: {
      x: { time: true, range: () => [props.from, props.to] },
      y: { auto: true },
    },
    axes: [
      {
        stroke: hexColor('var(--text-muted)'),
        grid: { stroke: hexColor('var(--chart-grid)'), width: 1 },
        ticks: { stroke: hexColor('var(--chart-grid)') },
        font: '10.5px var(--font-mono)',
        size: 26,
        values: timeValues,
      },
      {
        stroke: hexColor('var(--text-muted)'),
        grid: { stroke: hexColor('var(--chart-grid)'), width: 1 },
        ticks: { stroke: hexColor('var(--chart-grid)') },
        font: '10.5px var(--font-mono)',
        size: 58,
        values: yValues,
      },
    ],
    series,
    hooks: {
      setCursor: [readHover],
      draw: [drawMarkers],
      setScale: [
        (u) => {
          if (applyingScale) return
          const min = u.scales.x.min
          const max = u.scales.x.max
          zoomed.value = min !== undefined && max !== undefined && (min > props.from + 1 || max < props.to - 1)
        },
      ],
    },
  }
}

function createChart(): void {
  if (!container.value) return
  destroyChart()
  width.value = Math.max(240, container.value.clientWidth || 640)
  chart.value = new uPlot(buildOptions(), buildData(), container.value)
}

function destroyChart(): void {
  if (chart.value) {
    chart.value.destroy()
    chart.value = null
  }
}

function updateData(): void {
  const instance = chart.value
  if (!instance) return
  const data = buildData()
  applyingScale = true
  instance.setData(data)
  instance.setScale('x', { min: props.from, max: props.to })
  applyingScale = false
  zoomed.value = false
  hoverLabel.value = ''
}

function resetZoom(): void {
  const instance = chart.value
  if (!instance) return
  applyingScale = true
  instance.setScale('x', { min: props.from, max: props.to })
  applyingScale = false
  zoomed.value = false
}

onMounted(() => {
  createChart()
  if (container.value && typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(() => {
      const instance = chart.value
      if (!instance || !container.value) return
      const next = Math.max(240, container.value.clientWidth || 640)
      if (Math.abs(next - width.value) < 2) return
      width.value = next
      applyingScale = true
      instance.setSize({ width: next, height: props.height })
      applyingScale = false
    })
    resizeObserver.observe(container.value)
  }
})

onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  resizeObserver = null
  destroyChart()
})

watch(
  () => props.points,
  () => updateData(),
  { deep: false },
)
watch(
  () => [props.from, props.to, props.height],
  () => updateData(),
)
watch(
  () => props.series,
  () => {
    createChart()
  },
  { deep: true },
)
</script>

<template>
  <figure class="time-series">
    <div class="time-series__head">
      <div class="chart-legend">
        <span v-for="serie in chartColors" :key="serie.key" class="chart-legend__item">
          <span class="chart-legend__swatch" :style="{ background: serie.color }" aria-hidden="true" />
          {{ serie.label }}
        </span>
        <span v-if="markers.length" class="chart-legend__item" title="时间线上的事件标记">
          <span class="chart-legend__swatch marker-swatch" aria-hidden="true" />
          事件标记
        </span>
      </div>
      <div class="time-series__actions">
        <span class="tiny muted mono truncate" :title="hoverLabel">{{ hoverLabel }}</span>
        <button v-if="zoomed" type="button" class="btn btn-ghost btn-sm" @click="resetZoom">重置缩放</button>
      </div>
    </div>
    <div v-if="points.length === 0" class="chart-empty">{{ emptyText }}</div>
    <div v-show="points.length > 0" ref="container" class="time-series__canvas" />
    <figcaption class="tiny faint">
      拖动选择范围可缩放所有关联图表；横轴为监控时钟，空值表示为缺失采样或计数器重置，不会插值。
    </figcaption>
  </figure>
</template>

<style scoped>
.time-series {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  margin: 0;
  min-width: 0;
}

.time-series__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3);
  flex-wrap: wrap;
}

.time-series__actions {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  min-width: 0;
}

.time-series__actions .mono {
  max-width: 360px;
}

.time-series__canvas {
  width: 100%;
  min-width: 240px;
}

.marker-swatch {
  height: 0;
  border-top: 2px dashed var(--warn);
  background: none;
}

figcaption {
  line-height: 1.4;
}
</style>
