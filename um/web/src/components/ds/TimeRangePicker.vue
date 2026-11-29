<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { TIME_PRESETS, useUiStore, type TimePreset } from '@/stores/ui'
import { formatEpoch } from '@/utils/format'

const ui = useUiStore()
const showCustom = ref(ui.timePreset === 'custom')
const customFrom = ref(toDateInput(ui.window.from))
const customTo = ref(toDateInput(ui.window.to))

function toDateInput(epoch: number): string {
  const date = new Date(epoch * 1000)
  const pad = (value: number): string => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function fromDateInput(value: string): number | null {
  const parsed = Date.parse(value)
  if (Number.isNaN(parsed)) return null
  return Math.floor(parsed / 1000)
}

const windowLabel = computed(() => {
  const { from, to } = ui.window
  return `${formatEpoch(from, { utc: ui.utc })} → ${formatEpoch(to, { utc: ui.utc })}`
})

watch(
  () => ui.timePreset,
  (preset) => {
    showCustom.value = preset === 'custom'
    if (preset !== 'custom') {
      customFrom.value = toDateInput(ui.window.from)
      customTo.value = toDateInput(ui.window.to)
    }
  },
)

function selectPreset(preset: TimePreset): void {
  ui.setTimePreset(preset)
}

function applyCustom(): void {
  const from = fromDateInput(customFrom.value)
  const to = fromDateInput(customTo.value)
  if (from === null || to === null || to <= from) {
    ui.pushToast('warn', '自定义时间范围无效', '结束时间必须晚于开始时间')
    return
  }
  if (to - from > 30 * 24 * 3600) {
    ui.pushToast('warn', '自定义范围超出上限', '监控查询范围最大为 30 天')
    return
  }
  ui.setCustomWindow(from, to)
}
</script>

<template>
  <div class="time-range">
    <div class="time-range__presets" role="group" aria-label="全局时间范围">
      <button
        v-for="preset in TIME_PRESETS.filter((item) => item.value !== 'custom')"
        :key="preset.value"
        type="button"
        class="chip"
        :class="{ 'chip--active': ui.timePreset === preset.value }"
        @click="selectPreset(preset.value)"
      >
        {{ preset.label }}
      </button>
      <button
        type="button"
        class="chip"
        :class="{ 'chip--active': ui.timePreset === 'custom' }"
        @click="showCustom = !showCustom; selectPreset('custom')"
      >
        自定义
      </button>
    </div>

    <div v-if="showCustom" class="time-range__custom">
      <label class="field">
        <span class="field__label">开始</span>
        <input v-model="customFrom" type="datetime-local" aria-label="开始时间" />
      </label>
      <label class="field">
        <span class="field__label">结束</span>
        <input v-model="customTo" type="datetime-local" aria-label="结束时间" />
      </label>
      <button type="button" class="btn btn-sm" @click="applyCustom">应用</button>
    </div>

    <div class="time-range__meta">
      <span class="tiny muted mono" :title="windowLabel">{{ windowLabel }}</span>
      <button
        type="button"
        class="btn btn-ghost btn-sm"
        :title="'切换时间显示：' + ui.utcLabel"
        @click="ui.toggleUtc()"
      >
        {{ ui.utc ? 'UTC' : '本地' }}
      </button>
      <button
        type="button"
        class="btn btn-ghost btn-sm"
        :class="{ 'is-on': ui.mode === 'historical' }"
        :title="ui.mode === 'live' ? '切换到历史模式（停止自动刷新）' : '切换到实时模式'"
        @click="ui.setMode(ui.mode === 'live' ? 'historical' : 'live')"
      >
        {{ ui.mode === 'live' ? '● 实时' : '◷ 历史' }}
      </button>
    </div>
  </div>
</template>

<style scoped>
.time-range {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  flex-wrap: wrap;
  min-width: 0;
}

.time-range__presets {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  flex-wrap: wrap;
}

.time-range__custom {
  display: flex;
  align-items: flex-end;
  gap: var(--space-3);
  flex-wrap: wrap;
}

.time-range__custom input[type='datetime-local'] {
  height: var(--control-height-sm);
  font-size: var(--text-xs);
  font-family: var(--font-mono);
}

.time-range__meta {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  min-width: 0;
}

.time-range__meta .mono {
  max-width: 320px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.chip {
  cursor: pointer;
  background: var(--bg-inset);
}

.btn.is-on {
  color: var(--accent);
  border-color: var(--accent);
}
</style>
