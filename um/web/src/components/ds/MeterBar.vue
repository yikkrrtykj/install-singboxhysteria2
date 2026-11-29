<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    value: number | null | undefined
    max: number | null | undefined
    tone?: 'accent' | 'ok' | 'warn' | 'critical' | 'neutral'
    label?: string
    showText?: boolean
  }>(),
  { tone: 'accent', label: '', showText: true },
)

const percent = computed(() => {
  if (props.value === null || props.value === undefined || !props.max || props.max <= 0) return null
  return Math.max(0, Math.min(100, (props.value / props.max) * 100))
})

const toneClass = computed(() => {
  if (props.tone === 'neutral') return 'meter__fill--neutral'
  if (props.tone === 'accent') return ''
  return `meter__fill--${props.tone}`
})
</script>

<template>
  <div class="meter-wrap" :title="label || ''">
    <div class="meter">
      <div
        class="meter__fill"
        :class="toneClass"
        :style="{ width: percent === null ? '0%' : `${percent}%` }"
        role="progressbar"
        :aria-valuenow="percent ?? 0"
        aria-valuemin="0"
        aria-valuemax="100"
        :aria-label="label || '占用比例'"
      />
    </div>
    <span v-if="showText" class="tiny muted">{{ percent === null ? '—' : `${percent.toFixed(0)}%` }}</span>
  </div>
</template>

<style scoped>
.meter-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  min-width: 120px;
}

.meter {
  flex: 1 1 auto;
}
</style>
