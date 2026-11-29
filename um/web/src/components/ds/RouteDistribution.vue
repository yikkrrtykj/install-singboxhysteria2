<script setup lang="ts">
import { computed } from 'vue'
import type { RouteCounts } from '@/api/monitoring'
import { ROUTE_TOKENS, formatNumber, routeTokenLabel } from '@/utils/format'

const props = withDefaults(
  defineProps<{
    counts: RouteCounts
    total?: number | null
    mode?: 'active' | 'selected'
  }>(),
  { total: null, mode: 'active' },
)

const colors: Record<string, string> = {
  a_reality: 'var(--chart-1)',
  a_hy2: 'var(--chart-5)',
  b_reality: 'var(--chart-4)',
  b_hy2: 'var(--chart-6)',
  direct: 'var(--chart-2)',
  unknown: 'var(--neutral)',
}

const rows = computed(() =>
  ROUTE_TOKENS.map((token) => ({
    token,
    label: routeTokenLabel(token),
    value: props.counts[token] ?? 0,
    color: colors[token],
  })),
)

const sum = computed(() => rows.value.reduce((acc, row) => acc + row.value, 0))
const denominator = computed(() => props.total ?? sum.value)

function widthFor(value: number): string {
  if (denominator.value <= 0) return '0%'
  return `${Math.max(0, Math.min(100, (value / denominator.value) * 100))}%`
}
</script>

<template>
  <div class="route-distribution" :aria-label="mode === 'active' ? '活动连接分布' : '选中路由分布'">
    <div class="route-distribution__bar" aria-hidden="true">
      <span
        v-for="row in rows"
        :key="row.token"
        class="route-distribution__seg"
        :style="{ width: widthFor(row.value), background: row.color }"
        :title="`${row.label}: ${row.value}`"
      />
    </div>
    <div v-for="row in rows" :key="row.token" class="route-distribution__row">
      <span class="route-distribution__label">
        <span class="legend-swatch" :style="{ background: row.color }" aria-hidden="true" />
        {{ row.label }}
      </span>
      <span class="route-distribution__bar-inline" aria-hidden="true">
        <span
          class="route-distribution__seg"
          :style="{ width: widthFor(row.value), background: row.color }"
        />
      </span>
      <span class="route-distribution__value">{{ formatNumber(row.value) }}</span>
    </div>
  </div>
</template>

<style scoped>
.legend-swatch {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 2px;
  margin-right: var(--space-2);
  vertical-align: middle;
}

.route-distribution__bar-inline {
  display: flex;
  height: 6px;
  border-radius: 2px;
  background: var(--bg-inset);
  overflow: hidden;
}

.route-distribution__row {
  grid-template-columns: 96px minmax(0, 1fr) 56px;
}
</style>
