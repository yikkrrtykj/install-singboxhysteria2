<script setup lang="ts">
withDefaults(
  defineProps<{
    label: string
    value: string | number
    hint?: string
    tone?: 'neutral' | 'ok' | 'warn' | 'critical'
    title?: string
  }>(),
  { hint: '', tone: 'neutral', title: '' },
)
</script>

<template>
  <div class="kpi" :class="`kpi--${tone}`" :title="title || label">
    <div class="kpi__label">{{ label }}</div>
    <div class="kpi__value">{{ value }}</div>
    <div v-if="hint" class="kpi__hint">{{ hint }}</div>
  </div>
</template>
