<script setup lang="ts">
import { computed } from 'vue'
import type { EventScope } from '@/api/types'

const props = defineProps<{
  events: EventScope[]
  modelValue: string
  loading?: boolean
}>()

const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const current = computed(() => props.events.find((event) => event.id === props.modelValue) ?? null)

function onChange(event: Event): void {
  emit('update:modelValue', (event.target as HTMLSelectElement).value)
}
</script>

<template>
  <div class="event-switcher">
    <span class="event-switcher__label">事件范围</span>
    <select
      :value="modelValue"
      class="event-switcher__select"
      :disabled="loading || events.length === 0"
      aria-label="选择事件范围"
      @change="onChange"
    >
      <option v-if="loading && events.length === 0" value="">加载事件目录…</option>
      <option v-else-if="events.length === 0" value="">未分配事件</option>
      <option v-for="event in events" :key="event.id" :value="event.id">
        {{ event.name }}
      </option>
    </select>
    <span v-if="current" class="badge badge--muted mono" :title="current.id">
      {{ current.id.slice(0, 8) }}
    </span>
  </div>
</template>

<style scoped>
.event-switcher {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  min-width: 0;
}

.event-switcher__label {
  color: var(--text-muted);
  font-size: var(--text-xs);
  white-space: nowrap;
}

.event-switcher__select {
  height: var(--control-height-sm);
  font-size: var(--text-xs);
  max-width: 240px;
  min-width: 140px;
}
</style>
