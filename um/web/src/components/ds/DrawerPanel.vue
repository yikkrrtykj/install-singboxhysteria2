<script setup lang="ts">
defineProps<{ open: boolean; title: string }>()
const emit = defineEmits<{ close: [] }>()
</script>

<template>
  <div v-if="open" class="overlay" @click.self="emit('close')">
    <aside class="drawer" role="dialog" aria-modal="true" :aria-label="title">
      <div class="drawer__header">
        <div class="dialog__title">{{ title }}</div>
        <button type="button" class="btn btn-ghost btn-sm" aria-label="关闭" @click="emit('close')">✕</button>
      </div>
      <div class="drawer__body">
        <slot />
      </div>
    </aside>
  </div>
</template>
