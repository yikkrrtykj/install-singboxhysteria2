<script setup lang="ts">
withDefaults(
  defineProps<{
    open: boolean
    title: string
    wide?: boolean
    closeOnOverlay?: boolean
  }>(),
  { wide: false, closeOnOverlay: true },
)

const emit = defineEmits<{ close: [] }>()
</script>

<template>
  <div v-if="open" class="overlay" @click.self="closeOnOverlay && emit('close')">
    <div class="dialog" :class="{ 'dialog--wide': wide }" role="dialog" aria-modal="true" :aria-label="title">
      <div class="dialog__header">
        <div class="dialog__title">{{ title }}</div>
        <button type="button" class="btn btn-ghost btn-sm" aria-label="关闭" @click="emit('close')">✕</button>
      </div>
      <div class="dialog__body">
        <slot />
      </div>
      <div v-if="$slots.footer" class="dialog__footer">
        <slot name="footer" />
      </div>
    </div>
  </div>
</template>
