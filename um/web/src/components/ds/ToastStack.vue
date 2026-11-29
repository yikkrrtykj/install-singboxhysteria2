<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()
const { toasts } = storeToRefs(ui)
</script>

<template>
  <div class="toast-stack" aria-live="polite">
    <div v-for="toast in toasts" :key="toast.id" class="toast" :class="`toast--${toast.kind}`">
      <div class="grow">
        <div class="strong small">{{ toast.title }}</div>
        <div v-if="toast.detail" class="tiny muted">{{ toast.detail }}</div>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" aria-label="关闭通知" @click="ui.dismissToast(toast.id)">
        ✕
      </button>
    </div>
  </div>
</template>
