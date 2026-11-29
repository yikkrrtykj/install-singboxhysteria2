<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { REFRESH_OPTIONS, useUiStore } from '@/stores/ui'
import { queryClient } from '@/api/query'
import { formatAge } from '@/utils/format'

const ui = useUiStore()
const now = ref(Date.now())
let timer: number | null = null

const lastUpdatedLabel = computed(() => {
  if (!ui.lastRefreshAt) return '尚未刷新'
  return `${formatAge((now.value - ui.lastRefreshAt) / 1000)}刷新`
})

const isAuto = computed(() => ui.refreshIntervalMs > 0)

onMounted(() => {
  timer = window.setInterval(() => {
    now.value = Date.now()
  }, 1000)
})

onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
})

function refreshNow(): void {
  // Manual refresh must bypass the client cache, otherwise a click within the
  // TTL window would be served from memory and issue no request.
  queryClient.invalidate('mon:')
  ui.requestRefresh()
}

function onInterval(event: Event): void {
  const value = Number((event.target as HTMLSelectElement).value)
  ui.setRefreshInterval(value)
}
</script>

<template>
  <div class="toolbar__group" title="监控数据刷新节奏">
    <button
      type="button"
      class="btn btn-sm"
      :disabled="ui.isRefreshing"
      title="立即重新读取当前范围的数据（会绕过前端缓存）"
      @click="refreshNow"
    >
      <span v-if="ui.isRefreshing" class="spinner" aria-hidden="true" />
      <span v-else aria-hidden="true">⟳</span>
      <span>刷新</span>
    </button>
    <select
      class="refresh-select"
      :value="ui.refreshIntervalMs"
      aria-label="自动刷新间隔"
      @change="onInterval"
    >
      <option v-for="option in REFRESH_OPTIONS" :key="option.value" :value="option.value">
        {{ option.label }}
      </option>
    </select>
    <span class="tiny muted" :title="isAuto ? '自动刷新已开启' : '自动刷新已关闭'">
      {{ lastUpdatedLabel }}
    </span>
  </div>
</template>

<style scoped>
.refresh-select {
  height: var(--control-height-sm);
  font-size: var(--text-xs);
  width: 132px;
  padding-right: var(--space-8);
}
</style>
