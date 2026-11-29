<script setup lang="ts">
import type { ApiError } from '@/api/http'

withDefaults(
  defineProps<{
    error: ApiError | null
    retryable?: boolean
  }>(),
  { retryable: true },
)

const emit = defineEmits<{ retry: [] }>()
</script>

<template>
  <div v-if="error" class="error-state" role="alert">
    <div class="error-state__title">{{ error.message }}</div>
    <div class="small">
      请求未成功（HTTP {{ error.status }} · {{ error.code }}）。本页面不会展示缓存或占位数据来替代失败结果。
    </div>
    <div v-if="retryable" class="inline-actions">
      <button type="button" class="btn btn-sm" @click="emit('retry')">重试</button>
    </div>
  </div>
</template>
