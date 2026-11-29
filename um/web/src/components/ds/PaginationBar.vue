<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    total: number
    limit: number
    offset: number
    unit?: string
  }>(),
  { unit: '条' },
)

const emit = defineEmits<{ 'update:offset': [value: number] }>()

const page = computed(() => Math.floor(props.offset / Math.max(props.limit, 1)))
const pages = computed(() => Math.max(1, Math.ceil(props.total / Math.max(props.limit, 1))))
const start = computed(() => (props.total === 0 ? 0 : props.offset + 1))
const end = computed(() => Math.min(props.offset + props.limit, props.total))

function go(next: number): void {
  const clamped = Math.max(0, Math.min(next, pages.value - 1))
  if (clamped !== page.value) emit('update:offset', clamped * props.limit)
}
</script>

<template>
  <div class="pagination">
    <span>
      第 {{ start }}–{{ end }} 项，共 {{ total }} {{ unit }} · 第 {{ page + 1 }} / {{ pages }} 页
    </span>
    <div class="pagination__controls">
      <button type="button" class="btn btn-sm" :disabled="page <= 0" @click="go(0)">首页</button>
      <button type="button" class="btn btn-sm" :disabled="page <= 0" @click="go(page - 1)">上一页</button>
      <button type="button" class="btn btn-sm" :disabled="page >= pages - 1" @click="go(page + 1)">下一页</button>
      <button type="button" class="btn btn-sm" :disabled="page >= pages - 1" @click="go(pages - 1)">末页</button>
    </div>
  </div>
</template>
