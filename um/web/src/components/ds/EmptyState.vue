<script setup lang="ts">
withDefaults(
  defineProps<{
    title?: string
    detail?: string
    icon?: string
  }>(),
  { title: '暂无数据', detail: '', icon: '∅' },
)
</script>

<template>
  <div class="empty-state">
    <span class="empty-state__icon" aria-hidden="true">{{ icon }}</span>
    <div class="empty-state__title">{{ title }}</div>
    <p v-if="detail" class="small muted">{{ detail }}</p>
    <slot />
  </div>
</template>

<style scoped>
.empty-state__icon {
  font-size: 22px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}
</style>
