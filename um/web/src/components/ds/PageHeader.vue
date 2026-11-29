<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    subtitle?: string
    dense?: boolean
  }>(),
  { subtitle: '', dense: false },
)
</script>

<template>
  <header class="page-header" :class="{ 'page-header--dense': dense }">
    <div class="page-header__title">
      <h1>{{ title }}</h1>
      <p v-if="subtitle">{{ subtitle }}</p>
      <slot name="meta" />
    </div>
    <div class="page-header__actions">
      <slot name="actions" />
    </div>
  </header>
</template>
