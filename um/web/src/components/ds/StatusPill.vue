<script setup lang="ts">
import { computed } from 'vue'
import {
  availabilityDescriptor,
  freshnessDescriptor,
  protocolStateDescriptor,
  serviceStateDescriptor,
  severityDescriptor,
  statusDescriptor,
  type StatusDescriptor,
} from '@/utils/format'

type StatusKind = 'derived' | 'availability' | 'freshness' | 'severity' | 'service' | 'protocol'

const props = withDefaults(
  defineProps<{
    status: string | null | undefined
    kind?: StatusKind
    label?: string
    title?: string
  }>(),
  { kind: 'derived', label: '', title: '' },
)

const descriptor = computed<StatusDescriptor>(() => {
  switch (props.kind) {
    case 'availability':
      return availabilityDescriptor(props.status)
    case 'freshness':
      return freshnessDescriptor(props.status)
    case 'severity':
      return severityDescriptor(props.status)
    case 'service':
      return serviceStateDescriptor(props.status)
    case 'protocol':
      return protocolStateDescriptor(props.status)
    default:
      return statusDescriptor(props.status)
  }
})

const displayLabel = computed(() => props.label || descriptor.value.label)
const titleText = computed(() => props.title || displayLabel.value)
</script>

<template>
  <span
    class="status-pill"
    :class="`status-pill--${descriptor.tone}`"
    :title="titleText"
    :aria-label="displayLabel"
  >
    <span class="status-pill__glyph" aria-hidden="true">{{ descriptor.glyph }}</span>
    <span>{{ displayLabel }}</span>
  </span>
</template>
