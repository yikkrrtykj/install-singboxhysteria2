<script setup lang="ts">
import { computed, ref } from 'vue'

export interface TableColumn {
  key: string
  label: string
  numeric?: boolean
  width?: string
  sortable?: boolean
  align?: 'left' | 'right' | 'center'
}

export interface TableRow {
  /** Stable key for rendering; falls back to the index. */
  id?: string
  [key: string]: unknown
}

const props = withDefaults(
  defineProps<{
    columns: TableColumn[]
    rows: TableRow[]
    rowKey?: string
    clickable?: boolean
    selectedId?: string | null
    rowHeight?: number
    emptyText?: string
    /** Rows above this count are windowed (virtualized) while scrolling. */
    virtualizeAfter?: number
    maxHeight?: string
    dense?: boolean
  }>(),
  {
    rowKey: 'id',
    clickable: false,
    selectedId: null,
    rowHeight: 28,
    emptyText: '暂无数据',
    virtualizeAfter: 200,
    maxHeight: 'calc(100vh - 280px)',
    dense: false,
  },
)

const emit = defineEmits<{
  'row-click': [row: TableRow]
  'sort-change': [key: string, direction: 'asc' | 'desc' | null]
}>()

const scroller = ref<HTMLElement | null>(null)
const scrollTop = ref(0)
const viewportHeight = ref(600)
const sortKey = ref<string>('')
const sortDirection = ref<'asc' | 'desc' | null>(null)

const useVirtual = computed(() => props.rows.length > props.virtualizeAfter)
const overscan = 8
const visibleCount = computed(() => Math.ceil(viewportHeight.value / props.rowHeight) + overscan * 2)
const startIndex = computed(() =>
  useVirtual.value ? Math.max(0, Math.floor(scrollTop.value / props.rowHeight) - overscan) : 0,
)
const endIndex = computed(() =>
  useVirtual.value ? Math.min(props.rows.length, startIndex.value + visibleCount.value) : props.rows.length,
)
const visibleRows = computed(() => sortedRows.value.slice(startIndex.value, endIndex.value))
const paddingTop = computed(() => (useVirtual.value ? startIndex.value * props.rowHeight : 0))
const paddingBottom = computed(() =>
  useVirtual.value ? Math.max(0, (sortedRows.value.length - endIndex.value) * props.rowHeight) : 0,
)

const sortedRows = computed<TableRow[]>(() => {
  if (!sortKey.value || !sortDirection.value) return props.rows
  const key = sortKey.value
  const direction = sortDirection.value === 'asc' ? 1 : -1
  return [...props.rows].sort((left, right) => {
    const a = left[key]
    const b = right[key]
    if (a === b) return 0
    if (a === null || a === undefined) return 1
    if (b === null || b === undefined) return -1
    if (typeof a === 'number' && typeof b === 'number') return (a - b) * direction
    return String(a).localeCompare(String(b), 'zh-CN') * direction
  })
})

function onScroll(): void {
  const element = scroller.value
  if (!element) return
  scrollTop.value = element.scrollTop
  viewportHeight.value = element.clientHeight || 600
}

function toggleSort(column: TableColumn): void {
  if (!column.sortable) return
  if (sortKey.value !== column.key) {
    sortKey.value = column.key
    sortDirection.value = 'asc'
  } else if (sortDirection.value === 'asc') {
    sortDirection.value = 'desc'
  } else if (sortDirection.value === 'desc') {
    sortKey.value = ''
    sortDirection.value = null
  } else {
    sortDirection.value = 'asc'
  }
  emit('sort-change', sortKey.value, sortDirection.value)
}

function rowIdentifier(row: TableRow, index: number): string {
  const value = row[props.rowKey]
  if (typeof value === 'string' && value) return value
  if (typeof value === 'number') return String(value)
  return `row-${startIndex.value + index}`
}

function onRowClick(row: TableRow): void {
  if (props.clickable) emit('row-click', row)
}

function columnValue(row: TableRow, column: TableColumn): unknown {
  return row[column.key]
}
</script>

<template>
  <div ref="scroller" class="data-table-scroll" :style="{ maxHeight }" @scroll="onScroll">
    <table class="data-table" :class="{ 'data-table--dense': dense }">
      <thead>
        <tr>
          <th
            v-for="column in columns"
            :key="column.key"
            :style="{ width: column.width }"
            :class="{ 'is-numeric': column.numeric || column.align === 'right' }"
          >
            <button
              v-if="column.sortable"
              type="button"
              class="th-sort"
              :aria-sort="sortKey === column.key ? (sortDirection === 'asc' ? 'ascending' : 'descending') : 'none'"
              @click="toggleSort(column)"
            >
              {{ column.label }}
              <span aria-hidden="true">{{ sortKey === column.key ? (sortDirection === 'asc' ? '▲' : '▼') : '↕' }}</span>
            </button>
            <template v-else>{{ column.label }}</template>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="paddingTop > 0" aria-hidden="true">
          <td :colspan="columns.length" :style="{ height: `${paddingTop}px`, padding: 0, border: 'none' }" />
        </tr>
        <tr
          v-for="(row, index) in visibleRows"
          :key="rowIdentifier(row, index)"
          :class="{
            'is-clickable': clickable,
            'is-selected': selectedId !== null && rowIdentifier(row, index) === selectedId,
          }"
          @click="onRowClick(row)"
        >
          <td
            v-for="column in columns"
            :key="column.key"
            :class="{
              'is-numeric': column.numeric || column.align === 'right',
              'cell-wrap': false,
            }"
          >
            <slot name="cell" :row="row" :column="column" :value="columnValue(row, column)">
              {{ columnValue(row, column) ?? '—' }}
            </slot>
          </td>
        </tr>
        <tr v-if="paddingBottom > 0" aria-hidden="true">
          <td :colspan="columns.length" :style="{ height: `${paddingBottom}px`, padding: 0, border: 'none' }" />
        </tr>
        <tr v-if="sortedRows.length === 0">
          <td :colspan="columns.length">
            <slot name="empty">
              <div class="empty-state small">{{ emptyText }}</div>
            </slot>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.data-table-scroll {
  width: 100%;
  overflow: auto;
  position: relative;
}

.data-table--dense td {
  height: 24px;
}

thead {
  z-index: 3;
}
</style>
