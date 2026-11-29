import { onScopeDispose, ref, shallowRef, watch, type Ref } from 'vue'
import { queryClient } from '@/api/query'
import { toApiError, type ApiError } from '@/api/http'

export interface UseQueryOptions {
  /** Cache freshness window; 0 disables reuse. */
  ttlMs?: number
  /** Poll interval; 0 = manual. */
  refreshMs?: number
  /** Run immediately (default true). */
  immediate?: boolean
  /** Reactive sources that trigger a refetch when they change. */
  watchSources?: Array<() => unknown>
}

export interface UseQueryResult<T> {
  data: Ref<T | null>
  error: Ref<ApiError | null>
  loading: Ref<boolean>
  firstLoaded: Ref<boolean>
  lastUpdatedAt: Ref<number>
  refetch: (force?: boolean) => Promise<void>
}

/**
 * Reactive, abortable, cached read for one monitoring query.
 *
 * The query key must encode event scope + window + filters so a scope change is
 * a cache miss; `queryClient.resetScope()` additionally aborts everything on
 * event switch/logout. Errors are normalized for the shared error UI.
 */
export function useQuery<T>(
  key: () => string,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: UseQueryOptions = {},
): UseQueryResult<T> {
  const data = shallowRef<T | null>(null)
  const error = ref<ApiError | null>(null)
  const loading = ref(false)
  const firstLoaded = ref(false)
  const lastUpdatedAt = ref(0)

  let controller: AbortController | null = null
  let sequence = 0
  let disposed = false
  let timer: number | null = null

  const stop = (): void => {
    controller?.abort()
    controller = null
  }

  const schedule = (): void => {
    if (timer !== null) window.clearInterval(timer)
    timer = null
    const interval = options.refreshMs ?? 0
    if (interval > 0) {
      timer = window.setInterval(() => {
        void run(true)
      }, interval)
    }
  }

  async function run(force = false): Promise<void> {
    if (disposed) return
    const currentKey = key()
    if (!currentKey) return
    stop()
    controller = new AbortController()
    const current = ++sequence
    loading.value = true
    error.value = null
    try {
      const result = await queryClient.fetch(currentKey, fetcher, { ttlMs: options.ttlMs ?? 15_000, force })
      if (disposed || current !== sequence) return
      data.value = result
      firstLoaded.value = true
      lastUpdatedAt.value = Date.now()
    } catch (err) {
      if (disposed || current !== sequence) return
      if (err instanceof DOMException && err.name === 'AbortError') return
      error.value = toApiError(err, '加载监控数据失败')
    } finally {
      if (!disposed && current === sequence) loading.value = false
    }
  }

  const sources = options.watchSources ?? []
  if (sources.length > 0) {
    watch(sources, () => void run(false), { flush: 'post' })
  } else {
    watch(() => key(), () => void run(false), { flush: 'post' })
  }

  if (options.immediate !== false) {
    void run(false)
  }
  schedule()

  onScopeDispose(() => {
    disposed = true
    stop()
    if (timer !== null) window.clearInterval(timer)
  })

  return {
    data,
    error,
    loading,
    firstLoaded,
    lastUpdatedAt,
    refetch: async (force = true) => {
      await run(force)
    },
  }
}
