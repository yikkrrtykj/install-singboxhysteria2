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
  /** Per-request timeout (default 20s). */
  timeoutMs?: number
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
 * Reactive, abortable, scope-isolated read for one monitoring query.
 *
 * Scope isolation is enforced at three levels:
 * 1. the component signal aborts its HTTP request on unmount/re-run;
 * 2. `queryClient.resetScope()` (event switch, logout, session expiry, role
 *    change) aborts everything, clears the shared cache AND clears this hook's
 *    reactive page state through `onReset`;
 * 3. every result carries the request sequence, the key and the client
 *    generation captured at start; a late/aborted/stale result can never write
 *    into the page, even if the network ignored the abort.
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

  const clearPageState = (): void => {
    sequence += 1
    stop()
    data.value = null
    error.value = null
    loading.value = false
    firstLoaded.value = false
    lastUpdatedAt.value = 0
    // No automatic re-fetch here: a hard reset also happens on logout/session
    // expiry, where issuing protected requests would race the sign-out and hit
    // 401s. Event/window changes are driven by the reactive watch sources, which
    // re-run after the new scope is applied; requests remain generation-bound.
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
    const generation = queryClient.currentGeneration()
    loading.value = true
    error.value = null
    try {
      const result = await queryClient.fetch(currentKey, fetcher, {
        ttlMs: options.ttlMs ?? 15_000,
        force,
        signal: controller.signal,
        timeoutMs: options.timeoutMs,
      })
      if (disposed || current !== sequence) return
      if (queryClient.currentGeneration() !== generation) return
      if (key() !== currentKey) return
      data.value = result
      firstLoaded.value = true
      lastUpdatedAt.value = Date.now()
    } catch (err) {
      if (disposed || current !== sequence) return
      if (queryClient.currentGeneration() !== generation) return
      const name = err instanceof DOMException ? err.name : ''
      if (name === 'AbortError') return
      if (name === 'TimeoutError') {
        error.value = toApiError(new Error('请求超时，请重试'), '请求超时')
        return
      }
      error.value = toApiError(err, '加载监控数据失败')
    } finally {
      if (!disposed && current === sequence) loading.value = false
    }
  }

  // The query key is always a watch source: same-component key changes (route
  // param changes on a reused RouterView, mode/historical toggles) must reload,
  // even when callers also pass extra reactive sources.
  const sources = [() => key(), ...(options.watchSources ?? [])]
  watch(sources, () => void run(false), { flush: 'post' })

  if (options.immediate !== false) {
    void run(false)
  }
  schedule()

  const unsubscribeReset = queryClient.onReset(clearPageState)

  onScopeDispose(() => {
    disposed = true
    unsubscribeReset()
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
