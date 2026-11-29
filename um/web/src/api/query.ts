/**
 * Bounded request cache / de-duplication / cancellation for the UM-D console.
 *
 * Lifecycle rules implemented here (not in components):
 * - one entry per query key, short TTL so a dashboard refresh does not
 *   re-request every panel;
 * - identical in-flight requests are de-duplicated;
 * - every request is cancellable by the caller (component signal) and by a hard
 *   scope reset; a queued request that is cancelled never starts;
 * - a hard scope reset (`resetScope`) bumps the generation, aborts ALL in-flight
 *   reads, drains the queue, clears the cache and notifies mounted consumers so
 *   their page state is cleared too (cache purge alone is not enough);
 * - a response from an older generation can never be cached or returned as a
 *   successful value, even if the network layer ignored the abort;
 * - bounded concurrency and bounded queue; per-request timeout;
 * - `force` refresh aborts the previous same-key request so a late old result
 *   cannot overwrite the newer one.
 *
 * This cache is memory-only and never stores credentials or raw report bodies.
 */

export interface QueryOptions {
  /** Freshness window in ms. Default 15s; 0 disables caching. */
  ttlMs?: number
  /** Force a network read even if a fresh cache entry exists. */
  force?: boolean
  /** Caller (component/scope) cancellation signal. */
  signal?: AbortSignal
  /** Per-request timeout in ms (default 20s). */
  timeoutMs?: number
}

interface CacheEntry<T> {
  data: T
  at: number
  generation: number
}

interface InFlight<T> {
  promise: Promise<T>
  controller: AbortController
  key: string
}

interface QueueEntry {
  resolve: (acquired: boolean) => void
  signal: AbortSignal
  onAbort: () => void
}

type Listener = () => void
type ResetListener = () => void

function abortError(message = 'aborted'): DOMException {
  return new DOMException(message, 'AbortError')
}

export class QueryClient {
  private cache = new Map<string, CacheEntry<unknown>>()
  private inflight = new Map<string, InFlight<unknown>>()
  private listeners = new Set<Listener>()
  private resetListeners = new Set<ResetListener>()
  private generation = 0
  private running = 0
  private queue: QueueEntry[] = []
  readonly maxConcurrent: number
  readonly maxEntries: number
  readonly defaultTimeoutMs: number

  constructor(options: { maxConcurrent?: number; maxEntries?: number; timeoutMs?: number } = {}) {
    this.maxConcurrent = options.maxConcurrent ?? 4
    this.maxEntries = options.maxEntries ?? 200
    this.defaultTimeoutMs = options.timeoutMs ?? 20_000
  }

  /** Current authorization/cache generation; bound to every request. */
  currentGeneration(): number {
    return this.generation
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  /** Notified exactly when the scope is hard-reset (event/logout/expiry). */
  onReset(listener: ResetListener): () => void {
    this.resetListeners.add(listener)
    return () => this.resetListeners.delete(listener)
  }

  private emit(): void {
    for (const listener of this.listeners) listener()
  }

  private emitReset(): void {
    for (const listener of this.resetListeners) listener()
  }

  private trim(): void {
    if (this.cache.size <= this.maxEntries) return
    const entries = [...this.cache.entries()].sort((a, b) => a[1].at - b[1].at)
    const drop = entries.slice(0, this.cache.size - this.maxEntries)
    for (const [key] of drop) this.cache.delete(key)
  }

  peek<T>(key: string): T | undefined {
    const entry = this.cache.get(key)
    return entry ? (entry.data as T) : undefined
  }

  /** Returns a cached value when it is fresh enough for the given TTL. */
  getFresh<T>(key: string, ttlMs: number): T | undefined {
    const entry = this.cache.get(key)
    if (!entry) return undefined
    if (ttlMs <= 0) return undefined
    if (Date.now() - entry.at > ttlMs) return undefined
    if (entry.generation !== this.generation) return undefined
    return entry.data as T
  }

  private acquire(signal: AbortSignal): Promise<boolean> {
    if (signal.aborted) return Promise.resolve(false)
    if (this.running < this.maxConcurrent) {
      this.running += 1
      return Promise.resolve(true)
    }
    return new Promise<boolean>((resolve) => {
      const onAbort = (): void => {
        this.queue = this.queue.filter((entry) => entry.resolve !== resolve)
        resolve(false)
      }
      const entry: QueueEntry = { resolve, signal, onAbort }
      signal.addEventListener('abort', onAbort, { once: true })
      this.queue.push(entry)
    })
  }

  private release(): void {
    this.running = Math.max(0, this.running - 1)
    const next = this.queue.shift()
    if (!next) return
    next.signal.removeEventListener('abort', next.onAbort)
    if (next.signal.aborted) {
      next.resolve(false)
      this.release()
      return
    }
    next.resolve(true)
  }

  private abortInFlight(key?: string): void {
    for (const [entryKey, entry] of [...this.inflight.entries()]) {
      if (key !== undefined && entryKey !== key) continue
      entry.controller.abort()
      if (key !== undefined) this.inflight.delete(entryKey)
    }
  }

  /**
   * Fetch with caching + de-duplication + cancellation. `fn` receives the
   * AbortSignal it must pass to the HTTP layer. A rejected/timeout/aborted fetch
   * is never cached; an aborted fetch rethrows an AbortError.
   */
  async fetch<T>(
    key: string,
    fn: (signal: AbortSignal) => Promise<T>,
    options: QueryOptions = {},
  ): Promise<T> {
    const ttlMs = options.ttlMs ?? 15_000
    const generation = this.generation
    if (!options.force) {
      const cached = this.getFresh<T>(key, ttlMs)
      if (cached !== undefined) return cached
    }
    if (options.signal?.aborted) throw abortError()
    const existing = this.inflight.get(key)
    if (existing && !options.force) {
      return existing.promise as Promise<T>
    }
    if (existing && options.force) {
      // A forced refresh supersedes the old request: abort it so its late result
      // can never resolve the new caller.
      this.abortInFlight(key)
    }

    const controller = new AbortController()
    const cleanup: Array<() => void> = []
    if (options.signal) {
      const onExternalAbort = (): void => controller.abort()
      options.signal.addEventListener('abort', onExternalAbort, { once: true })
      cleanup.push(() => options.signal?.removeEventListener('abort', onExternalAbort))
    }
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs
    const timeout = window.setTimeout(() => {
      controller.abort(new DOMException('request timed out', 'TimeoutError'))
    }, timeoutMs)
    cleanup.push(() => window.clearTimeout(timeout))

    const run = async (): Promise<T> => {
      const acquired = await this.acquire(controller.signal)
      if (!acquired) throw abortError()
      try {
        if (controller.signal.aborted) throw abortError()
        const data = await fn(controller.signal)
        if (generation !== this.generation || controller.signal.aborted) {
          throw abortError()
        }
        this.cache.set(key, { data, at: Date.now(), generation })
        this.trim()
        this.emit()
        return data
      } finally {
        this.release()
      }
    }
    const entry: InFlight<T> = { promise: undefined as unknown as Promise<T>, controller, key }
    entry.promise = run()
    this.inflight.set(key, entry)
    try {
      return await entry.promise
    } finally {
      for (const dispose of cleanup) dispose()
      if (this.inflight.get(key) === entry) this.inflight.delete(key)
    }
  }

  invalidate(prefix?: string): void {
    if (prefix === undefined) {
      this.cache.clear()
    } else {
      for (const key of [...this.cache.keys()]) {
        if (key.startsWith(prefix)) this.cache.delete(key)
      }
    }
    this.emit()
  }

  /**
   * Hard scope change: bump the generation, cancel queued requests, abort every
   * in-flight request, purge the cache and notify mounted consumers to clear
   * their page state. Must be called on event switch, role change, logout and
   * session expiry so no old-scope data survives anywhere.
   */
  resetScope(): void {
    this.generation += 1
    this.cache.clear()
    const queued = this.queue
    this.queue = []
    for (const entry of queued) {
      entry.signal.removeEventListener('abort', entry.onAbort)
      entry.resolve(false)
    }
    this.abortInFlight()
    this.inflight.clear()
    this.emitReset()
    this.emit()
  }

  cancelAll(): void {
    this.generation += 1
    this.abortInFlight()
    this.inflight.clear()
    this.emitReset()
    this.emit()
  }

  stats(): { entries: number; inflight: number; queued: number; generation: number } {
    return {
      entries: this.cache.size,
      inflight: this.inflight.size,
      queued: this.queue.length,
      generation: this.generation,
    }
  }
}

/** Single app-wide client. */
export const queryClient = new QueryClient()
