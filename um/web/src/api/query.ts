/**
 * Bounded request cache / de-duplication / cancellation for the UM-D console.
 *
 * Operational rules implemented here (not in components):
 * - one entry per query key, short TTL so a dashboard refresh does not
 *   re-request every panel;
 * - identical in-flight requests are de-duplicated;
 * - every request carries an AbortSignal; an event-scope change, logout or
 *   session expiry aborts ALL in-flight reads and clears the cache (no
 *   cross-event/cross-user stale data can be rendered after a switch);
 * - bounded concurrency (max 4 parallel reads) so a dashboard cannot flood the
 *   center with 30 concurrent queries.
 *
 * This cache is memory-only and never stores credentials or raw report bodies.
 */

export interface QueryOptions {
  /** Freshness window in ms. Default 15s; 0 disables caching. */
  ttlMs?: number
  /** Force a network read even if a fresh cache entry exists. */
  force?: boolean
}

interface CacheEntry<T> {
  data: T
  at: number
  generation: number
}

interface InFlight<T> {
  promise: Promise<T>
  controller: AbortController
}

type Listener = () => void

export class QueryClient {
  private cache = new Map<string, CacheEntry<unknown>>()
  private inflight = new Map<string, InFlight<unknown>>()
  private listeners = new Set<Listener>()
  private generation = 0
  private running = 0
  private queue: Array<() => void> = []
  readonly maxConcurrent: number
  readonly maxEntries: number

  constructor(options: { maxConcurrent?: number; maxEntries?: number } = {}) {
    this.maxConcurrent = options.maxConcurrent ?? 4
    this.maxEntries = options.maxEntries ?? 200
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  private emit(): void {
    for (const listener of this.listeners) listener()
  }

  private entryCount(): number {
    return this.cache.size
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
    return entry.data as T
  }

  private async acquire(): Promise<void> {
    if (this.running < this.maxConcurrent) {
      this.running += 1
      return
    }
    await new Promise<void>((resolve) => this.queue.push(resolve))
    this.running += 1
  }

  private release(): void {
    this.running = Math.max(0, this.running - 1)
    const next = this.queue.shift()
    if (next) next()
  }

  /**
   * Fetch with caching + de-duplication. `fn` receives the AbortSignal it must
   * pass to the HTTP layer. A rejected fetch is never cached; an aborted one is
   * silently rethrown as a DOMException-like AbortError.
   */
  async fetch<T>(
    key: string,
    fn: (signal: AbortSignal) => Promise<T>,
    options: QueryOptions = {},
  ): Promise<T> {
    const ttlMs = options.ttlMs ?? 15_000
    if (!options.force) {
      const cached = this.getFresh<T>(key, ttlMs)
      if (cached !== undefined) return cached
    }
    const existing = this.inflight.get(key)
    if (existing && !options.force) {
      return existing.promise as Promise<T>
    }
    const controller = new AbortController()
    const generation = this.generation
    const entry = { controller } as InFlight<T>
    const run = async (): Promise<T> => {
      await this.acquire()
      try {
        if (controller.signal.aborted) throw new DOMException('aborted', 'AbortError')
        const data = await fn(controller.signal)
        if (generation === this.generation && !controller.signal.aborted) {
          this.cache.set(key, { data, at: Date.now(), generation })
          this.trim()
          this.emit()
        }
        return data
      } finally {
        this.release()
        if (this.inflight.get(key) === entry) {
          this.inflight.delete(key)
        }
      }
    }
    entry.promise = run()
    this.inflight.set(key, entry)
    return entry.promise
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
   * Hard scope change: bump the generation, abort every in-flight request and
   * purge the cache. Must be called on event switch, role change, logout and
   * session expiry so no old-scope data survives.
   */
  resetScope(): void {
    this.generation += 1
    this.cache.clear()
    for (const entry of this.inflight.values()) {
      entry.controller.abort()
    }
    this.inflight.clear()
    this.emit()
  }

  cancelAll(): void {
    this.generation += 1
    for (const entry of this.inflight.values()) entry.controller.abort()
    this.inflight.clear()
    this.emit()
  }

  stats(): { entries: number; inflight: number } {
    return { entries: this.entryCount(), inflight: this.inflight.size }
  }
}

/** Single app-wide client. */
export const queryClient = new QueryClient()
