import { afterEach, describe, expect, it, vi } from 'vitest'
import { effectScope, nextTick, ref } from 'vue'
import { QueryClient } from '@/api/query'

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void; reject: (reason: unknown) => void } {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0))

afterEach(() => {
  vi.restoreAllMocks()
})

describe('query client lifecycle', () => {
  it('de-duplicates identical in-flight requests', async () => {
    const client = new QueryClient()
    const pending = deferred<string>()
    let calls = 0
    const fetcher = (): Promise<string> => {
      calls += 1
      return pending.promise
    }
    const first = client.fetch('k', fetcher, { ttlMs: 1000 })
    const second = client.fetch('k', fetcher, { ttlMs: 1000 })
    await Promise.resolve()
    expect(calls).toBe(1)
    pending.resolve('value')
    await expect(first).resolves.toBe('value')
    await expect(second).resolves.toBe('value')
  })

  it('serves a fresh cache entry without a network call, but not a stale one', async () => {
    const client = new QueryClient()
    let calls = 0
    const fetcher = async (): Promise<number> => {
      calls += 1
      return calls
    }
    await client.fetch('k', fetcher, { ttlMs: 10_000 })
    await client.fetch('k', fetcher, { ttlMs: 10_000 })
    expect(calls).toBe(1)
    await client.fetch('k', fetcher, { ttlMs: 0 })
    expect(calls).toBe(2)
    await client.fetch('k', fetcher, { ttlMs: 10_000, force: true })
    expect(calls).toBe(3)
  })

  it('bounds the cache size, dropping oldest entries first', async () => {
    const client = new QueryClient({ maxEntries: 2 })
    await client.fetch('a', async () => 'a', { ttlMs: 0 })
    await client.fetch('b', async () => 'b', { ttlMs: 0 })
    await client.fetch('c', async () => 'c', { ttlMs: 0 })
    expect(client.peek('a')).toBeUndefined()
    expect(client.peek('c')).toBe('c')
  })

  it('aborts in-flight requests, clears the cache and notifies consumers on reset', async () => {
    const client = new QueryClient()
    let aborted = 0
    let resetNotifications = 0
    client.onReset(() => {
      resetNotifications += 1
    })
    const fetcher = (signal: AbortSignal): Promise<string> =>
      new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => {
          aborted += 1
          reject(new DOMException('aborted', 'AbortError'))
        })
      })
    const first = client.fetch('mon:event-a', fetcher, { ttlMs: 0 })
    await tick()
    client.resetScope()
    await expect(first).rejects.toBeInstanceOf(DOMException)
    expect(aborted).toBe(1)
    expect(resetNotifications).toBe(1)
    expect(client.stats().entries).toBe(0)
  })

  it('does not cache a rejected fetch', async () => {
    const client = new QueryClient()
    await expect(
      client.fetch('k', async () => {
        throw new Error('boom')
      }, { ttlMs: 10_000 }),
    ).rejects.toThrow('boom')
    expect(client.peek('k')).toBeUndefined()
  })

  it('does not let a pre-reset response repopulate the cache (even if abort was ignored)', async () => {
    const client = new QueryClient()
    const pending = deferred<string>()
    const first = client.fetch('k', () => pending.promise, { ttlMs: 10_000 })
    await tick()
    client.resetScope()
    pending.resolve('late-value')
    await expect(first).rejects.toBeInstanceOf(DOMException)
    expect(client.peek('k')).toBeUndefined()
  })

  it('cancels queued requests on reset without ever starting them', async () => {
    const client = new QueryClient({ maxConcurrent: 1 })
    const gate = deferred<void>()
    let started = 0
    const blocker = client.fetch('first', async () => {
      started += 1
      await gate.promise
      return 'first'
    }, { ttlMs: 0 })
    await tick()
    let secondStarted = false
    const queued = client.fetch('second', async () => {
      secondStarted = true
      return 'second'
    }, { ttlMs: 0 })
    await tick()
    expect(client.stats().queued).toBe(1)
    client.resetScope()
    await expect(queued).rejects.toBeInstanceOf(DOMException)
    expect(secondStarted).toBe(false)
    gate.resolve()
    await expect(blocker).rejects.toBeInstanceOf(DOMException)
    expect(started).toBe(1)
  })

  it('a forced refresh supersedes the previous same-key request', async () => {
    const client = new QueryClient()
    const firstRun = deferred<string>()
    const secondRun = deferred<string>()
    let calls = 0
    const fetcher = (): Promise<string> => {
      calls += 1
      return calls === 1 ? firstRun.promise : secondRun.promise
    }
    const first = client.fetch('k', fetcher, { ttlMs: 10_000 })
    await tick()
    const forced = client.fetch('k', fetcher, { ttlMs: 10_000, force: true })
    await tick()
    firstRun.resolve('old')
    secondRun.resolve('new')
    await expect(first).rejects.toBeInstanceOf(DOMException)
    await expect(forced).resolves.toBe('new')
    expect(client.peek('k')).toBe('new')
  })

  it('times out a hanging request and never caches it', async () => {
    const client = new QueryClient()
    const fetcher = (signal: AbortSignal): Promise<string> =>
      new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new DOMException('timed out', 'TimeoutError')))
      })
    await expect(client.fetch('k', fetcher, { ttlMs: 10_000, timeoutMs: 20 })).rejects.toMatchObject({
      name: 'TimeoutError',
    })
    expect(client.peek('k')).toBeUndefined()
  })

  it('honours an external component signal', async () => {
    const client = new QueryClient()
    const external = new AbortController()
    const fetcher = (signal: AbortSignal): Promise<string> =>
      new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
      })
    const running = client.fetch('k', fetcher, { ttlMs: 0, signal: external.signal })
    await tick()
    external.abort()
    await expect(running).rejects.toBeInstanceOf(DOMException)
  })

  it('captures a bounded number of concurrent requests', async () => {
    const client = new QueryClient({ maxConcurrent: 2 })
    const resolvers: Array<() => void> = []
    const fetcher = (): Promise<number> =>
      new Promise<number>((resolve) => {
        resolvers.push(() => resolve(resolvers.length))
      })
    const runs = [1, 2, 3, 4].map((index) => client.fetch(`k${index}`, fetcher, { ttlMs: 0 }))
    await tick()
    expect(client.stats().inflight).toBe(4)
    expect(client.stats().queued).toBe(2)
    while (resolvers.length > 0) {
      resolvers.shift()?.()
      await tick()
    }
    await Promise.all(runs)
  })
})

describe('useQuery scope isolation', () => {
  it('clears page state on scope reset, never auto-fetches, and ignores the late previous response', async () => {
    const { useQuery } = await import('@/composables/useQuery')
    const { queryClient } = await import('@/api/query')
    const scope = effectScope()
    const firstRun = deferred<string>()
    let calls = 0
    const result = scope.run(() =>
      useQuery(
        () => 'scope:event-a',
        () => {
          calls += 1
          return firstRun.promise
        },
        { ttlMs: 0 },
      ),
    )
    expect(result).toBeTruthy()
    await tick()
    queryClient.resetScope()
    await nextTick()
    expect(result!.data.value).toBeNull()
    // A hard reset (logout/session expiry) must not issue protected requests.
    firstRun.resolve('event-a-data')
    await tick()
    await nextTick()
    expect(result!.data.value).toBeNull()
    expect(calls).toBe(1)
    scope.stop()
  })

  it('reloads when the query key changes without an explicit scope reset', async () => {
    const { useQuery } = await import('@/composables/useQuery')
    const nodeId = ref('node-a')
    const first = deferred<string>()
    const second = deferred<string>()
    const scope = effectScope()
    const result = scope.run(() =>
      useQuery(
        () => `node:${nodeId.value}`,
        () => (nodeId.value === 'node-a' ? first.promise : second.promise),
        { ttlMs: 0 },
      ),
    )
    await tick()
    first.resolve('A data')
    await tick()
    expect(result!.data.value).toBe('A data')
    nodeId.value = 'node-b'
    await nextTick()
    first.resolve('A late')
    await tick()
    second.resolve('B data')
    await tick()
    await nextTick()
    expect(result!.data.value).toBe('B data')
    scope.stop()
  })

  it('never writes an old event response after switching to a new event', async () => {
    const { useQuery } = await import('@/composables/useQuery')
    const { queryClient } = await import('@/api/query')
    const eventId = ref('a')
    const first = deferred<string>()
    const second = deferred<string>()
    const scope = effectScope()
    const result = scope.run(() =>
      useQuery(
        () => `scope:${eventId.value}`,
        () => (eventId.value === 'a' ? first.promise : second.promise),
        { ttlMs: 0, watchSources: [() => eventId.value] },
      ),
    )
    await tick()
    first.resolve('A data')
    await tick()
    expect(result!.data.value).toBe('A data')

    // Event change: watcher re-runs for the new key; the reset clears old state
    // and any previous-scope response is discarded.
    eventId.value = 'b'
    queryClient.resetScope()
    await nextTick()
    expect(result!.data.value).toBeNull()
    first.resolve('A late')
    await tick()
    await nextTick()
    expect(result!.data.value).toBeNull()

    second.resolve('B data')
    await tick()
    await nextTick()
    expect(result!.data.value).toBe('B data')
    scope.stop()
  })

  it('aborts on component disposal and never writes afterwards', async () => {
    const { useQuery } = await import('@/composables/useQuery')
    const scope = effectScope()
    const pending = deferred<string>()
    let aborted = 0
    const result = scope.run(() =>
      useQuery(
        () => 'scope:component',
        (signal) => {
          signal.addEventListener('abort', () => {
            aborted += 1
          })
          return pending.promise
        },
        { ttlMs: 0 },
      ),
    )
    await tick()
    scope.stop()
    await tick()
    expect(aborted).toBe(1)
    pending.resolve('late')
    await tick()
    expect(result!.data.value).toBeNull()
  })

  it('surfaces a timeout as a retryable error instead of showing stale data', async () => {
    const { useQuery } = await import('@/composables/useQuery')
    const scope = effectScope()
    const result = scope.run(() =>
      useQuery(
        () => 'scope:timeout',
        (signal) =>
          new Promise<string>((_resolve, reject) => {
            signal.addEventListener('abort', () => reject(new DOMException('timeout', 'TimeoutError')))
          }),
        { ttlMs: 0, timeoutMs: 10 },
      ),
    )
    await new Promise((resolve) => setTimeout(resolve, 40))
    await nextTick()
    expect(result!.error.value?.message).toContain('超时')
    expect(result!.data.value).toBeNull()
    scope.stop()
  })
})
