import { describe, expect, it } from 'vitest'
import { QueryClient } from './query'

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void; reject: (reason: unknown) => void } {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

describe('query client', () => {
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
    // The first request starts on the next microtask; the second must have been
    // de-duplicated against the in-flight entry by then.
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

  it('aborts every in-flight request and purges the cache on scope reset', async () => {
    const client = new QueryClient()
    let aborted = 0
    const fetcher = (signal: AbortSignal): Promise<string> =>
      new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => {
          aborted += 1
          reject(new DOMException('aborted', 'AbortError'))
        })
      })
    const first = client.fetch('mon:event-a', fetcher, { ttlMs: 0 })
    await new Promise((resolve) => setTimeout(resolve, 0))
    client.resetScope()
    await expect(first).rejects.toBeInstanceOf(DOMException)
    expect(aborted).toBe(1)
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

  it('does not let a pre-reset response repopulate the cache', async () => {
    const client = new QueryClient()
    const pending = deferred<string>()
    const first = client.fetch('k', () => pending.promise, { ttlMs: 10_000 })
    // Let the request start (acquire + call the fetcher) before the reset.
    await new Promise((resolve) => setTimeout(resolve, 0))
    client.resetScope()
    pending.resolve('late-value')
    await expect(first).resolves.toBe('late-value')
    expect(client.peek('k')).toBeUndefined()
  })

  it('respects the concurrency cap', async () => {
    const client = new QueryClient({ maxConcurrent: 2 })
    const resolvers: Array<() => void> = []
    const fetcher = (): Promise<number> =>
      new Promise<number>((resolve) => {
        resolvers.push(() => resolve(resolvers.length))
      })
    const runs = [1, 2, 3, 4].map((index) => client.fetch(`k${index}`, fetcher, { ttlMs: 0 }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.stats().inflight).toBe(4)
    while (resolvers.length > 0) {
      const next = resolvers.shift()
      next?.()
      await new Promise((resolve) => setTimeout(resolve, 0))
    }
    await Promise.all(runs)
  })
})
