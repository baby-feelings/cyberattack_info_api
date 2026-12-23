import { act, renderHook, waitFor } from '@testing-library/react'
import { StrictMode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { useFetched } from './useFetched'

// 手動で解決できる Promise（取得の完了の順序を、テストで決めるため）
function deferred<T>() {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

describe('useFetched', () => {
  it('取得中は loading、完了したら結果を返す', async () => {
    const d = deferred<string>()
    const fetcher = () => d.promise
    const { result } = renderHook(() => useFetched(fetcher))
    expect(result.current).toEqual({ data: null, loading: true })
    await act(async () => { d.resolve('A') })
    expect(result.current).toEqual({ data: 'A', loading: false })
  })

  it('取得関数が変わると、前の結果を残したまま、取得中になる', async () => {
    const first = () => Promise.resolve('A')
    const d = deferred<string>()
    const second = () => d.promise
    const { result, rerender } = renderHook(({ f }) => useFetched(f), { initialProps: { f: first } })
    await waitFor(() => expect(result.current.data).toBe('A'))
    rerender({ f: second })
    expect(result.current).toEqual({ data: 'A', loading: true })
    await act(async () => { d.resolve('B') })
    expect(result.current).toEqual({ data: 'B', loading: false })
  })

  it('失敗したら、前の結果を残して、取得中を終える', async () => {
    const ok = () => Promise.resolve('A')
    const ng = () => Promise.reject(new Error('x'))
    const { result, rerender } = renderHook(({ f }) => useFetched(f), { initialProps: { f: ok } })
    await waitFor(() => expect(result.current.data).toBe('A'))
    rerender({ f: ng })
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.data).toBe('A')
  })

  it('古い取得が遅れて届いても、結果を捨てる', async () => {
    const slow = deferred<string>()
    const fast = deferred<string>()
    const { result, rerender } = renderHook(({ f }) => useFetched(f), {
      initialProps: { f: () => slow.promise },
    })
    rerender({ f: () => fast.promise })
    await act(async () => { fast.resolve('NEW') })
    await act(async () => { slow.resolve('OLD') })
    expect(result.current).toEqual({ data: 'NEW', loading: false })
  })

  it('fetcher が null のときは、取得せず、前の結果を残す', async () => {
    const ok = () => Promise.resolve('A')
    const { result, rerender } = renderHook(({ f }) => useFetched<string>(f), {
      initialProps: { f: ok as (() => Promise<string>) | null },
    })
    await waitFor(() => expect(result.current.data).toBe('A'))
    rerender({ f: null })
    expect(result.current).toEqual({ data: 'A', loading: false })
  })

  it('reloadKey を増やすと、同じ取得関数でも、取り直す', async () => {
    let n = 0
    const fetcher = () => Promise.resolve(`v${++n}`)
    const { result, rerender } = renderHook(({ k }) => useFetched(fetcher, k), { initialProps: { k: 0 } })
    await waitFor(() => expect(result.current.data).toBe('v1'))
    rerender({ k: 1 })
    expect(result.current.loading).toBe(true)
    await waitFor(() => expect(result.current).toEqual({ data: 'v2', loading: false }))
  })

  it('開発時の二重実行（StrictMode）でも、同じ取得を重複して走らせない', async () => {
    const fetcher = vi.fn(() => Promise.resolve('A'))
    const { result } = renderHook(() => useFetched(fetcher), { wrapper: StrictMode })
    await waitFor(() => expect(result.current.data).toBe('A'))
    expect(fetcher).toHaveBeenCalledTimes(1)
  })

  it('null から同じ取得関数に戻っても、取得済みなら取り直さない', async () => {
    const fetcher = vi.fn(() => Promise.resolve('A'))
    const { result, rerender } = renderHook(({ f }) => useFetched<string>(f), {
      initialProps: { f: fetcher as (() => Promise<string>) | null },
    })
    await waitFor(() => expect(result.current.data).toBe('A'))
    rerender({ f: null })
    rerender({ f: fetcher })
    expect(result.current).toEqual({ data: 'A', loading: false })
    expect(fetcher).toHaveBeenCalledTimes(1)
  })

  it('失敗した取得は、同じ取得関数に戻ったとき、取り直す', async () => {
    const fetcher = vi.fn().mockRejectedValueOnce(new Error('x')).mockResolvedValue('A')
    const { result, rerender } = renderHook(({ f }) => useFetched<string>(f), {
      initialProps: { f: fetcher as (() => Promise<string>) | null },
    })
    await waitFor(() => expect(result.current.loading).toBe(false))
    rerender({ f: null })
    rerender({ f: fetcher })
    await waitFor(() => expect(result.current.data).toBe('A'))
    expect(fetcher).toHaveBeenCalledTimes(2)
  })

  it('失敗したら error を返し、次に成功したら消える', async () => {
    const failure = new Error('x')
    const fetcher = vi.fn().mockRejectedValueOnce(failure).mockResolvedValue('A')
    const { result, rerender } = renderHook(({ k }) => useFetched<string>(fetcher, k), { initialProps: { k: 0 } })
    await waitFor(() => expect(result.current.error).toBe(failure))
    rerender({ k: 1 })
    await waitFor(() => expect(result.current.data).toBe('A'))
    expect(result.current.error).toBeUndefined()
  })

  it('理由のない失敗でも、error で失敗と分かる', async () => {
    const fetcher = () => Promise.reject(undefined)
    const { result } = renderHook(() => useFetched<string>(fetcher))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toBeInstanceOf(Error)
  })
})
