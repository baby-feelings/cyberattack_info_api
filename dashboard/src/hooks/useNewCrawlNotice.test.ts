import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { fetchCrawlerLogs } from '../api/client'
import { useNewCrawlNotice } from './useNewCrawlNotice'

vi.mock('../api/client', () => ({ fetchCrawlerLogs: vi.fn() }))

const CHECK_INTERVAL_MS = 120000
const latestLog = (id: number) =>
  vi.mocked(fetchCrawlerLogs).mockResolvedValue([{ id }] as Awaited<ReturnType<typeof fetchCrawlerLogs>>)
const advance = () => act(() => vi.advanceTimersByTimeAsync(CHECK_INTERVAL_MS))

describe('useNewCrawlNotice', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => {
    vi.useRealTimers()
    vi.clearAllMocks()
  })

  it('reports a new crawl only after the latest log changes, and clears it when marked as seen', async () => {
    latestLog(1)
    const { result } = renderHook(() => useNewCrawlNotice('DEPSCAN'))
    await act(() => result.current.markSeen())
    await advance()
    expect(result.current.newDataAvailable).toBe(false)

    latestLog(2)
    await advance()
    expect(result.current.newDataAvailable).toBe(true)

    await act(() => result.current.markSeen())
    expect(result.current.newDataAvailable).toBe(false)
  })

  it('stays silent when nothing has been marked as seen or the check fails', async () => {
    latestLog(1)
    const { result } = renderHook(() => useNewCrawlNotice('DEPSCAN'))
    await advance()
    expect(result.current.newDataAvailable).toBe(false)

    await act(() => result.current.markSeen())
    vi.mocked(fetchCrawlerLogs).mockRejectedValue(new Error('network'))
    await advance()
    expect(result.current.newDataAvailable).toBe(false)
  })

  it('stops checking after unmount', async () => {
    latestLog(1)
    const { unmount } = renderHook(() => useNewCrawlNotice('DEPSCAN'))
    unmount()
    await advance()
    expect(fetchCrawlerLogs).not.toHaveBeenCalled()
  })
})
