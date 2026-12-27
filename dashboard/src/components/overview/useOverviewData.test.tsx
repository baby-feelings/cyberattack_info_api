import { describe, expect, it, vi, beforeEach } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import { useOverviewData } from './useOverviewData'
import * as client from '../../api/client'

vi.mock('../../api/client', () => ({
  fetchDepscanStats: vi.fn(), fetchSlaReport: vi.fn(), fetchRuntimes: vi.fn(), fetchImages: vi.fn(), fetchGithubAlerts: vi.fn(),
  fetchCodescanStats: vi.fn(), fetchRepoAudit: vi.fn(), fetchSiteMonitor: vi.fn(),
}))

const mocked = vi.mocked(client)

beforeEach(() => {
  mocked.fetchDepscanStats.mockResolvedValue({ total: 3, repos: [], severities: [] })
  mocked.fetchSlaReport.mockResolvedValue({ summary: { overdue: 1 } } as never)
  mocked.fetchRuntimes.mockResolvedValue({ total: 3, data: [{ state: 'eol' }, { state: 'latest' }, { state: 'eol_soon' }] } as never)
  mocked.fetchImages.mockResolvedValue({ total: 2, needs_action: 1, data: [{ state: 'outdated' }, { state: 'unknown' }] } as never)
  mocked.fetchGithubAlerts.mockResolvedValue({
    total: 3, unavailable: [], data: [{ kind: 'dependabot' }, { kind: 'code' }, { kind: 'secret' }],
  } as never)
  mocked.fetchCodescanStats.mockResolvedValue({ total: 5, excepted_total: 0, repos: [], severities: [] })
  mocked.fetchRepoAudit.mockResolvedValue({ total: 2, repos_with_issues: 0, data: [{ score: 80 }, { score: 100 }, { score: null }] } as never)
  mocked.fetchSiteMonitor.mockResolvedValue({ total: 1, sites_with_issues: 7, data: [] })
})

const valueOf = (metrics: { id: string; value: number | null }[], id: string) => metrics.find((m) => m.id === id)?.value

describe('useOverviewData', () => {
  it('collects each metric from its source', async () => {
    const { result } = renderHook(() => useOverviewData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    const m = result.current.metrics
    expect(valueOf(m, 'dep-open')).toBe(3)
    expect(valueOf(m, 'dep-overdue')).toBe(1)
    expect(valueOf(m, 'dep-eol')).toBe(2)
    expect(valueOf(m, 'dep-images')).toBe(1)
    expect(valueOf(m, 'dep-alerts')).toBe(1)
    expect(valueOf(m, 'code-alerts')).toBe(2)
    expect(valueOf(m, 'code-open')).toBe(5)
    expect(valueOf(m, 'code-audit')).toBe(90)
    expect(valueOf(m, 'ops-sites')).toBe(7)
  })

  it('marks only the failed metric as unknown', async () => {
    mocked.fetchSlaReport.mockRejectedValue(new Error('boom'))
    const { result } = renderHook(() => useOverviewData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(valueOf(result.current.metrics, 'dep-overdue')).toBeNull()
    expect(valueOf(result.current.metrics, 'dep-open')).toBe(3)
  })

  it.each([
    ['unknown when some image could not be checked', [{ state: 'ok' }, { state: 'unknown' }], null],
    ['unknown before the first check has run', [], null],
    ['zero when every image was checked', [{ state: 'ok' }, { state: 'unmonitored' }], 0],
  ])('reports the outdated images as %s', async (_, data, expected) => {
    mocked.fetchImages.mockResolvedValue({ total: 2, needs_action: 0, data } as never)
    const { result } = renderHook(() => useOverviewData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(valueOf(result.current.metrics, 'dep-images')).toBe(expected)
    // 運用を止めたアプリの分は数えない
    expect(mocked.fetchImages).toHaveBeenLastCalledWith({ operating: 'active', authToken: 'tok' })
  })

  it('counts images whose running version differs, once per image', async () => {
    const data = [
      { state: 'outdated', running_state: 'mismatch' }, // 宣言も古く、版も違う（1 件と数える）
      { state: 'ok', running_state: 'mismatch' },
      { state: 'ok', running_state: 'not_running' },
      { state: 'ok', running_state: 'stale' },
      { state: 'ok', running_state: 'match' },
      { state: 'ok', running_state: null },
    ]
    mocked.fetchImages.mockResolvedValue({ total: 6, needs_action: 1, data } as never)
    const { result } = renderHook(() => useOverviewData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(valueOf(result.current.metrics, 'dep-images')).toBe(4)
  })

  it('refetches every metric on reload, showing the loading state meanwhile', async () => {
    const { result } = renderHook(() => useOverviewData('tok'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    mocked.fetchDepscanStats.mockResolvedValue({ total: 9, repos: [], severities: [] })
    expect(mocked.fetchDepscanStats).toHaveBeenCalledTimes(1)

    act(() => result.current.reload())

    expect(result.current.loading).toBe(true)
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(mocked.fetchDepscanStats).toHaveBeenCalledTimes(2)
    expect(valueOf(result.current.metrics, 'dep-open')).toBe(9)
  })

  it('uses the shared values for the metrics another hook already fetched', async () => {
    const shared = { 'dep-open': 11, 'dep-overdue': null, 'code-open': 4 }
    const { result } = renderHook(() => useOverviewData('tok', shared))
    await waitFor(() => expect(result.current.loading).toBe(false))
    const m = result.current.metrics
    expect(valueOf(m, 'dep-open')).toBe(11)
    expect(valueOf(m, 'dep-overdue')).toBeNull()
    expect(valueOf(m, 'code-open')).toBe(4)
    // 共有される指標は、このフックでは取得しない（重複を避ける）
    expect(mocked.fetchDepscanStats).not.toHaveBeenCalled()
    expect(mocked.fetchSlaReport).not.toHaveBeenCalled()
    expect(mocked.fetchCodescanStats).not.toHaveBeenCalled()
    // ほかの指標は、これまでどおり自分で取得する
    expect(valueOf(m, 'dep-eol')).toBe(2)
  })
})
