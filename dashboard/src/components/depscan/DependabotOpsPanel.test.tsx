import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { DependabotOpsPanel } from './DependabotOpsPanel'
import { fetchCrawlerLogs } from '../../api/crawlerLogs'
import {
  fetchDepsOpsList, fetchDepsOpsStats,
  type DependabotPrLogOut, type DepsOpsListResponse,
} from '../../api/client'

vi.mock('../../api/client', async () => {
  const actual = await vi.importActual<typeof import('../../api/client')>('../../api/client')
  return { ...actual, fetchDepsOpsList: vi.fn(), fetchDepsOpsStats: vi.fn() }
})

// 「最終取得」の実行履歴の取得（LastFetched が直接読み込む）
vi.mock('../../api/crawlerLogs', () => ({ fetchCrawlerLogs: vi.fn().mockResolvedValue([]) }))
const mockedLogs = vi.mocked(fetchCrawlerLogs)

const mockedList = vi.mocked(fetchDepsOpsList)
const mockedStats = vi.mocked(fetchDepsOpsStats)

function item(overrides: Partial<DependabotPrLogOut> = {}): DependabotPrLogOut {
  return {
    repo_full_name: 'baby-feelings/app-two',
    pr_number: 42,
    title: 'Bump lucide-react from 1.18.0 to 1.37.0',
    action: 'merged',
    reason: null,
    is_security_update: null,
    compatibility_badge_url: null,
    repo_visibility: null,
    processed_at: '2026-06-01T00:00:00Z',
    ...overrides,
  }
}

function listResponse(data: DependabotPrLogOut[], total?: number): DepsOpsListResponse {
  return { total: total ?? data.length, page: 1, per_page: 20, data }
}

afterEach(() => {
  vi.clearAllMocks()
})

describe('DependabotOpsPanel', () => {
  it('passes the session token to the list and stats APIs (Issue #737)', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)
    await waitFor(() => expect(mockedList).toHaveBeenCalled())
    expect(mockedList.mock.calls[0][0]).toMatchObject({ authToken: 'session-abc' })
    expect(mockedStats.mock.calls[0][1]).toBe('session-abc')
  })

  it('fetches and shows PR entries once opened', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => {
      expect(screen.getByText(/Bump lucide-react/)).toBeInTheDocument()
    })
    // 初期表示は未解決（対応が要るもの）で、PR ごとの最新の状態だけを取得する
    expect(mockedList).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'flagged', latestOnly: true }),
    )
  })

  it('shows when the data was last fetched, from the DEPSOPS crawler', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    expect(await screen.findByTestId('last-fetched')).toBeInTheDocument()
    expect(mockedLogs).toHaveBeenCalledWith(expect.objectContaining({ crawlerType: 'DEPSOPS' }))
  })

  it('shows the empty state when there are no matching PRs', async () => {
    mockedList.mockResolvedValue(listResponse([]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => {
      expect(screen.getByText('該当する PR はありません')).toBeInTheDocument()
    })
  })

  it('shows the flagged reason and re-fetches when filtering by action', async () => {
    mockedList.mockResolvedValue(listResponse([
      item({ pr_number: 7, action: 'flagged', reason: 'メジャーバージョンアップ' }),
    ]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)
    await waitFor(() => expect(screen.getByText('メジャーバージョンアップ')).toBeInTheDocument())

    mockedList.mockClear()
    await userEvent.click(screen.getByRole('button', { name: 'マージ済み' }))

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'merged', latestOnly: true, page: 1 }),
      )
    })
    // 「すべて」は、状態で絞らない（最新の状態の一覧のまま）
    mockedList.mockClear()
    const stateGroup = screen.getByRole('group', { name: '状態フィルター' })
    await userEvent.click(within(stateGroup).getByRole('button', { name: 'すべて' }))
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        expect.objectContaining({ action: null, latestOnly: true }),
      )
    })
  })

  it('shows a badge for the security-update classification of each PR', async () => {
    mockedList.mockResolvedValue(listResponse([
      item({ pr_number: 1, is_security_update: true }),
      item({ pr_number: 2, is_security_update: false }),
      item({ pr_number: 3, is_security_update: null }),
    ]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => expect(screen.getByText('セキュリティ更新')).toBeInTheDocument())
    expect(screen.getByText('バージョン更新')).toBeInTheDocument()
    expect(screen.getByText('不明')).toBeInTheDocument()
  })

  it('shows the sign-in note only for private repositories', async () => {
    mockedList.mockResolvedValue(listResponse([
      item({ pr_number: 1, repo_visibility: 'private' }),
      item({ pr_number: 2, repo_visibility: 'public' }),
      item({ pr_number: 3, repo_visibility: null }),
    ]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    // 非公開の1件だけに、サインインが必要という注記が出る（公開・未取得には出さない）
    expect(await screen.findAllByText(/GitHub へのサインインが必要/)).toHaveLength(1)
  })

  it('renders the compatibility score badge image when a URL is present', async () => {
    mockedList.mockResolvedValue(listResponse([
      item({
        pr_number: 1,
        compatibility_badge_url: 'https://dependabot-badges.githubapp.com/badges/x',
      }),
    ]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => {
      expect(screen.getByAltText('Dependabot compatibility score')).toHaveAttribute(
        'src', 'https://dependabot-badges.githubapp.com/badges/x',
      )
    })
  })

  it('shows a placeholder when no compatibility score badge is available', async () => {
    mockedList.mockResolvedValue(listResponse([item({ pr_number: 1 })]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => expect(screen.getByText(/Bump lucide-react/)).toBeInTheDocument())
    expect(screen.queryByAltText('Dependabot compatibility score')).not.toBeInTheDocument()
  })

  it('renders the unresolved repo chart from all fetched entries', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [{ repo_full_name: 'u/r1', count: 1 }] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => {
      expect(screen.getByText('リポジトリ別 要確認PR件数（未解決）')).toBeInTheDocument()
    })
    expect(mockedStats).toHaveBeenCalled()
  })

  it('offers all / unresolved / merged filters, with unresolved selected first', async () => {
    mockedList.mockResolvedValue(listResponse([item({ pr_number: 1, action: 'flagged' })]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() => expect(screen.getByRole('button', { name: '未解決' })).toBeInTheDocument())
    expect(screen.getByRole('button', { name: '未解決' })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByRole('button', { name: 'マージ済み' })).toHaveAttribute('aria-pressed', 'false')
    expect(screen.queryByRole('button', { name: '解消済み' })).not.toBeInTheDocument()
  })

  it('shows only running apps by default, and switches to stopped / all (page reset)', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)

    await waitFor(() =>
      expect(mockedList).toHaveBeenCalledWith(expect.objectContaining({ operating: 'active' })),
    )
    expect(mockedStats).toHaveBeenCalledWith('active', 'session-abc')

    await userEvent.click(screen.getByRole('button', { name: '運用停止中' }))
    await waitFor(() =>
      expect(mockedList).toHaveBeenLastCalledWith(
        expect.objectContaining({ operating: 'inactive', page: 1 }),
      ),
    )
    expect(mockedStats).toHaveBeenLastCalledWith('inactive', 'session-abc')

    // 「すべて」は状態フィルターにもあるため、運用状態のグループの中から選ぶ
    const operatingGroup = screen.getByRole('group', { name: '運用状態フィルター' })
    await userEvent.click(within(operatingGroup).getByRole('button', { name: 'すべて' }))
    await waitFor(() =>
      expect(mockedList).toHaveBeenLastCalledWith(expect.objectContaining({ operating: 'all' })),
    )
    expect(mockedStats).toHaveBeenLastCalledWith('all', 'session-abc')
  })

  it('refetches the table and the stats when the reload button is pressed', async () => {
    mockedList.mockResolvedValue(listResponse([item()]))
    mockedStats.mockResolvedValue({ repos: [] })
    render(<DependabotOpsPanel authToken="session-abc" />)
    await waitFor(() => expect(screen.getByText(/Bump lucide-react/)).toBeInTheDocument())
    const before = [mockedList.mock.calls.length, mockedStats.mock.calls.length]

    await userEvent.click(screen.getByRole('button', { name: 'Dependabot 運用状況を再読み込み' }))

    await waitFor(() => {
      expect(mockedList.mock.calls.length).toBe(before[0] + 1)
      expect(mockedStats.mock.calls.length).toBe(before[1] + 1)
    })
  })
})
