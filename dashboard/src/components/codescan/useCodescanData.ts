import { useCallback, useState } from 'react'
import {
  fetchCodescanList, fetchCodescanStats,
  type CodescanListResponse, type CodescanStatsResponse,
} from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { useFindingFilters } from '../shared/useFindingFilters'

const PER_PAGE = 30

// CodescanPanel のデータ取得・フィルタ状態管理ロジック。OsvPanel の useOsvData と
// 同じ構成パターン（Separation of Concerns: UIレンダリングとロジックを分離）。
//
// authToken 指定時（GitHubログイン経由、Issue #219）は X-API-KEY の代わりに
// Authorization: Bearer ヘッダーを送る（DepscanPanel の useDepscanData と同じパターン）。
export function useCodescanData(authToken?: string) {
  // 絞り込み条件とページは、DEPSCAN と共通の部品。運用状態を切り替えたら、選んでいたアプリを戻す
  const {
    severity, showExcepted, operating, selectedRepo, page, setPage, resetPage,
    handleSev, handleOperating, handleRepo, toggleShowExcepted,
  } = useFindingFilters({ resetRepoOnOperating: true })
  const [resolved, setResolved] = useState<boolean | null>(false)
  // 絞り込み中の検査の種類（null = すべて）。帯の区画を押して切り替える
  const [tool, setTool] = useState<string | null>(null)
  // 再読み込みのボタンを押すたびに増やし、一覧と統計を取り直す
  const [attempt, setAttempt] = useState(0)

  // 一覧（フィルタ・ページ）とグラフ用の統計は独立して取得する。統計はページ送り
  // では変化しないため、ページ送りのたびにグラフが読み込み中表示に戻るのを防ぐ。
  // 取得関数は、条件が変わると別の関数になり、useFetched が取り直す（取得中の表示も、ここから導く）
  const fetchList = useCallback(() => fetchCodescanList({
    severity, resolved, tool, page, perPage: PER_PAGE, operating, repo: selectedRepo,
    includeExcepted: showExcepted, authToken,
  }), [severity, resolved, tool, page, operating, selectedRepo, showExcepted, authToken])
  const fetchStats = useCallback(
    () => fetchCodescanStats(authToken, operating),
    [authToken, operating],
  )
  const { data: result, loading } = useFetched<CodescanListResponse>(fetchList, attempt)
  const { data: stats, loading: statsLoading } = useFetched<CodescanStatsResponse>(fetchStats, attempt)

  // 現在の条件のまま、一覧と統計を取り直す（再読み込みのボタン）
  const reload = useCallback(() => setAttempt(n => n + 1), [])

  function handleResolvedToggle(value: boolean | null) {
    setResolved(value)
    resetPage()
  }

  // 種類を切り替える。選んでいるアプリは保ち、ページだけ 1 に戻す（帯は全種類を見せるので、統計は取り直さない）
  function handleTool(name: string | null) {
    setTool(name)
    resetPage()
  }

  const totalPages = result ? Math.ceil(result.total / PER_PAGE) : 0
  const errorCount = stats?.severities.find(s => s.severity === 'ERROR')?.count ?? 0

  return {
    severity, resolved, tool, showExcepted, page, setPage,
    result, stats, loading, statsLoading,
    operating, reload, handleSev, handleOperating, handleResolvedToggle, handleTool, toggleShowExcepted,
    selectedRepo, handleRepo, totalPages, errorCount,
  }
}
