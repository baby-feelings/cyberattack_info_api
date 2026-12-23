import { useCallback, useState } from 'react'
import {
  fetchOsvList, fetchOsvStats,
  type OsvListResponse, type OsvStatsResponse,
} from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { useWatchKeywords } from '../../hooks/useWatchKeywords'
import { countBySeverity } from '../shared/countBySeverity'
import { useKeywordCounts } from '../shared/useKeywordCounts'

const PER_PAGE = 30
// 月別トレンドは、選んだ期間に関わらず、常にこの日数（6ヶ月）で集計する（期間を絞ると月が2つしか出ないため）
const TREND_DAYS = 180

// 期間の選択肢（直近 N 日）。初期は直近30日
export const OSV_PERIODS = [
  { value: 7, label: '7日' },
  { value: 30, label: '30日' },
  { value: 90, label: '90日' },
  { value: 180, label: '180日' },
]

// OsvPanel のデータ取得・フィルタ状態管理ロジックを切り出したカスタムフック。
// OsvPanel本体はUIレンダリングに専念させる（Separation of Concerns）。
// フィルタ条件・表示内容（挙動）はOsvPanelから移植前と変更していない。
export function useOsvData() {
  const [ecosystem, setEcosystem] = useState<string | null>(null)
  const [severity, setSeverity] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState<'modified' | 'cvss'>('modified')
  const [period, setPeriod] = useState(30)
  const [page, setPage] = useState(1)
  // 再読み込みのボタンを押すたびに増やし、一覧と統計を取り直す
  const [attempt, setAttempt] = useState(0)
  const { keywords, add, remove } = useWatchKeywords()

  // 一覧（フィルタ・ページ）とグラフ用の統計は独立して取得する。統計はページ送り
  // では変化しないため、ページ送りのたびにグラフが読み込み中表示に戻るのを防ぐ。
  // 取得関数は、条件が変わると別の関数になり、useFetched が取り直す（取得中の表示も、ここから導く）
  const fetchList = useCallback(() => fetchOsvList({
    ecosystem, severity, search, page, perPage: PER_PAGE, sortBy, days: period,
  }), [ecosystem, severity, search, page, sortBy, period])
  const fetchStats = useCallback(() => fetchOsvStats(period), [period])
  // 月別トレンド用の統計（期間に左右されない）。期間を切り替えても取り直さない（再読み込みのときだけ取り直す）
  const fetchTrend = useCallback(() => fetchOsvStats(TREND_DAYS), [])
  const { data: result, loading } = useFetched<OsvListResponse>(fetchList, attempt)
  const { data: stats, loading: statsLoading } = useFetched<OsvStatsResponse>(fetchStats, attempt)
  const { data: trendStats } = useFetched<OsvStatsResponse>(fetchTrend, attempt)
  // 期間が 180 日のときは、その統計がそのままトレンドになる
  const trend = period === TREND_DAYS ? stats : trendStats

  // 現在の条件のまま、一覧と統計を取り直す（再読み込みのボタン）
  const reload = useCallback(() => setAttempt(n => n + 1), [])

  // キーワードごとの該当件数（期間内。エコシステム・重要度の絞り込みには左右されない）
  const countFor = useCallback(
    async (keyword: string) => (await fetchOsvList({ search: keyword, days: period, perPage: 1 })).total,
    [period],
  )
  const keywordCounts = useKeywordCounts(keywords, countFor)

  function handlePeriod(next: number) {
    setPeriod(next)
    setPage(1)
  }

  function handleEco(eco: string) {
    setEcosystem(eco === 'ALL' ? null : eco)
    setPage(1)
  }

  function handleSev(sev: string) {
    setSeverity(sev === 'ALL' ? null : sev)
    setPage(1)
  }

  function handleSearch(v: string) {
    setSearch(v)
    setPage(1)
  }

  function clearSearch() {
    setSearch('')
    setPage(1)
  }

  function handleSortBy(sort: 'modified' | 'cvss') {
    setSortBy(sort)
    setPage(1)
  }

  const totalPages = result ? Math.ceil(result.total / PER_PAGE) : 0

  // 重要度別カウントをヘッダーに表示
  const critCount = countBySeverity(stats?.severities, 'CRITICAL')
  const highCount = countBySeverity(stats?.severities, 'HIGH')

  return {
    ecosystem, severity, search, sortBy, period, page, setPage,
    result, stats, trend, loading, statsLoading,
    reload, handleEco, handleSev, handleSearch, clearSearch, handleSortBy, handlePeriod,
    totalPages, critCount, highCount,
    keywords, keywordCounts, addKeyword: add, removeKeyword: remove,
  }
}
