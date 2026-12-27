import { useCallback, useMemo, useState } from 'react'
import {
  fetchVulnerabilities, fetchStats, fetchRecent,
  type VulnerabilityListResponse, type StatsResponse, type VulnerabilityOut,
} from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { useWatchKeywords } from '../../hooks/useWatchKeywords'
import { useKeywordCounts } from '../shared/useKeywordCounts'
import { usePaging } from '../shared/usePaging'

const PER_PAGE = 30
// 悪用されやすいとみなす EPSS の下限（10%）。帯の「悪用されやすい」件数の基準
export const EPSS_HIGH = 0.1

// 期間の選択肢（null = すべて）。初期は直近30日
export const KEV_PERIODS = [
  { value: 7, label: '7日' },
  { value: 30, label: '30日' },
  { value: 90, label: '90日' },
  { value: null, label: 'すべて' },
]

// サーバーの search（ベンダー名 OR 製品名の部分一致・大文字小文字を区別しない）と同じ判定
function matchesKeyword(item: VulnerabilityOut, keyword: string): boolean {
  const k = keyword.trim().toLowerCase()
  if (k === '') return true
  return item.vendor_project.toLowerCase().includes(k) || item.product.toLowerCase().includes(k)
}

// KevPanel のデータ取得・フィルタ状態管理ロジック（OsvPanel の useOsvData と同じ構成）。
// 期間を絞るとき（7/30/90日）は「直近の追加」API で期間内の全件を取得し、検索と
// ページ分割は画面側で行う（期間内は数十件程度）。「すべて」は従来どおりサーバー側のページ分割
export function useKevData() {
  const [search, setSearch] = useState('')
  const [period, setPeriod] = useState<number | null>(30)
  const { page, setPage, resettingPage } = usePaging()
  // 再読み込みのボタンを押すたびに増やし、一覧と統計を取り直す
  const [attempt, setAttempt] = useState(0)
  const { keywords, add, remove } = useWatchKeywords()

  // 一覧（検索・ページ・期間）とグラフ用の統計は独立して取得する。統計はページ送り
  // では変化しないため、ページ送りのたびにグラフが読み込み中表示に戻るのを防ぐ。
  // 取得関数は、条件が変わると別の関数になり、useFetched が取り直す（取得中の表示も、ここから導く）。
  // 期間を絞るとき（recent）は、期間が同じなら、検索・ページを変えても取り直さない（画面側で絞るため）。
  // 条件に合わない側の取得関数は null にして、取得しない
  const fetchServerList = useCallback(
    () => fetchVulnerabilities({ search, page, perPage: PER_PAGE }),
    [search, page],
  )
  // 「すべて」のときの、EPSS が高い脆弱性の総数
  const fetchEpssHighAll = useCallback(
    async () => (await fetchVulnerabilities({ minEpss: EPSS_HIGH, perPage: 1 })).total,
    [],
  )
  const fetchRecentList = useCallback(() => fetchRecent(period ?? 0), [period])
  const fetchStatsAll = useCallback(() => fetchStats(), [])
  const isAll = period === null
  const { data: serverResult, loading: serverLoading } =
    useFetched<VulnerabilityListResponse>(isAll ? fetchServerList : null, attempt)
  const { data: epssHighAll, loading: epssLoading } = useFetched<number>(isAll ? fetchEpssHighAll : null, attempt)
  const { data: recent, loading: recentLoading } =
    useFetched<VulnerabilityOut[]>(isAll ? null : fetchRecentList, attempt)
  const { data: stats, loading: statsLoading } = useFetched<StatsResponse>(fetchStatsAll, attempt)
  const loading = isAll ? serverLoading || epssLoading : recentLoading

  // 現在の条件のまま、一覧と統計を取り直す（再読み込みのボタン。取得済みの期間でも取り直す）
  const reload = useCallback(() => setAttempt(n => n + 1), [])

  const handleSearch = resettingPage(setSearch)
  const handlePeriod = resettingPage(setPeriod)

  // 一覧に出す行・総数。期間を絞るときは取得済みの期間内の全件を、検索語で絞ってページ分割する
  const filtered = useMemo(
    () => (period !== null && recent ? recent.filter(i => matchesKeyword(i, search)) : []),
    [period, recent, search],
  )
  const rows: VulnerabilityOut[] = period !== null
    ? filtered.slice((page - 1) * PER_PAGE, page * PER_PAGE)
    : (serverResult?.data ?? [])
  const total = period !== null
    ? (recent === null ? null : filtered.length)
    : (serverResult?.total ?? null)
  const totalPages = total === null ? 0 : Math.ceil(total / PER_PAGE)

  // 帯の数字（期間内の追加件数と、そのうち EPSS が高い件数）。検索語には左右されない
  const periodTotal = period !== null ? (recent?.length ?? null) : (stats?.total_vulnerabilities ?? null)
  const epssHigh = period !== null
    ? (recent === null ? null : recent.filter(i => (i.epss_score ?? 0) >= EPSS_HIGH).length)
    : epssHighAll

  // キーワードごとの該当件数。期間を絞るときは取得済みの一覧から数え、「すべて」は検索 API で数える
  const countFor = useCallback(async (keyword: string): Promise<number> => {
    if (period === null) return (await fetchVulnerabilities({ search: keyword, perPage: 1 })).total
    if (recent === null) throw new Error('期間内の一覧を取得中')
    return recent.filter(i => matchesKeyword(i, keyword)).length
  }, [period, recent])
  const keywordCounts = useKeywordCounts(keywords, countFor)

  return {
    search, period, page, setPage,
    rows, total, totalPages, stats, loading, statsLoading,
    periodTotal, epssHigh,
    keywords, keywordCounts, addKeyword: add, removeKeyword: remove,
    reload, handleSearch, handlePeriod,
  }
}
