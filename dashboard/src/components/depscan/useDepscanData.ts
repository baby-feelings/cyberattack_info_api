import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  fetchAllDepscanFindings, fetchDepscanStats, fetchCrawlerLogs,
  type DependencyFindingOut, type DepscanStatsResponse,
} from '../../api/client'
import {
  ownerOf, groupFindings, type FindingGroup, groupBestSeverityRank, groupLatestDetectedAt,
} from './grouping'
import { summarizeRepos } from './repoSummary'
import type { DepscanSort } from './DepscanSortSelector'
import { useFetched } from '../../hooks/useFetched'
import { countBySeverity } from '../shared/countBySeverity'
import { useFindingFilters } from '../shared/useFindingFilters'

const PER_PAGE = 30
// 取得前の既定値（毎回、新しい配列にすると、集計のたびに再計算されるため、1つに決める）
const NO_FINDINGS: DependencyFindingOut[] = []
// 新しいDEPSCANクロールが完了していないかを確認する間隔（ミリ秒）
const UPDATE_CHECK_INTERVAL_MS = 120000

// DepscanPanel のデータ取得・ポーリング・フィルタ状態管理ロジックを切り出したカスタムフック。
// DepscanPanel 本体は UI レンダリングに専念させる（Separation of Concerns）。
// ポーリング間隔・フィルタ条件・表示内容（挙動）はDepscanPanelから移植前と変更していない。
//
// authToken 指定時（GitHubログイン経由）は、サーバー側でログインユーザー本人が
// 所有するリポジトリのみに強制的に絞り込まれる（オーナーフィルターは実質不要になる）
export function useDepscanData(authToken?: string) {
  // 絞り込み条件とページは、CODESCAN と共通の部品
  const {
    severity, showExcepted, operating, selectedRepo, page, setPage,
    handleSev, handleOperating, handleRepo, toggleShowExcepted,
  } = useFindingFilters()
  const [owner, setOwner] = useState<string | null>(null)
  const [showResolved, setShowResolved] = useState(false)
  // 並び順。既定は重要度順。検知日順のときは、検知日ごとの区切りを出す
  const [sortBy, setSortBy] = useState<DepscanSort>('severity')
  const [newDataAvailable, setNewDataAvailable] = useState(false)
  // 再読み込みのボタンを押すたびに増やし、取り直す
  const [attempt, setAttempt] = useState(0)
  // 表示中データの基準となる、最後に確認した最新クロールログID
  // （ポーリング用 effect から常に最新値を読めるよう state ではなく ref で持つ）
  const lastSeenLogIdRef = useRef<number | null>(null)

  // 直近成功した DEPSCAN クロールログの ID を取得する（取得失敗時は null）
  const fetchLatestLogId = useCallback(async (): Promise<number | null> => {
    try {
      const logs = await fetchCrawlerLogs({ crawlerType: 'DEPSCAN', status: 'success', limit: 1 })
      return logs[0]?.id ?? null
    } catch {
      return null
    }
  }, [])

  // 取得関数は、条件が変わると別の関数になり、useFetched が取り直す（取得中の表示も、ここから導く）
  const fetchAll = useCallback(async () => {
    try {
      const [all, st] = await Promise.all([
        fetchAllDepscanFindings({
          owner, severity, resolved: showResolved ? null : false, operating,
          includeExcepted: showExcepted, authToken,
        }),
        fetchDepscanStats(authToken, operating),
      ])
      return { findings: all, stats: st }
    } finally {
      // 表示したデータの基準として、この時点の最新クロールログIDを記録する（取得に失敗しても記録する）
      void fetchLatestLogId().then(id => {
        lastSeenLogIdRef.current = id
        setNewDataAvailable(false)
      })
    }
  }, [owner, severity, showResolved, operating, showExcepted, authToken, fetchLatestLogId])
  const { data: loaded, loading } = useFetched<{ findings: DependencyFindingOut[]; stats: DepscanStatsResponse }>(
    fetchAll, attempt,
  )
  const findings = loaded?.findings ?? NO_FINDINGS
  const stats = loaded?.stats ?? null

  // 現在の条件のまま取り直す（再読み込みのボタン・例外の変更後）
  const reload = useCallback(() => setAttempt(n => n + 1), [])

  // 定期的に新しい DEPSCAN クロールが完了していないか確認し、あればバナーで通知する
  // （バックグラウンドで自動更新はせず、ユーザーが更新ボタンを押すまで表示は変えない）
  useEffect(() => {
    const interval = setInterval(async () => {
      const latestId = await fetchLatestLogId()
      if (
        latestId !== null
        && lastSeenLogIdRef.current !== null
        && latestId !== lastSeenLogIdRef.current
      ) {
        setNewDataAvailable(true)
      }
    }, UPDATE_CHECK_INTERVAL_MS)
    return () => clearInterval(interval)
  }, [fetchLatestLogId])

  // オーナー一覧は stats.repos（未解決分の全リポジトリ）から動的に導出する。
  // 表示されるのは DB に保存済み＝DEPSCAN が GITHUB_TOKEN の権限内で実際に
  // スキャンしたリポジトリのみ（現状は GITHUB_USERNAME=baby-feelings が
  // 所有するリポジトリだけ）。運用者が意図的に監視対象アカウントを増やした
  // 場合のみボタンが増える設計で、無関係な第三者のデータが混ざることはない。
  const owners = useMemo(() => {
    const set = new Set((stats?.repos ?? []).map(r => ownerOf(r.repo_full_name)))
    return Array.from(set).sort()
  }, [stats])

  // 左のアプリ一覧（対応が必要なアプリが上）。絞り込み条件の変更で選択中のアプリが一覧から
  // 消えた場合は、選択を「すべてのアプリ」に戻す
  const repos = useMemo(() => summarizeRepos(findings), [findings])
  const activeRepo = repos.some(r => r.repo === selectedRepo) ? selectedRepo : null

  // パッケージ×バージョン単位に集約する。重要度順は「重大度が高い順・検知が新しい順」、
  // 検知日順は「検知が新しい順（同じ日は重大度が高い順）」
  const groups = useMemo(() => {
    const target = activeRepo ? findings.filter(f => f.repo_full_name === activeRepo) : findings
    const g = groupFindings(target)
    const byDate = (a: FindingGroup, b: FindingGroup) =>
      groupLatestDetectedAt(b).localeCompare(groupLatestDetectedAt(a))
    const bySeverity = (a: FindingGroup, b: FindingGroup) =>
      groupBestSeverityRank(a) - groupBestSeverityRank(b)
    g.sort(sortBy === 'date'
      ? (a, b) => byDate(a, b) || bySeverity(a, b)
      : (a, b) => bySeverity(a, b) || byDate(a, b))
    return g
  }, [findings, activeRepo, sortBy])

  function handleOwner(o: string) {
    setOwner(o === 'ALL' ? null : o)
    setPage(1)
  }

  function handleSort(sort: DepscanSort) {
    setSortBy(sort)
    setPage(1)
  }

  function toggleShowResolved() {
    setShowResolved(v => !v)
    setPage(1)
  }

  const totalPages = Math.ceil(groups.length / PER_PAGE)
  const pageGroups = groups.slice((page - 1) * PER_PAGE, page * PER_PAGE)

  const critCount = countBySeverity(stats?.severities, 'CRITICAL')
  const highCount = countBySeverity(stats?.severities, 'HIGH')

  return {
    owner, severity, showResolved, showExcepted, operating, sortBy, handleSort, page, setPage,
    findings, stats, loading, newDataAvailable,
    reload, handleOwner, handleSev, handleOperating, toggleShowResolved, toggleShowExcepted,
    owners, groups, totalPages, pageGroups, critCount, highCount,
    repos, activeRepo, handleRepo,
  }
}
