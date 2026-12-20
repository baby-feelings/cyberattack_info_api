import { useCallback, useState } from 'react'
import {
  fetchDepsOpsList, fetchDepsOpsStats, type DependabotPrLogOut, type DepsOpsListResponse,
  type DepsOpsRepoStat, type DepsOpsStatsResponse, type OperatingStatus,
} from '../../api/client'
import { useFetched } from '../../hooks/useFetched'
import { DEFAULT_ACTION, PER_PAGE, type ActionFilter } from './dependabotOpsConfig'

// 取得前の既定値（毎回、新しい配列にして、再描画のたびに別物と見なされないようにする）
const NO_ITEMS: DependabotPrLogOut[] = []
const NO_STATS: DepsOpsRepoStat[] = []

// Dependabot 運用状況の取得と、絞り込み・ページの状態（画面は、これを読んで描くだけ）
// authToken: GitHub ログインのセッショントークン（Issue #737: 公開キーでは取得できないため必須）
export function useDependabotOps(authToken?: string) {
  const [action, setAction] = useState<ActionFilter>(DEFAULT_ACTION)
  // 初期表示は運用中のみ（運用停止中のアプリのPRに埋もれず、運用中のものを見やすくするため）
  const [operating, setOperating] = useState<OperatingStatus>('active')
  const [page, setPage] = useState(1)
  // 再読み込みのボタンを押すたびに増やし、表とアプリ別の件数を取り直す
  const [attempt, setAttempt] = useState(0)

  // 表（絞り込み・ページ）とアプリ別の件数は独立して取得する。取得関数は、条件が変わると別の関数になり、
  // useFetched が取り直す（取得中の表示も、ここから導く）
  const fetchTable = useCallback(() => fetchDepsOpsList({
    page, perPage: PER_PAGE, action: action === 'ALL' ? null : action, operating,
    // 同じ PR の古い判定の行（例: 以前は要確認だったが、のちにマージ済み）を出さない
    latestOnly: true, authToken,
  }), [action, page, operating, authToken])
  const fetchStats = useCallback(() => fetchDepsOpsStats(operating, authToken), [operating, authToken])
  const { data: table, loading } = useFetched<DepsOpsListResponse>(fetchTable, attempt)
  const { data: statsRes, loading: statsLoading } = useFetched<DepsOpsStatsResponse>(fetchStats, attempt)
  const items = table?.data ?? NO_ITEMS
  const total = table?.total ?? 0
  const repoStats = statsRes?.repos ?? NO_STATS

  // 現在の条件のまま、表と、アプリ別の件数を取り直す（再読み込みのボタン）
  const reload = useCallback(() => setAttempt(n => n + 1), [])

  function handleOperating(op: OperatingStatus) {
    setOperating(op)
    setPage(1)
  }

  function handleAction(act: ActionFilter) {
    setAction(act)
    setPage(1)
  }

  return {
    action, operating, page, setPage, total, items, loading, repoStats, statsLoading,
    totalPages: Math.ceil(total / PER_PAGE),
    handleOperating, handleAction, reload,
  }
}
