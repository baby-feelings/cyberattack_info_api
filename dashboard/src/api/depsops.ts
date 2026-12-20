// DEPSOPS（Dependabot PR 自動運用の判定履歴）関連の API クライアント。

import { DEFAULT_PER_PAGE, apiFetch, withOperating, type OperatingStatus } from './shared'

export interface DependabotPrLogOut {
  repo_full_name: string
  pr_number: number
  title: string
  action: 'merged' | 'flagged'
  reason: string | null
  is_security_update: boolean | null
  compatibility_badge_url: string | null
  // リポジトリの公開範囲（旧レコードで未取得なら null）
  repo_visibility: 'public' | 'private' | null
  processed_at: string
}

export interface DepsOpsListResponse {
  total: number
  page: number
  per_page: number
  data: DependabotPrLogOut[]
}

export async function fetchDepsOpsList(params: {
  page?: number
  perPage?: number
  repo?: string | null
  action?: 'merged' | 'flagged' | null
  // true なら、PR ごとの最新の判定1行だけを取得する（action は、その最新の状態で絞られる）
  latestOnly?: boolean
  operating?: OperatingStatus
  // GitHub ログインのセッショントークン。リポジトリ名・PR タイトルを返すため、公開キーでは取得できない（Issue #737）
  authToken?: string
}): Promise<DepsOpsListResponse> {
  const p = new URLSearchParams()
  p.set('page', String(params.page ?? 1))
  p.set('per_page', String(params.perPage ?? DEFAULT_PER_PAGE))
  if (params.repo) p.set('repo', params.repo)
  if (params.action) p.set('action', params.action)
  if (params.latestOnly) p.set('latest_only', 'true')
  if (params.operating && params.operating !== 'all') p.set('operating', params.operating)
  return apiFetch<DepsOpsListResponse>(`/api/depsops?${p}`, params.authToken)
}

export interface DepsOpsRepoStat {
  repo_full_name: string
  count: number
}

export interface DepsOpsStatsResponse {
  repos: DepsOpsRepoStat[]
}

// リポジトリ別の未解決PR件数（棒グラフ表示用）。以前はページングしながら
// 全件（2000件超）をクライアントに転送して集計していたが、履歴が増えるたびに
// 往復回数が増えて表示が遅くなっていた（10秒近くかかっていた）ため、
// 「(repo, pr_number) ごとの最新状態のみ数える」集計自体をサーバー側（SQL の
// ROW_NUMBER()）に移し、1回のリクエストで済むようにした
export async function fetchDepsOpsStats(
  operating?: OperatingStatus, authToken?: string,
): Promise<DepsOpsStatsResponse> {
  return apiFetch<DepsOpsStatsResponse>(withOperating('/api/depsops/stats', operating), authToken)
}
