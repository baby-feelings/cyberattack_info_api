// CODESCAN（自アプリのコード脆弱性診断）関連の API クライアント。

import type { FindingExceptionSummary } from './exceptions'
import { apiFetch, withOperating, type OperatingStatus } from './shared'

// CODESCAN の一覧は、1行が大きい（コードの断片を含む）ため、既定の件数を少なくしている
const CODESCAN_PER_PAGE = 30

export interface CodeFindingOut {
  repo_full_name: string
  file_path: string
  line_start: number
  line_end: number
  rule_id: string
  message: string
  severity: string
  cwe_ids: string[]
  owasp_categories: string[]
  code_snippet: string
  cvss_score: number | null
  cvss_vector: string | null
  // 検知したツール（semgrep / crypto / gitleaks / zizmor / iac）
  tool: string
  detected_at: string
  resolved_at: string | null
  // 例外（受容・誤検知・影響なし。Issue #403）
  exception_key?: string | null
  exception?: FindingExceptionSummary | null
}

export interface CodescanRepoStat {
  repo_full_name: string
  // 対応が必要な件数（例外にした検知を除く）
  count: number
  // 例外（受容・影響なしなど）にした未解決の件数
  excepted_count: number
}

export interface CodescanSeverityStat {
  severity: string
  count: number
}

// 検査の種類ごとの件数（登録された種類は、0 件でも含まれる）
export interface ScanToolStat {
  // 検知の tool 列と同じ識別子（semgrep / crypto / gitleaks / zizmor / iac）
  name: string
  label: string
  description: string
  // 対応が必要な件数（例外を除く）
  count: number
  // 例外にした未解決の件数
  excepted_count: number
}

export interface CodescanStatsResponse {
  // 対応が必要な未解決の総件数（例外を除く）
  total: number
  // 例外にした未解決の総件数
  excepted_total: number
  repos: CodescanRepoStat[]
  severities: CodescanSeverityStat[]
  // 検査の種類別。古い API には無い
  tools?: ScanToolStat[]
}

export interface CodescanListResponse {
  total: number
  page: number
  per_page: number
  data: CodeFindingOut[]
}

export async function fetchCodescanList(params: {
  page?: number
  perPage?: number
  repo?: string | null
  owner?: string | null
  severity?: string | null
  // 検査の種類（semgrep など）。省略・null なら、すべて
  tool?: string | null
  resolved?: boolean | null
  minCvss?: number | null
  operating?: OperatingStatus
  // false なら、例外（受容・影響なし・誤検知）にした検知を除く。省略時は含める（従来どおり）
  includeExcepted?: boolean
  authToken?: string
}): Promise<CodescanListResponse> {
  const p = new URLSearchParams()
  p.set('page', String(params.page ?? 1))
  p.set('per_page', String(params.perPage ?? CODESCAN_PER_PAGE))
  if (params.repo) p.set('repo', params.repo)
  if (params.owner) p.set('owner', params.owner)
  if (params.operating && params.operating !== 'all') p.set('operating', params.operating)
  if (params.severity) p.set('severity', params.severity)
  if (params.tool) p.set('tool', params.tool)
  if (params.includeExcepted === false) p.set('include_excepted', 'false')
  if (params.resolved !== null && params.resolved !== undefined) {
    p.set('resolved', String(params.resolved))
  }
  if (params.minCvss !== null && params.minCvss !== undefined) {
    p.set('min_cvss', String(params.minCvss))
  }
  return apiFetch<CodescanListResponse>(`/api/codescan?${p}`, params.authToken)
}

export async function fetchCodescanStats(
  authToken?: string, operating?: OperatingStatus,
): Promise<CodescanStatsResponse> {
  return apiFetch<CodescanStatsResponse>(withOperating('/api/codescan/stats', operating), authToken)
}
