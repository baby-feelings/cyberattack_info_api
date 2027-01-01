// 脆弱性への対応状況（SLA・MTTR。Issue #404）関連の API クライアント。
// 検知から解決までの日数を測り、重要度ごとの対応期限を超えたものを取得する（バックエンドの /api/sla）。

import { apiFetch, type OperatingStatus } from './shared'

// 適用中の対応期限（検知から解決までの目標日数）
interface SlaPolicyOut {
  critical_days: number
  high_days: number
  medium_days: number
  // CISA KEV 掲載済みは、重要度によらずこの日数に短縮される
  kev_days: number
  // 影響判断の期限（時間）。CRITICAL と KEV 掲載済みが対象（Issue #708）
  triage_hours: number
  // 期限の計算から外している OSV ID（受容した検知）
  excluded_osv_ids: string[]
}

interface SlaSummary {
  open_with_deadline: number
  overdue: number
  // 影響判断の期限を超えた件数（未解決で、例外の登録も無いもの）
  triage_overdue: number
  resolved: number
  // 平均対応日数（検知から解決まで）。解決が0件なら null
  mttr_days: number | null
  // 対応日数の中央値（長期の放置に引かれない典型値）。解決が0件なら null
  median_days: number | null
}

// 未解決の検知の、検知からの経過日数の区分
interface SlaAgingBucket {
  label: string
  count: number
}

interface SlaAging {
  buckets: SlaAgingBucket[]
  // 最も長い未解決の経過日数。未解決が0件なら null
  oldest_days: number | null
}

// 検証合格率: 解決した検知が再発しなかった割合
interface SlaVerification {
  passed: number
  failed: number
  // 合格率（%）。対象が0件なら null
  pass_rate: number | null
}

interface SlaSeverityStat {
  severity: string
  // 期限なし（LOW・不明）は null
  deadline_days: number | null
  open: number
  overdue: number
  resolved: number
  mttr_days: number | null
}

interface SlaRepoStat {
  repo_full_name: string
  open: number
  overdue: number
  resolved: number
  mttr_days: number | null
}

interface SlaOverdueItem {
  repo_full_name: string
  package_name: string
  installed_version: string
  osv_id: string
  severity: string | null
  is_kev: boolean
  is_malicious: boolean
  detected_at: string
  deadline_days: number
  due_at: string
  overdue_days: number
}

// 影響判断の期限を超えている検知（解決も例外の登録も無い CRITICAL・KEV）
interface SlaTriageItem {
  repo_full_name: string
  package_name: string
  installed_version: string
  osv_id: string
  severity: string | null
  is_kev: boolean
  detected_at: string
  triage_hours: number
  due_at: string
  overdue_hours: number
}

export interface SlaReport {
  generated_at: string
  // MTTR を集計する、解決済みの期間（日）
  mttr_window_days: number
  policy: SlaPolicyOut
  summary: SlaSummary
  aging: SlaAging
  verification: SlaVerification
  by_severity: SlaSeverityStat[]
  by_repo: SlaRepoStat[]
  overdue: SlaOverdueItem[]
  triage_overdue: SlaTriageItem[]
}

export async function fetchSlaReport(
  authToken?: string, operating?: OperatingStatus,
): Promise<SlaReport> {
  const query = operating && operating !== 'all' ? `?operating=${operating}` : ''
  return apiFetch<SlaReport>(`/api/sla${query}`, authToken)
}
