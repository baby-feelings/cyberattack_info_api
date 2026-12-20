import type { DependencyFindingOut } from '../../api/client'
import { ChartPalette } from '../../theme/chartColors'

// 深刻度バッジのスタイル（OSV と同じ CRITICAL/HIGH/MEDIUM/LOW 表記）
export const SEVERITY_CLS: Record<string, string> = {
  CRITICAL: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30',
  HIGH:     'bg-sev-high/15 text-sev-high border-sev-high/30',
  MEDIUM:   'bg-sev-notice/15 text-sev-notice border-sev-notice/30',
  LOW:      'bg-sev-info/15 text-sev-info border-sev-info/30',
}

export const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: ChartPalette.severity('CRITICAL'),
  HIGH:     ChartPalette.severity('HIGH'),
  MEDIUM:   ChartPalette.severity('MEDIUM'),
  LOW:      ChartPalette.severity('LOW'),
  'N/A':    ChartPalette.severity('N/A'),
}

const SEVERITY_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

export function severityRank(severity: string | null): number {
  return SEVERITY_ORDER[severity ?? ''] ?? 4
}

// リポジトリ full_name（"owner/repo"）からオーナー名部分を取り出す
export function ownerOf(repoFullName: string): string {
  return repoFullName.split('/')[0] ?? repoFullName
}

// サーバーは「パッケージ×CVE」単位で1件返すため、同一パッケージ・同一バージョンの
// 複数CVEを1グループに集約する（Slack通知・GitHub Issue自動起票と同じ考え方）。
export interface FindingGroup {
  repo_full_name: string
  package_name: string
  installed_version: string
  findings: DependencyFindingOut[]
}

export function groupFindings(data: DependencyFindingOut[]): FindingGroup[] {
  const map = new Map<string, FindingGroup>()
  for (const f of data) {
    const key = `${f.repo_full_name}|${f.package_name}|${f.installed_version}`
    let g = map.get(key)
    if (!g) {
      g = {
        repo_full_name: f.repo_full_name,
        package_name: f.package_name,
        installed_version: f.installed_version,
        findings: [],
      }
      map.set(key, g)
    }
    g.findings.push(f)
  }
  return Array.from(map.values())
}

export function groupBestSeverityRank(g: FindingGroup): number {
  return Math.min(...g.findings.map(f => severityRank(f.severity)))
}

export function groupLatestDetectedAt(g: FindingGroup): string {
  return g.findings.reduce((max, f) => (f.detected_at > max ? f.detected_at : max), g.findings[0].detected_at)
}

export function groupIsResolved(g: FindingGroup): boolean {
  return g.findings.every(f => f.resolved_at)
}

export function groupFixedVersions(g: FindingGroup): string[] {
  const set = new Set<string>()
  for (const f of g.findings) {
    for (const v of f.fixed_versions) set.add(v)
  }
  return Array.from(set).sort()
}

// 到達可能性はグループ内で本来一致するはずだが（同一パッケージのため）、
// データ不整合時に備え「より情報価値の高い」ものを優先する
// （reachable > unreachable > unknown の順。未確認の脆弱性を見落とさないため）
const REACHABILITY_PRIORITY: Record<string, number> = { reachable: 0, unreachable: 1, unknown: 2 }

export function groupReachability(g: FindingGroup): string | null {
  let best: string | null = null
  let bestRank = Number.POSITIVE_INFINITY
  for (const f of g.findings) {
    if (!f.reachability) continue
    const rank = REACHABILITY_PRIORITY[f.reachability] ?? 3
    if (rank < bestRank) {
      bestRank = rank
      best = f.reachability
    }
  }
  return best
}
