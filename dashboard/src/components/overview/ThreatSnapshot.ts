import type { CodescanStatsResponse, DepscanStatsResponse, VulnerabilityOut } from '../../api/client'
import { Forecast } from './Forecast'
import {
  LADDER_BANDS, RECENT_LIMIT, SEVERE_SEVERITIES, type LadderTone,
} from './overviewConfig'

// 取得した元のデータ。取得できなかったものは null
export interface SnapshotInput {
  depscan: DepscanStatsResponse | null
  codescan: CodescanStatsResponse | null
  // 対応期限（SLA）を超えた件数
  overdue: number | null
  // 直近の CISA KEV
  recent: VulnerabilityOut[] | null
}

export interface LadderBandView {
  key: string
  label: string
  tone: LadderTone
  // null は「取得できなかった」
  count: number | null
}

// 指定した重要度の件数の合計
function sumSeverities(stats: { severities: { severity: string; count: number }[] }, names: readonly string[]): number {
  return stats.severities.filter((s) => names.includes(s.severity)).reduce((sum, s) => sum + s.count, 0)
}

// 概要の「いま」を、取得した元のデータから組み立てる。判定は、ここに集める（画面は、結果を描くだけ）
export class ThreatSnapshot {
  private readonly input: SnapshotInput

  constructor(input: SnapshotInput) {
    this.input = input
  }

  // 重要度の 4 段。必要な出所のどちらかが取得できていなければ、その段は null
  ladder(): LadderBandView[] {
    const { depscan, codescan } = this.input
    return LADDER_BANDS.map((band) => {
      let count: number | null = null
      if (band.exploited) {
        count = depscan ? depscan.exploited_count ?? 0 : null
      } else if (band.severities && depscan && codescan) {
        count = sumSeverities(depscan, band.severities.depscan) + sumSeverities(codescan, band.severities.codescan)
      }
      return { key: band.key, label: band.label, tone: band.tone, count }
    })
  }

  // 今朝の予報: 未解決の重大（依存・コード）と、期限切れの合計
  forecast(): Forecast {
    const { depscan, codescan, overdue } = this.input
    return new Forecast([
      { id: 'dep-severe', label: '依存ライブラリの重大', value: depscan ? sumSeverities(depscan, SEVERE_SEVERITIES.depscan) : null },
      { id: 'code-severe', label: 'コードと設定の重大', value: codescan ? sumSeverities(codescan, SEVERE_SEVERITIES.codescan) : null },
      { id: 'sla-overdue', label: '対応期限の超過', value: overdue },
    ])
  }

  // 概要の指標カードへ渡す値。予報と同じ出所なので、ここから渡して二重に取得しない
  sharedMetrics(): Record<string, number | null> {
    const { depscan, codescan, overdue } = this.input
    return {
      'dep-open': depscan ? depscan.total : null,
      'dep-overdue': overdue,
      'code-open': codescan ? codescan.total : null,
    }
  }

  // 新しい脅威（追加日の新しい順。上限まで）。取得できなければ null
  threats(): VulnerabilityOut[] | null {
    if (this.input.recent === null) return null
    return [...this.input.recent]
      .sort((a, b) => b.date_added.localeCompare(a.date_added))
      .slice(0, RECENT_LIMIT)
  }
}
