import type { CSSProperties } from 'react'

/** 色のトークン（tokens.css）の名前。`--color-` を除いたもの。 */
type TokenName =
  | 'accent' | 'ink' | 'ink-muted' | 'surface' | 'line'
  | 'sev-info' | 'sev-notice' | 'sev-high' | 'sev-alert' | 'sev-critical'
  | 'scan-code' | 'scan-secret' | 'scan-actions' | 'scan-infra' | 'scan-crypto'

/** グラフ・図が使う色の対応表。色は、直書きせず、ここからトークン（CSS 変数）で引く。 */
export class ChartPalette {
  /** 重要度の呼び名（画面で使う短い名前）→ トークン */
  private static readonly SEVERITY_TOKENS = {
    info: 'sev-info', notice: 'sev-notice', high: 'sev-high', alert: 'sev-alert',
    critical: 'sev-critical', accent: 'accent', muted: 'ink-muted',
  } as const satisfies Record<string, TokenName>

  /** API の重要度（CRITICAL/HIGH/MEDIUM/LOW）→ 呼び名 */
  private static readonly API_SEVERITY: Record<string, keyof typeof ChartPalette.SEVERITY_TOKENS> = {
    CRITICAL: 'alert', HIGH: 'high', MEDIUM: 'notice', LOW: 'info',
  }

  private static token(name: TokenName): string {
    return `var(--color-${name})`
  }

  /** 呼び名（info/notice/high/alert/critical/accent/muted）から色を返す。 */
  static color(key: keyof typeof ChartPalette.SEVERITY_TOKENS): string {
    return ChartPalette.token(ChartPalette.SEVERITY_TOKENS[key])
  }

  /** API の重要度から色を返す。知らない値（N/A など）は、落ち着いた灰色。 */
  static severity(apiSeverity: string): string {
    return ChartPalette.color(ChartPalette.API_SEVERITY[apiSeverity] ?? 'muted')
  }

  /** 系列（ベンダー・エコシステム・リポジトリなど）の色。重要度と紛れないよう、種類の色を中心にする。 */
  static readonly SERIES: readonly string[] = [
    'accent', 'sev-info', 'scan-secret', 'scan-infra', 'scan-actions', 'scan-code', 'scan-crypto',
    'sev-notice', 'sev-high', 'sev-critical',
  ].map((name) => ChartPalette.token(name as TokenName))

  /** 系列の i 番目の色。足りなくなったら先頭に戻る。 */
  static series(index: number): string {
    return ChartPalette.SERIES[index % ChartPalette.SERIES.length]
  }

  /** 罫線・目盛り・補助の色 */
  static readonly grid = ChartPalette.token('line')
  static readonly tick = ChartPalette.token('ink-muted')
  static readonly muted = ChartPalette.token('ink-muted')

  /** ツールチップの見た目（recharts の contentStyle）。角丸は、ほかと同じ 1 種類。 */
  static readonly tooltipStyle: CSSProperties = {
    background: ChartPalette.token('surface'),
    border: `1px solid ${ChartPalette.token('line')}`,
    borderRadius: 'var(--radius-ui)',
    fontSize: 12,
  }
}
