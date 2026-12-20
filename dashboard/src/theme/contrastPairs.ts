/** コントラストを検査する、文字色と背景色の組（トークン名から `--color-` を除いたもの）。 */
export interface ContrastPair {
  foreground: string
  background: string
  /** 必要な比（本文は 4.5、大きい文字・部品の境界は 3）。 */
  min: number
}

const SURFACES = ['canvas', 'surface'] as const
// 文字として使う色。どの地・面の上でも読めること
const TEXT_COLORS = [
  'ink', 'ink-muted', 'accent',
  'sev-info', 'sev-notice', 'sev-high', 'sev-alert', 'sev-critical',
  'scan-code', 'scan-secret', 'scan-actions', 'scan-infra', 'scan-crypto',
] as const

export const CONTRAST_PAIRS: readonly ContrastPair[] = SURFACES.flatMap((background) =>
  TEXT_COLORS.map((foreground) => ({ foreground, background, min: 4.5 })),
)
