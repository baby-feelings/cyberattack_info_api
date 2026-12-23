import { ChartPalette } from '../../theme/chartColors'
import { TONE_CLS } from './tones'

// 重要度（CRITICAL/HIGH/MEDIUM/LOW）の配色。OSV と DEPSCAN で共通
export const SEVERITY_CLS: Record<string, string> = {
  CRITICAL: TONE_CLS.alert,
  HIGH: TONE_CLS.high,
  MEDIUM: TONE_CLS.notice,
  LOW: TONE_CLS.info,
}

// 重要度別グラフの色
export const SEVERITY_COLORS: Record<string, string> = Object.fromEntries(
  ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'N/A'].map(s => [s, ChartPalette.severity(s)]),
)
