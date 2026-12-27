// 概要タブの設定。指標の一覧・文言・色・移動先を、このファイルの1か所に置く（画面・クラスには直書きしない）。
import type { TabKey } from '../layout/tabs'

// 移動先（タブと、あれば小タブ）
export interface NavTarget {
  tab: TabKey
  subTab?: string
}

export type OverviewGroup = 'dependency' | 'code' | 'ops'

// count=件数（0が正常）/ percent=達成率（100が正常）
export type MetricUnit = 'count' | 'percent'

export interface MetricDefinition {
  id: string
  label: string
  group: OverviewGroup
  unit: MetricUnit
  target: NavTarget
}

// 並び順どおりに表示する
export const OVERVIEW_METRICS: MetricDefinition[] = [
  { id: 'dep-open', label: '未解決の脆弱性', group: 'dependency', unit: 'count', target: { tab: 'dependencies', subTab: 'scan' } },
  { id: 'dep-overdue', label: '対応期限を超過', group: 'dependency', unit: 'count', target: { tab: 'dependencies', subTab: 'sla' } },
  { id: 'dep-eol', label: '言語の期限切れ間近・要件未満', group: 'dependency', unit: 'count', target: { tab: 'dependencies', subTab: 'runtimes' } },
  { id: 'dep-images', label: '対応が必要な Docker イメージ', group: 'dependency', unit: 'count', target: { tab: 'dependencies', subTab: 'images' } },
  { id: 'dep-alerts', label: 'Dependabot のアラート', group: 'dependency', unit: 'count', target: { tab: 'dependencies', subTab: 'alerts' } },
  { id: 'code-open', label: '未解決の指摘', group: 'code', unit: 'count', target: { tab: 'code', subTab: 'scan' } },
  { id: 'code-alerts', label: 'コード・シークレットのアラート', group: 'code', unit: 'count', target: { tab: 'code', subTab: 'alerts' } },
  { id: 'code-audit', label: 'リポジトリ設定の達成率', group: 'code', unit: 'percent', target: { tab: 'code', subTab: 'audit' } },
  { id: 'ops-sites', label: '問題のある公開サイト', group: 'ops', unit: 'count', target: { tab: 'ops' } },
]

export const OVERVIEW_GROUP_LABEL: Record<OverviewGroup, string> = {
  dependency: '依存ライブラリ',
  code: 'コードと設定',
  ops: '運用',
}

// 達成率が、この値以上なら正常
export const PERCENT_OK_AT = 100

// 概要の対象。運用停止中のアプリは数えない
export const OVERVIEW_OPERATING = 'active' as const

// 「サポート期限・公開の要件で対応が必要」として数える状態
export const OVERVIEW_EOL_STATES: readonly string[] = ['below_requirement', 'eol', 'eol_soon']

export type MetricState = 'ok' | 'warn' | 'unknown'

export const METRIC_STATE_CLASS: Record<MetricState, { value: string; border: string }> = {
  ok: { value: 'text-accent', border: 'border-accent/50' },
  warn: { value: 'text-sev-notice', border: 'border-sev-notice/60' },
  unknown: { value: 'text-ink-muted', border: 'border-line' },
}

export const OVERVIEW_TEXT = {
  heading: '概要 — いま対応が必要なもの',
  reload: '概要を再読み込み',
  subtitle: '運用中のアプリだけを数えています。押すと、詳細の画面へ移ります',
  loginDescription: 'ログインすると、あなたのリポジトリの、対応が必要な件数をまとめて確認できます',
  unknown: '不明',
  unitCount: '件',
  unitPercent: '%',
  loading: '集計中',
  lockedNote: 'ログインすると、運用中のアプリの、対応が必要な件数が、ここに並びます（見本）',
} as const

// ── 今朝の予報・重要度の帯・新しい脅威 ──────────────────────────────

// 予報・帯の「重大」に数える重要度（依存ライブラリの CRITICAL・HIGH と、コードと設定の ERROR）
// 予報側がすでに取得している出所と、同じ値を使う指標の id（同じ API を二重に取らない）
export const SHARED_METRIC_IDS = ['dep-open', 'dep-overdue', 'code-open'] as const

export const SEVERE_SEVERITIES = { depscan: ['CRITICAL', 'HIGH'], codescan: ['ERROR'] } as const

export type LadderTone = 'info' | 'notice' | 'alert' | 'critical'

// 重要度の帯。弱い順に並べる。exploited は「CISA KEV に掲載された（悪用が確認された）」件数
export interface LadderBandDefinition {
  key: string
  label: string
  tone: LadderTone
  severities?: { depscan: readonly string[]; codescan: readonly string[] }
  exploited?: true
}
export const LADDER_BANDS: readonly LadderBandDefinition[] = [
  { key: 'info', label: '情報', tone: 'info', severities: { depscan: ['LOW'], codescan: ['INFO'] } },
  { key: 'notice', label: '警告', tone: 'notice', severities: { depscan: ['MEDIUM'], codescan: ['WARNING'] } },
  { key: 'alert', label: '重大', tone: 'alert', severities: SEVERE_SEVERITIES },
  { key: 'exploited', label: '悪用確認済み', tone: 'critical', exploited: true },
]

// 帯の色（文字・枠）。Tailwind が拾えるよう、クラスは完全な形で書く
export const LADDER_TONE_CLASS: Record<LadderTone, { value: string; border: string }> = {
  info: { value: 'text-sev-info', border: 'border-sev-info/40' },
  notice: { value: 'text-sev-notice', border: 'border-sev-notice/40' },
  alert: { value: 'text-sev-alert', border: 'border-sev-alert/40' },
  critical: { value: 'text-sev-critical', border: 'border-sev-critical/40' },
}

export type ForecastTone = 'ok' | 'unknown' | 'attention'

// 予報の 1 文の色。0 件は落ち着いた強調（緑）、1 件以上は重大の色、不明は補助色
export const FORECAST_TONE_CLASS: Record<ForecastTone, string> = {
  ok: 'text-accent',
  attention: 'text-sev-alert',
  unknown: 'text-ink-muted',
}

// 「新しい脅威」（CISA KEV の直近）の期間と、出す件数の上限
export const RECENT_DAYS = 7
export const RECENT_LIMIT = 5

// 予報の動き（最初に 1 度だけ打たれるように出す）を、1 度だけにするための保存先のキー
export const FORECAST_ONCE_KEY = 'forecast-typed'

export const FORECAST_TEXT = {
  heading: '今朝の予報',
  none: 'いま対応が必要なものはありません',
  some: (total: number) => `いま対応が必要: ${total} 件`,
  unknown: '一部の件数を取得できていません',
  basis: '数え方: 未解決の重大（例外を除く）と、対応期限を超えたものの合計',
  partial: '数え方: 未解決の重大と期限超過の合計。取得できなかった分は含みません',
} as const

export const LADDER_TEXT = {
  heading: '重要度の内訳',
  unit: '件',
  unknown: '不明',
  note: '運用中のアプリの未解決（例外を除く）。悪用確認済みは、CISA KEV に載った CVE を持つもの',
} as const

export const THREATS_TEXT = {
  heading: `新しい脅威（直近 ${RECENT_DAYS} 日・CISA KEV）`,
  none: '直近に追加された脅威はありません',
  unavailable: '取得できませんでした',
} as const
