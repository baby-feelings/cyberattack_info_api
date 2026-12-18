// グラフのツールチップの表示値フォーマッタと、棒グラフの既定の色。
// 部品（.tsx）と分けて置く（部品のファイルに関数・定数を混ぜると、ESLint の react-refresh の警告になる）。

// ツールチップの表示値フォーマッタ（テストで直接検証できるよう名前付き関数として切り出す）
export function formatVendorTooltipValue(value: unknown): [string, string] {
  return [String(value) + ' 件', '件数']
}

// ツールチップの表示値フォーマッタ（テストで直接検証できるよう名前付き関数として切り出す）
export function formatEcosystemTooltipValue(value: unknown): [string, string] {
  return [String(value) + ' 件', '件数']
}

// Recharts の Tooltip formatter は jsdom 上でホバーをシミュレートしてもテストから
// 呼び出されないため、名前付き関数として切り出しテストから直接呼び出す
// （表示内容は不変。dashboard/CLAUDE.md の VendorBarChart と同じパターン）。
export function formatSeverityPieTooltipValue(value: unknown, name: unknown): [string, string] {
  return [String(value) + ' 件', String(name)]
}

export function formatMonthlyBarTooltipValue(value: unknown): [string, string] {
  return [String(value) + ' 件', '件数']
}

// 棒の色の既定のパレット（画面ごとに差し替えられる）
export const DEFAULT_REPO_CHART_COLORS = [
  '#7c3aed', '#0ea5e9', '#22d3ee', '#f59e0b',
  '#f43f5e', '#8b5cf6', '#f97316', '#6366f1',
]

// ツールチップの表示値フォーマッタ（テストで直接検証できるよう名前付き関数として切り出す）
export function formatRepoTooltipValue(value: unknown, name: unknown): [string, string] {
  return [String(value) + ' 件', String(name)]
}
