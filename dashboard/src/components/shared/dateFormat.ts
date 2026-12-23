// 日時の表示。ロケールと書式を、ここに1か所だけ置く（画面ごとに書かない）

// 日時・相対時間の表示ロケール。タイムゾーンは、閲覧者のブラウザの設定に従う（固定しない）
export const DISPLAY_LOCALE = 'ja-JP'

// 一覧の行の日付（例: 2026年12月24日）
export function formatRowDate(date: string): string {
  return new Date(date).toLocaleDateString(DISPLAY_LOCALE, { year: 'numeric', month: 'short', day: 'numeric' })
}

// 補足に添える短い日付（例: 2026/12/24）
export function formatNumericDate(date: string): string {
  return new Date(date).toLocaleDateString(DISPLAY_LOCALE, { year: 'numeric', month: 'numeric', day: 'numeric' })
}

// 時刻（例: 7:04:35）
export function formatTime(date: Date): string {
  return date.toLocaleTimeString(DISPLAY_LOCALE)
}
