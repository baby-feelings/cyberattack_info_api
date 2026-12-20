// CODESCAN（検知）の画面の、文言・色・既定値（画面は、これを読んで描くだけ）
export const SEVERITY_CLS: Record<string, string> = {
  ERROR: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30',
  WARNING: 'bg-sev-notice/15 text-sev-notice border-sev-notice/30',
  INFO: 'bg-sev-info/15 text-sev-info border-sev-info/30',
}

// 検査の種類ごとの色。重要度の色（赤・黄・青）と別系統で、一覧のバッジと帯の点にそろえて使う。
// Tailwind はクラス名を文字列として拾うため、動的に組み立てず、ここに書き並べる
export interface ToolStyle {
  // 一覧の行の小さなバッジ
  badge: string
  // 帯の点
  dot: string
}
export const TOOL_STYLE: Record<string, ToolStyle> = {
  semgrep: { badge: 'bg-scan-code/15 text-scan-code border-scan-code/30', dot: 'bg-scan-code' },
  crypto: { badge: 'bg-scan-crypto/15 text-scan-crypto border-scan-crypto/30', dot: 'bg-scan-crypto' },
  gitleaks: { badge: 'bg-scan-secret/15 text-scan-secret border-scan-secret/30', dot: 'bg-scan-secret' },
  zizmor: { badge: 'bg-scan-actions/15 text-scan-actions border-scan-actions/30', dot: 'bg-scan-actions' },
  iac: { badge: 'bg-scan-infra/15 text-scan-infra border-scan-infra/30', dot: 'bg-scan-infra' },
}
// 未登録の種類は、名前のまま地味な色で出す
export const UNKNOWN_TOOL_STYLE: ToolStyle = { badge: 'bg-line/40 text-ink-muted border-line', dot: 'bg-ink-muted' }

// 一覧の行のバッジの表示名（帯は、API が返す label を使う）
export const TOOL_BADGE_LABELS: Record<string, string> = {
  semgrep: 'Semgrep', crypto: '暗号', gitleaks: 'Gitleaks', zizmor: 'Zizmor', iac: 'インフラ設定',
}

export const SEVERITIES = ['ALL', 'ERROR', 'WARNING', 'INFO']

// 重要度の表示ラベル。ERRORはシステムエラーと紛らわしいため日本語表記にする
export const SEVERITY_LABELS: Record<string, string> = {
  ERROR: '重大',
  WARNING: '警告',
  INFO: '情報',
}

// 解決状態の絞り込み（未解決・解決済み・全件）
export const RESOLVED_OPTIONS: { label: string; value: boolean | null }[] = [
  { label: '未解決', value: false },
  { label: '解決済み', value: true },
  { label: '全件', value: null },
]

export const TH = 'text-left text-xs font-semibold text-ink-muted pb-2 pr-3'

export const CODESCAN_TEXT = {
  title: 'コードと設定の検査',
  reload: '再読み込み',
  // CVSSはベストエフォート推定であることを明記（Issue #203の要件）
  note:
    '自アプリのコードと設定を、上の種類ごとに検査します。'
    + 'CVSSスコアは検知結果（重要度・CWE）からのベストエフォート推定値で、正式なCVSS評価に代わるものではありません'
    + '（7.0以上は赤バッジで強調。Zizmor・インフラ設定の検知にはCVSSが付きません）。',
  // 検査の種類の帯
  toolStripLabel: '検査の種類',
  toolZero: '範囲内で 0 件',
  toolExcepted: (count: number) => `例外 ${count} 件`,
  // 0 件は「この検査の範囲内の結果」であり、安全の証明ではない。TLS の設定・証明書チェーンは、この検査の対象外
  scopeNote:
    '0 件は、各検査の範囲内の結果で、安全の証明ではありません。'
    + 'サーバーの TLS 設定や証明書チェーンは、この検査の対象外です。',
  filtering: (label: string) => `絞り込み: ${label}`,
  clearFilter: '絞り込みを解除',
  charts: 'グラフ（リポジトリ別）',
  resolvedGroup: '状態フィルター',
  resolvedLabel: '状態:',
  actionCriteria: '重大',
  excepted: (count: number, showExcepted: boolean) =>
    `例外（受容・影響なし など）に登録した未解決の ${count} 件は、「対応が必要」の件数には`
    + `含めていません。${showExcepted
      ? '一覧にも表示しています（「例外を含む」を外すと隠せます）。'
      : '一覧は非表示です（「例外を含む」で表示できます）。'}`
    + 'グラフと左のアプリ一覧では、灰色の「例外」として併記しています。',
  emptyHidden: (count: number) => `対応が必要なコード脆弱性はありません（例外 ${count} 件は非表示）`,
  empty: '該当するコード脆弱性はありません',
  tableLabel: 'コード脆弱性一覧',
  columns: {
    severity: '重要度', cvss: 'CVSS', repo: 'リポジトリ', file: 'ファイル:行', rule: 'ルール', detected: '検知日',
  },
} as const
