// 「態勢」タブの設定。文言・配色を、ここに1か所だけ置く（コンポーネントに直書きしない）。
// 点検項目の名前・直し方は、ここに持たない（API が返す `label`・`fix` を使う）。

import type { AuditStatusKind } from './model/AuditStatus'

// シークレットの失効・ローテーションの手順書（公開リポジトリの docs/secret-rotation.md）。
// API 側の通知（app/core/notifications/dashboard_links.py の SECRET_ROTATION_GUIDE_URL）と同じ場所
export const SECRET_ROTATION_GUIDE_URL =
  'https://github.com/baby-feelings/cyberattack_info_api/blob/main/docs/secret-rotation.md'

// ── 文言 ───────────────────────────────────────────────────────

export const POSTURE_TEXT = {
  // 取得に失敗したが、理由を読み取れないときの文言
  fetchFailed: '取得できませんでした',
  loginDescription: 'ログインすると、自分のリポジトリのアラート・設定の監査・外形監視の結果を閲覧できます',
  retry: '再試行',
  // セッションが無効・期限切れのとき。同じトークンで再試行しても失敗するため、再ログインを案内する
  sessionExpired: 'ログインの有効期限が切れました。もう一度ログインしてください。',
  relogin: 'GitHubで再ログイン',
  loadFailed: '読み込めませんでした',
  loading: '読み込み中',
  all: 'すべて',
  // 運用状態の区画（運用中は常に表示、運用停止中は折りたたみ。開いたときに初めて取得する）
  groups: {
    active: '運用中',
    inactive: '運用停止中',
    inactiveHint: '運用を止めたアプリ。開くと取得します',
    close: '閉じる',
  },
  summary: {
    openAlerts: 'アラート（未対応）',
    auditRate: '設定の達成率（%）',
    siteIssues: '外形監視の問題',
    unknownPrefix: '取得できなかった項目:',
  },
  // 3つの取得元の名前（見出しの「取得できなかった項目」に出す）
  sources: { alerts: 'アラート', audit: '設定の監査', sites: '外形監視' },
  audit: {
    title: 'リポジトリ × 点検項目',
    repoColumn: 'リポジトリ',
    onlyIssues: '改善が必要なものだけ',
    search: 'リポジトリ名で検索',
    empty: '点検の結果がありません。リポジトリ設定の監査は、毎日の取得のあとに表示されます。',
    noIssues: '改善が必要なリポジトリはありません。',
    noMatch: '該当するリポジトリがありません。',
    legend: '項目を押すと、詳細と直し方が出ます',
    detail: '詳細',
    fix: '直し方',
    close: '閉じる',
  },
  alerts: {
    title: 'GitHub のセキュリティアラート',
    kind: '種類',
    severity: '重要度',
    empty: '未対応のアラートはありません。',
    unavailableTitle: '取得できなかった項目（機能が無効・権限不足）',
    unknownReason: '理由不明',
    notApplicableTitle: '非公開のため対象外（不具合ではありません）',
    notApplicableCount: (repos: number) => `${repos} リポジトリ`,
    notApplicableHint: 'GitHub のこの機能は、非公開リポジトリでは有料のため使っていません。今のコードは、このアプリの診断（Semgrep・gitleaks）が調べます。',
    columns: { severity: '重要度', kind: '種類', repo: 'リポジトリ', title: 'タイトル', tool: '検知元' },
    opensInNewTab: '（新しいタブで開く）',
    // シークレットの漏えいが出ているときに添える、失効・ローテーションの手順書へのリンク（Issue #667）
    secretGuide: 'シークレットの失効・ローテーションの手順',
  },
  sites: {
    title: '公開サイトの外形監視',
    empty: '外形監視の結果がありません。',
    columns: { url: 'URL', source: '取得元', tls: 'TLS 残日数', findings: '指摘' },
    tlsUnit: '日',
    noFindings: '問題なし',
  },
}

// 外形監視の指摘の、重要度ごとの表示（API の値）。色だけに頼らず、記号でも示す
export const SITE_SEVERITY_VIEW: Record<string, { glyph: string; cls: string }> = {
  ERROR: { glyph: '✕', cls: 'text-sev-alert' },
  WARNING: { glyph: '▲', cls: 'text-sev-notice' },
  INFO: { glyph: '・', cls: 'text-ink-muted' },
}

// ── アラートの種類 ──────────────────────────────────────────────

// アイコンは、名前で持ち（lucide-react のコンポーネントを、ここで import しない）、描く側が対応づける
export type AlertIconName = 'KeyRound' | 'Package' | 'ScanSearch' | 'ShieldAlert'
export interface AlertKindView { label: string; icon: AlertIconName }

// API の種類（secret / dependabot / code）ごとの表示
export const ALERT_KIND_VIEW: Record<'secret' | 'dependabot' | 'code', AlertKindView> = {
  secret: { label: 'シークレット', icon: 'KeyRound' },
  dependabot: { label: 'Dependabot', icon: 'Package' },
  code: { label: 'コード', icon: 'ScanSearch' },
}
// 画面ごとに扱うアラートの種別（依存ライブラリ＝Dependabot、コードと設定＝コードスキャン・シークレット）
export const ALERT_KIND_GROUPS = {
  dependencies: ['dependabot'],
  code: ['code', 'secret'],
} as const satisfies Record<string, readonly (keyof typeof ALERT_KIND_VIEW)[]>

// 未知の種類のアイコン
export const ALERT_FALLBACK_ICON: AlertIconName = 'ShieldAlert'

// 重要度の順位（小さいほど重大）。API は、重要度を大文字にして返す。未知・未設定は、最後
export const ALERT_SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
export const ALERT_UNKNOWN_SEVERITY_RANK = Object.keys(ALERT_SEVERITY_RANK).length

// 重要度のバッジの配色（`SeverityBadge` の classMap に渡す）
export const ALERT_SEVERITY_CLASS: Record<string, string> = {
  CRITICAL: 'bg-sev-alert/10 text-sev-alert border-sev-alert/40',
  HIGH: 'bg-sev-high/10 text-sev-high border-sev-high/40',
  MEDIUM: 'bg-sev-notice/10 text-sev-notice border-sev-notice/40',
  LOW: 'bg-line text-ink border-line',
}

// ── 設定の監査 ──────────────────────────────────────────────────

// 点検項目の状態ごとの表示。色だけに頼らず、記号と文言でも示す（色覚・モノクロでも読めるように）
export const AUDIT_STATUS_VIEW: Record<AuditStatusKind, { label: string; glyph: string; cls: string }> = {
  ok: { label: '合格', glyph: '✓', cls: 'bg-accent/10 text-accent border-accent/40' },
  ng: { label: '不合格', glyph: '✕', cls: 'bg-sev-alert/10 text-sev-alert border-sev-alert/40' },
  unavailable: { label: '取得不可', glyph: '－', cls: 'bg-line text-ink-muted border-line' },
  not_enforceable: { label: '強制できない', glyph: '－', cls: 'bg-line text-ink-muted border-line' },
}

// 外形監視の取得元（API の `source`）の表示名。未知の値は、そのまま出す
export const SITE_SOURCE_LABELS: Record<string, string> = {
  homepage: 'リポジトリのホームページ',
  config: '設定で指定',
}
