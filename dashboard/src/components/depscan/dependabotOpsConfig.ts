// Dependabot 運用状況の画面の、文言・既定値（画面は、これを読んで描くだけ）
export const PER_PAGE = 20

export type ActionFilter = 'ALL' | 'merged' | 'flagged'

// 一覧は PR ごとの最新の状態（1 PR = 1 行）。初期表示は、対応が要る「未解決」
export const DEFAULT_ACTION: ActionFilter = 'flagged'

export const ACTIONS: { key: ActionFilter; label: string }[] = [
  { key: 'ALL', label: 'すべて' },
  { key: 'flagged', label: '未解決' },
  { key: 'merged', label: 'マージ済み' },
]

export const TH = 'text-left text-xs font-semibold text-slate-600 uppercase tracking-wider pb-2 pr-3'

export const DEPSOPS_TEXT = {
  label: 'Dependabot 運用状況',
  title: 'Dependabot 運用状況（DEPSOPS）',
  actionGroup: '状態フィルター',
  empty: '該当する PR はありません',
  tableLabel: 'Dependabot PR 一覧',
  columns: {
    repo: 'リポジトリ', score: '互換性スコア', pr: 'PR', action: '状態', kind: '種別', date: '日時',
  },
  merged: 'マージ済み',
  flagged: '未解決',
  unknown: '不明',
  securityUpdate: 'セキュリティ更新',
  versionUpdate: 'バージョン更新',
  scoreAlt: 'Dependabot compatibility score',
  // 非公開リポジトリのPRリンクは、GitHub にサインインしていないと 404 になる
  privateNote: '🔒 非公開（開くには GitHub へのサインインが必要）',
} as const
