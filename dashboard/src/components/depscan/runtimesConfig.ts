import type { OperatingStatus, RuntimeState } from '../../api/client'
import type { BadgeStyle } from '../shared/StatusBadge'

// 言語・実行環境の画面の、文言・色・既定値（画面は、これを読んで描くだけ）
export const INPUT_CLS =
  'rounded-ui border border-line bg-line px-3 py-1.5 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-accent'

export const TH = 'text-left text-xs font-semibold text-ink-muted pb-2 pr-3'

// 絞り込みに使う言語（バックエンドの識別子と表示名）
export const RUNTIME_OPTIONS = [
  { value: 'python', label: 'Python' },
  { value: 'nodejs', label: 'Node.js' },
  { value: 'flutter', label: 'Flutter' },
  { value: 'dart', label: 'Dart' },
]

// 状態の表示（文言と色）。対応が急ぐものほど目立たせる
export const STATE_BADGE: Record<RuntimeState, BadgeStyle> = {
  eol: { label: 'サポート終了', cls: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30' },
  eol_soon: { label: '期限間近', cls: 'bg-sev-high/15 text-sev-high border-sev-high/30' },
  update_available: { label: '更新あり', cls: 'bg-sev-notice/15 text-sev-notice border-sev-notice/30' },
  latest: { label: '最新', cls: 'bg-accent/15 text-accent border-accent/30' },
  reference: { label: '参考（下限の指定）', cls: 'bg-line/40 text-ink-muted border-line' },
  unknown: { label: '不明', cls: 'bg-line/40 text-ink-muted border-line' },
}

// 表示に使う条件。変わるたびに取り直す
export interface Filters {
  repo: string | null
  operating: OperatingStatus
  needsActionOnly: boolean
  runtime: string | null
}

// 初期表示は運用中のアプリすべて。何も操作しなくても、使っている言語・実行環境を一覧できる
export const INITIAL_FILTERS: Filters = {
  repo: null, operating: 'active', needsActionOnly: false, runtime: null,
}

// 公開から、この日数たつまで推奨にしない（バックエンドの RECOMMEND_MIN_AGE_DAYS と同じ値）
export const RECOMMEND_MIN_AGE_DAYS = 180

// 画面の文言
export const RUNTIMES_TEXT = {
  label: '言語・実行環境',
  intro:
    '各アプリが使っている Python・Node.js・Flutter・Dart の版と、サポート期限です。 '
    + 'サポートが終わった版には、セキュリティ修正が提供されません。左でアプリを選ぶと、そのアプリの設定を見られます。',
  language: '言語',
  all: 'すべて',
  needsActionOnly: '更新が必要なものだけ',
  failed: '取得に失敗しました。時間をおいて再度お試しください',
  emptyNeedsAction: '更新が必要な言語・実行環境はありません',
  empty: '該当する言語・実行環境はありません',
  tableLabel: '言語・実行環境一覧',
  columns: {
    app: 'アプリ', runtime: '言語', version: '使っている版', state: '状態',
    recommended: '推奨の版', eol: 'サポート終了', source: '設定ファイル',
  },
} as const
