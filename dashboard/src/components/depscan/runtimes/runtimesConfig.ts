import type { OperatingStatus, RuntimeState } from '../../../api/client'
import type { BadgeStyle } from '../../shared/StatusBadge'
import { TONE_CLS } from '../../shared/tones'
import { LOAD_FAILED } from '../../shared/messages'

// 言語・実行環境の画面の、文言・色・既定値（画面は、これを読んで描くだけ）
export const INPUT_CLS =
  'rounded-ui border border-line bg-line px-3 py-1.5 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-accent'

export { TH } from '../../shared/tableStyles'

// 絞り込みに使う言語（バックエンドの識別子と表示名）
export const RUNTIME_OPTIONS = [
  { value: 'python', label: 'Python' },
  { value: 'nodejs', label: 'Node.js' },
  { value: 'flutter', label: 'Flutter' },
  { value: 'dart', label: 'Dart' },
  { value: 'android_target_sdk', label: 'Android targetSdk' },
  { value: 'gradle', label: 'Gradle' },
  { value: 'agp', label: 'Android Gradle Plugin' },
  { value: 'kotlin', label: 'Kotlin' },
  { value: 'java', label: 'Java' },
  { value: 'postgresql', label: 'PostgreSQL' },
]

// 状態の表示（文言と色）。対応が急ぐものほど目立たせる
export const STATE_BADGE: Record<RuntimeState, BadgeStyle> = {
  below_requirement: { label: '要件未満', cls: TONE_CLS.alert },
  eol: { label: 'サポート終了', cls: TONE_CLS.alert },
  eol_soon: { label: '期限間近', cls: TONE_CLS.high },
  update_available: { label: '更新あり', cls: TONE_CLS.notice },
  latest: { label: '最新', cls: TONE_CLS.accent },
  reference: { label: '参考（下限の指定）', cls: TONE_CLS.muted },
  unknown: { label: '不明', cls: TONE_CLS.muted },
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
    '言語・ビルド環境・DB の版です。サポートが終了した版には修正が出ず、要件未満ではアプリを公開できません。',
  language: '言語',
  all: 'すべて',
  needsActionOnly: '更新が必要なものだけ',
  failed: LOAD_FAILED,
  emptyNeedsAction: '更新が必要な言語・実行環境はありません',
  empty: '該当する言語・実行環境はありません',
  tableLabel: '言語・実行環境一覧',
  columns: {
    app: 'アプリ', runtime: '言語', version: '使っている版', state: '状態',
    recommended: '推奨の版', eol: 'サポート終了', source: '設定ファイル',
  },
} as const
