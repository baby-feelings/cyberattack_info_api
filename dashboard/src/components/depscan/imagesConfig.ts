import type { ImageState, RunningState } from '../../api/client'
import type { BadgeStyle } from '../shared/StatusBadge'
import { TONE_CLS } from '../shared/tones'
import { LOAD_FAILED } from '../shared/messages'

// Docker イメージの画面の、文言・色（画面は、これを読んで描くだけ）

// 状態の表示。`needsAction` は、件数と「対応が必要なものだけ」の対象にするか
type ImageBadge = BadgeStyle & { needsAction: boolean }

// 状態の表示（文言と色）。「確認できていない」を「問題なし」と見間違えないよう、別の文言・色にする
export const IMAGE_STATE_BADGE: Record<ImageState, ImageBadge> = {
  outdated: { label: '要更新', cls: TONE_CLS.high, needsAction: true },
  unknown: { label: '確認できていない', cls: TONE_CLS.notice, needsAction: false },
  unmonitored: { label: '監視できない', cls: TONE_CLS.muted, needsAction: false },
  ok: { label: '問題なし', cls: TONE_CLS.accent, needsAction: false },
}

// 稼働中の状態の表示。`showsTag` は、動いているタグも添えるか（宣言と違うときだけ）
export const RUNNING_STATE_BADGE: Record<RunningState, ImageBadge & { showsTag?: boolean }> = {
  match: { label: '一致', cls: TONE_CLS.accent, needsAction: false },
  mismatch: { label: '版が違う', cls: TONE_CLS.high, needsAction: true, showsTag: true },
  not_running: { label: '動いていない', cls: TONE_CLS.high, needsAction: true },
  stale: { label: '報告なし', cls: TONE_CLS.notice, needsAction: true },
}

export const IMAGES_TEXT = {
  label: 'Docker イメージ',
  intro:
    'アプリの compose ファイルと Dockerfile に書かれた Docker イメージの版と、セキュリティ修正を含む新しい版の有無です。 '
    + 'ファイルに書かれた版で判定するため、デプロイ前でも「問題なし」になります。 '
    + 'サーバーが報告するアプリは、稼働中の版との違いを「稼働中」の列に出します。 '
    + 'Slack と Issue で知らせるのは、運用中のアプリだけです。',
  needsActionOnly: '対応が必要なものだけ',
  failed: LOAD_FAILED,
  emptyNeedsAction: '対応が必要な Docker イメージはありません',
  empty: '確認済みの Docker イメージはありません',
  tableLabel: 'Docker イメージ一覧',
  none: '—',
  notCompared: '対象外',
  notComparedReason: 'サーバーで常に動くイメージではないため、稼働中の版とは比べていません',
  cveCount: (count: number) => `${count} 件`,
  badgeNeedsAction: '対応が必要なイメージの数',
  badgeTotal: '使っているイメージの数',
  columns: {
    app: 'アプリ', image: 'イメージ', tag: '使っている版', state: '状態',
    running: '稼働中', recommended: '勧める版', cves: '修正された CVE', source: '設定ファイル',
  },
} as const
