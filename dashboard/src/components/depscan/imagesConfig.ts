import type { ImageState } from '../../api/client'
import type { BadgeStyle } from '../shared/StatusBadge'
import { TONE_CLS } from '../shared/tones'
import { LOAD_FAILED } from '../shared/messages'

// Docker イメージの画面の、文言・色（画面は、これを読んで描くだけ）

// 状態の表示（文言と色）。「確認できていない」を「問題なし」と見間違えないよう、別の文言・色にする
export const IMAGE_STATE_BADGE: Record<ImageState, BadgeStyle> = {
  outdated: { label: '要更新', cls: TONE_CLS.high },
  unknown: { label: '確認できていない', cls: TONE_CLS.notice },
  unmonitored: { label: '監視できない', cls: TONE_CLS.muted },
  ok: { label: '問題なし', cls: TONE_CLS.accent },
}

export const IMAGES_TEXT = {
  label: 'Docker イメージ',
  intro:
    'アプリの compose ファイルと Dockerfile に書かれた Docker イメージの版と、セキュリティ修正を含む新しい版の有無です。 '
    + 'ファイルに書かれた版で判定するため、デプロイ前でも「問題なし」になります。 '
    + '稼働中のコンテナは確認していません。 '
    + 'Slack と Issue で知らせるのは、運用中のアプリだけです。',
  needsActionOnly: '更新が必要なものだけ',
  failed: LOAD_FAILED,
  emptyNeedsAction: '更新が必要な Docker イメージはありません',
  empty: '確認済みの Docker イメージはありません',
  tableLabel: 'Docker イメージ一覧',
  none: '—',
  cveCount: (count: number) => `${count} 件`,
  badgeNeedsAction: '更新が必要なイメージの数',
  badgeTotal: '使っているイメージの数',
  columns: {
    app: 'アプリ', image: 'イメージ', tag: '使っている版', state: '状態',
    recommended: '勧める版', cves: '修正された CVE', source: '設定ファイル',
  },
} as const
