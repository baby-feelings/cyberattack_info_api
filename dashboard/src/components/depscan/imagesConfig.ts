import type { ImageState } from '../../api/client'
import type { BadgeStyle } from '../shared/StatusBadge'

// Docker イメージの画面の、文言・色（画面は、これを読んで描くだけ）

// 状態の表示（文言と色）。「確認できていない」を「問題なし」と見間違えないよう、別の文言・色にする
export const IMAGE_STATE_BADGE: Record<ImageState, BadgeStyle> = {
  outdated: { label: '要更新', cls: 'bg-sev-high/15 text-sev-high border-sev-high/30' },
  unknown: { label: '確認できていない', cls: 'bg-sev-notice/15 text-sev-notice border-sev-notice/30' },
  unmonitored: { label: '監視できない', cls: 'bg-line/40 text-ink-muted border-line' },
  ok: { label: '問題なし', cls: 'bg-accent/15 text-accent border-accent/30' },
}

export const IMAGES_TEXT = {
  label: 'Docker イメージ',
  intro:
    'アプリの compose ファイルに書かれた Docker イメージの版と、セキュリティ修正を含む新しい版の有無です。 '
    + 'ファイルに書かれた版で判定するため、デプロイ前でも「問題なし」になります。 '
    + 'Slack と Issue で知らせるのは、運用中のアプリだけです。',
  needsActionOnly: '更新が必要なものだけ',
  failed: '取得に失敗しました。時間をおいて再度お試しください',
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
