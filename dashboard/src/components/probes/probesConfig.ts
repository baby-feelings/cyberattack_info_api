// 攻撃試行の画面の文言・件数の上限。画面に直書きしない。

export const PROBES_TEXT = {
  title: '攻撃試行（探りアクセス）',
  description: 'bot の探り（.env・wp-login など）の日別集計（UTC・管理者のみ）',
  reload: '攻撃試行を再読み込み',
  adminOnly: 'この画面は、管理者だけが見られます',
  empty: 'まだ集計がありません（1 日 4 回集計します）',
  loadError: '攻撃試行の集計を取得できませんでした',
  okHitWarning: '探りに 200（成功）を返した日があります。そのパスのファイル・設定を確認してください',
  reviewWarning: '探りに 200 以外の成功・転送を返した日があります。そのパスで何を返しているかを確認してください',
  summary: { probes: '直近の探り（件）', total: '全アクセス（件）', okHits: '200 を返した探り（件）', reviewHits: '要確認の応答（件）' },
  columns: { day: '日付（UTC）', total: '全アクセス', probes: '探り', okHits: '200 応答', reviewHits: '要確認' },
  topPaths: '探られたパス（上位）',
  topIps: '接続元 IP（上位）',
} as const

// 一覧に出す直近の日数と、上位に出す件数
export const PROBES_DAYS = 14
export const PROBES_TOP_N = 10
