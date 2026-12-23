// 対応状況（SLA）画面の文言・表の見出し・しきい値。画面（SlaPanel・SlaSummarySections・SlaTables など）には、文言を直書きしない。
import { LOAD_FAILED } from '../shared/messages'

export const SLA_TEXT = {
  label: '対応状況',
  description:
    '検知から解決までの日数と、重要度ごとの対応期限（SLA）を超えている検知です。'
    + 'LOW・重要度不明は期限がありません。CISA KEV に掲載された検知は、重要度によらず期限が短くなります。',
  loadFailed: LOAD_FAILED,
  summaryLabel: '対応状況の概要',
  noMttr: '—',
  unit: { count: '件', days: '日' },
  tile: {
    overdue: '期限超過',
    triageOverdue: '影響判断の期限超過',
    triageOverdueHint: 'CRITICAL・KEV で、解決も例外の登録も無いまま判断の期限を過ぎた件数',
    open: '未解決（期限あり）',
    resolved: (days: number) => `直近${days}日の解決`,
    mttr: '平均対応日数（MTTR）',
    mttrHint: '検知から解決までの平均日数',
  },
  metrics: {
    label: '対応の速さと質',
    median: '対応日数の中央値',
    medianHint: '検知から解決までの日数の中央値（長期の放置に引かれない典型値）',
    oldest: '未解決の最長',
    oldestHint: '最も長く解決できていない検知の、検知からの日数',
    verification: '検証合格率',
    verificationHint: '期間内に解決した検知のうち、再発しなかった割合（この指標の導入後の再発が対象）',
    verificationDetail: (passed: number, failed: number) => `合格 ${passed} / 不合格 ${failed}`,
    agingLabel: '未解決の滞留（検知からの経過日数）',
    noValue: '—',
  },
  policy: {
    label: '対応期限',
    prefix: '対応期限:',
    kev: 'KEV掲載',
    excluded: (n: number) => `（除外中: ${n}件）`,
  },
  triage: {
    label: '影響判断の期限',
    title: '影響判断の期限超過',
    // CRITICAL・KEV は、検知から hours 時間以内に「解決」か「例外の登録」で判断を記録する
    rule: (hours: number) =>
      `CRITICAL・KEV は検知から ${hours} 時間以内に、解決するか、例外（影響なし・受容・誤検知）を登録して判断を記録します。`,
    empty: '影響判断の期限を超えている検知はありません',
    tableLabel: '影響判断の期限超過の検知一覧',
    hoursOver: (n: number) => `${n} 時間超過`,
    columns: { severity: '重要度', repo: 'リポジトリ', package: 'パッケージ', over: '超過' },
  },
  overdue: {
    tableLabel: '期限超過の検知一覧',
    empty: '期限を超えている検知はありません',
    unknownSeverity: '不明',
    maliciousTitle: '悪意あるパッケージ',
    kev: 'KEV',
    daysOver: (n: number) => `${n} 日超過`,
    columns: { severity: '重要度', repo: 'リポジトリ', package: 'パッケージ', deadline: '期限', over: '超過' },
  },
  bySeverity: {
    title: '重要度別',
    tableLabel: '重要度別の対応状況',
    columns: { severity: '重要度', deadline: '期限', open: '未解決', over: '超過', mttr: '平均対応' },
  },
  byRepo: {
    title: 'リポジトリ別',
    tableLabel: 'リポジトリ別の対応状況',
    columns: { repo: 'リポジトリ', open: '未解決', over: '超過', mttr: '平均対応' },
  },
} as const

// 取得中の表の骨組みの列幅
export const SLA_SKELETON_COLUMNS = ['w-40', 'w-24', 'w-24', 'w-32', 'flex-1']
// 表の見出しセルの共通の見た目
export const SLA_TH = 'text-left text-xs font-semibold text-ink-muted pb-2 pr-3'

// 平均対応日数の表示（解決が0件のときは「—」）
export function mttrText(mttr: number | null): string {
  return mttr === null ? SLA_TEXT.noMttr : `${mttr} ${SLA_TEXT.unit.days}`
}
