// DEPSCAN の検知の行に付けるバッジ（到達可能性・公開範囲・悪意・KEV・優先度の理由）
import { TONE_CLS } from '../shared/tones'


const REACHABILITY_LABELS: Record<string, { label: string; cls: string }> = {
  reachable: { label: '到達可能', cls: TONE_CLS.alert },
  unreachable: { label: '未使用の可能性', cls: TONE_CLS.muted },
  unknown: { label: '不明', cls: 'bg-line text-ink-muted border-line' },
}

export function ReachabilityBadge({ reachability }: { reachability: string | null }) {
  const info = REACHABILITY_LABELS[reachability ?? 'unknown'] ?? REACHABILITY_LABELS.unknown
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded-ui text-[10px] font-medium border whitespace-nowrap ${info.cls}`}>
      {info.label}
    </span>
  )
}

// GitHub APIの"private"フィールドから自動取得した公開範囲（Issue #131）。
// publicの方が露出リスクが高いため目立たせ、privateは控えめに、
// 旧レコード（未取得でnull）は何も表示しない
export function RepoVisibilityBadge({ visibility }: { visibility: 'public' | 'private' | null }) {
  if (visibility === null) return null
  return visibility === 'public' ? (
    <span className={`inline-block px-1 py-0.5 rounded-ui text-[9px] font-medium border ${TONE_CLS.notice} whitespace-nowrap`}>
      Public
    </span>
  ) : (
    <span
      title="非公開リポジトリです。GitHub のリンクは、サインインしていないと 404 になります"
      className={`inline-block px-1 py-0.5 rounded-ui text-[9px] font-medium border ${TONE_CLS.muted} whitespace-nowrap`}
    >
      Private
    </span>
  )
}

// 優先度判定に寄与した要因の日本語ラベル（Issue #135）
const PRIORITY_REASON_LABELS: Record<string, string> = {
  kev_listed: 'KEV掲載',
  epss_high: 'EPSS高',
  reachable: '到達可能',
  public_repo: '公開リポジトリ',
  internet_facing_asset: 'ネット公開資産',
  production_asset: '本番資産',
  high_importance_asset: '重要度high',
  malicious_package: '悪意あるパッケージ',
}

// 悪意あるパッケージは脆弱性ではなくマルウェアで、対応が「更新」ではなく「削除と認証情報の再発行」に
// なるため、グループ行の重要度の横で最優先に目立たせる
export function MaliciousBadge({ show }: { show: boolean }) {
  if (!show) return null
  return (
    <span
      title="脆弱性ではなくマルウェアです。該当バージョンを削除し、認証情報を再発行してください"
      className="inline-flex items-center px-1 py-0.5 rounded-ui text-[9px] font-bold bg-sev-critical/20 text-sev-critical border border-sev-critical/50 whitespace-nowrap"
    >
      🛑 悪意あり
    </span>
  )
}

// KEV掲載は最も緊急度が高いシグナルのため、グループ行に集約表示する際は
// これだけを別枠で目立たせる（他の理由は展開時のCVE単位の内訳で確認する）
export function KevListedBadge({ show }: { show: boolean }) {
  if (!show) return null
  return (
    <span className={`inline-flex items-center px-1 py-0.5 rounded-ui text-[9px] font-bold border ${TONE_CLS.alertStrong} whitespace-nowrap`}>
      KEV
    </span>
  )
}

export function PriorityReasonBadges({ reasons }: { reasons: string[] }) {
  if (reasons.length === 0) return null
  return (
    <div className="flex flex-wrap gap-1 mt-1">
      {reasons.map(reason => (
        <span
          key={reason}
          className={`inline-block px-1 py-0.5 rounded-ui text-[9px] font-medium border ${TONE_CLS.accent} whitespace-nowrap`}
        >
          {PRIORITY_REASON_LABELS[reason] ?? reason}
        </span>
      ))}
    </div>
  )
}
