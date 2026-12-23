import { ExternalLink } from 'lucide-react'
import type { DependencyFindingOut } from '../../api/client'
import { ExceptionControl } from '../shared/ExceptionControl'
import { osvUrl } from '../shared/externalLinks'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { PriorityReasonBadges } from './DepscanBadges'
import { SEVERITY_CLS } from '../shared/severityStyle'
import { severityRank, type FindingGroup } from './grouping'

// authToken: ログイン中のセッショントークン（例外の登録・解除に使う。無ければ操作できない）
// onExceptionChanged: 例外を登録・解除したとき（一覧と件数を読み直す）
export interface ExceptionActionProps {
  authToken?: string
  onExceptionChanged?: () => void
}

// 1件の CVE（重要度・概要・優先度の理由・修正版・例外の操作）
function FindingDetail({
  finding, authToken, onExceptionChanged,
}: ExceptionActionProps & { finding: DependencyFindingOut }) {
  return (
    <div className="flex flex-col gap-1 border-l-2 border-line pl-2.5">
      <div className="flex items-center gap-2">
        <SeverityBadge severity={finding.severity} classMap={SEVERITY_CLS} />
        {finding.cvss_score != null && (
          <span className="text-[10px] text-ink-muted tabular-nums">{finding.cvss_score.toFixed(1)}</span>
        )}
        <a
          href={osvUrl(finding.osv_id)}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-accent hover:text-accent font-mono text-[10px]"
        >
          {finding.osv_id}
          <ExternalLink size={8} />
        </a>
      </div>
      <p className="leading-relaxed">{finding.summary}</p>
      <PriorityReasonBadges reasons={finding.priority_reasons} />
      {finding.fixed_versions.length > 0 && (
        <p className="flex flex-wrap items-center gap-1">
          <span className="text-ink-muted">修正版:</span>
          {finding.fixed_versions.map(v => (
            <span key={v} className="text-accent font-mono text-[10px]">{v}</span>
          ))}
        </p>
      )}
      {finding.exception_key && (
        <ExceptionControl
          kind="dependency"
          repo={finding.repo_full_name}
          findingKey={finding.exception_key}
          exception={finding.exception}
          authToken={authToken}
          onChanged={() => onExceptionChanged?.()}
        />
      )}
    </div>
  )
}

// グループの行を開いたときの、個々の CVE の一覧（重要度が高い順）
export function DepscanGroupDetail({
  group, colSpan, ...actions
}: ExceptionActionProps & { group: FindingGroup; colSpan: number }) {
  const findings = group.findings
    .slice()
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
  return (
    <tr className="bg-line/30">
      <td colSpan={colSpan} className="px-4 py-3 text-xs text-ink-muted">
        <p className="text-ink-muted mb-2">
          ロックファイル: <span className="font-mono text-ink-muted">{group.findings[0].manifest_path}</span>
        </p>
        <div className="space-y-2.5">
          {findings.map(f => <FindingDetail key={f.osv_id} finding={f} {...actions} />)}
        </div>
      </td>
    </tr>
  )
}
