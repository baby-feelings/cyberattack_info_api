import { useState } from 'react'
import { ExternalLink, ChevronDown, ChevronUp, CheckCircle2 } from 'lucide-react'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { ExceptionTag } from '../shared/ExceptionControl'
import { githubRepoUrl } from '../shared/externalLinks'
import { KevListedBadge, MaliciousBadge, ReachabilityBadge, RepoVisibilityBadge } from './DepscanBadges'
import { DepscanGroupDetail, type ExceptionActionProps } from './DepscanGroupDetail'
import { SEVERITY_CLS } from '../shared/severityStyle'
import { formatRowDate } from '../shared/dateFormat'
import {
  severityRank,
  groupFixedVersions, groupIsResolved, groupLatestDetectedAt,
  groupReachability,
  type FindingGroup,
} from './grouping'

// showRepo=false のときはリポジトリ列を隠す（左の一覧でアプリを選んでいて、リポジトリが自明なため）
interface DepscanGroupRowProps extends ExceptionActionProps {
  group: FindingGroup
  showRepo?: boolean
}

export function DepscanGroupRow({
  group, showRepo = true, authToken, onExceptionChanged,
}: DepscanGroupRowProps) {
  const [open, setOpen] = useState(false)
  const bestSeverity = group.findings
    .slice()
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))[0].severity
  const fixedVersions = groupFixedVersions(group)
  const reachability = groupReachability(group)
  const hasKevListed = group.findings.some(f => f.priority_reasons.includes('kev_listed'))
  const hasMalicious = group.findings.some(f => f.is_malicious)
  // 全件が例外（受容など）のグループは、一覧でも分かるようにする（件数からは外れている）
  const allExcepted = group.findings.every(f => f.exception)
  const latestDate = formatRowDate(groupLatestDetectedAt(group))

  return (
    <>
      <tr
        aria-expanded={open}
        className="hover:bg-line/40 transition-colors cursor-pointer"
        onClick={() => setOpen(o => !o)}
      >
        <td className="py-2.5 pr-3 w-20">
          <div className="flex items-center gap-1">
            <SeverityBadge severity={bestSeverity} classMap={SEVERITY_CLS} />
            <KevListedBadge show={hasKevListed} />
            <MaliciousBadge show={hasMalicious} />
            {allExcepted && group.findings[0].exception && (
              <ExceptionTag exception={group.findings[0].exception} />
            )}
          </div>
          <span className="block text-[10px] text-ink-muted mt-0.5 tabular-nums">
            計{group.findings.length}件
          </span>
        </td>

        {/* リポジトリ */}
        {showRepo && <td className="py-2.5 pr-3 w-52">
          <div className="flex items-center gap-1.5">
            <a
              href={githubRepoUrl(group.repo_full_name)}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-ink hover:text-ink text-xs transition-colors truncate max-w-[160px]"
              onClick={e => e.stopPropagation()}
            >
              {group.repo_full_name}
              <ExternalLink size={9} className="shrink-0" />
            </a>
            <RepoVisibilityBadge visibility={group.findings[0].repo_visibility} />
          </div>
          {groupIsResolved(group) && (
            <span className="inline-flex items-center gap-0.5 mt-0.5 text-[10px] text-accent">
              <CheckCircle2 size={9} /> 解決済み
            </span>
          )}
        </td>}

        {/* パッケージ */}
        <td className="py-2.5 pr-3 w-40">
          <p className="text-ink font-mono text-xs">{group.package_name}</p>
          <p className="text-ink-muted text-[10px] mt-0.5 font-mono">{group.installed_version}</p>
        </td>

        {/* 修正版 */}
        <td className="py-2.5 pr-3 w-32">
          {fixedVersions.length > 0 ? (
            <p className="text-accent text-[10px] font-mono">
              {fixedVersions[0]}
              {fixedVersions.length > 1 && ` +${fixedVersions.length - 1}`}
            </p>
          ) : (
            <span className="text-ink-muted text-xs">未提供</span>
          )}
        </td>

        {/* 到達可能性 */}
        <td className="py-2.5 pr-3 w-24">
          <ReachabilityBadge reachability={reachability} />
        </td>

        <td className="py-2.5 text-xs text-ink-muted tabular-nums whitespace-nowrap w-24">
          {latestDate}
        </td>

        <td className="py-2.5 pl-2 text-right w-5">
          {open
            ? <ChevronUp size={12} className="text-ink-muted ml-auto" />
            : <ChevronDown size={12} className="text-ink-muted ml-auto" />}
        </td>
      </tr>

      {open && (
        <DepscanGroupDetail
          group={group}
          colSpan={showRepo ? 7 : 6}
          authToken={authToken}
          onExceptionChanged={onExceptionChanged}
        />
      )}
    </>
  )
}
