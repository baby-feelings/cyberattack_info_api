import {  } from 'lucide-react'
import { type CodeFindingOut } from '../../api/client'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { ExceptionControl, ExceptionTag } from '../shared/ExceptionControl'
import { ToolBadge } from '../shared/ToolBadge'
import { formatRowDate } from '../shared/dateFormat'
import { TONE_CLS } from '../shared/tones'
import { SEVERITY_CLS, SEVERITY_LABELS } from './codescanPanelConfig'
import { DetailRow } from '../shared/DetailRow'
import { ExpandableRow } from '../shared/ExpandableRow'

// CVSS 7.0以上を視覚的に強調するバッジ（Issue #203 の要件）
function CvssBadge({ score }: { score: number | null }) {
  if (score == null) {
    return <span className="text-[10px] text-ink-muted">未算出</span>
  }
  const isHigh = score >= 7.0
  return (
    <span
      className={`inline-block px-1.5 py-0.5 rounded-ui text-[11px] font-mono font-semibold tabular-nums ${
        isHigh
          ? `border ${TONE_CLS.alertStrong}`
          : 'text-ink-muted'
      }`}
    >
      {score.toFixed(1)}
    </span>
  )
}

// showRepo=false のときはリポジトリ列を隠す（左の一覧でアプリを選んでいて、リポジトリが自明なため）
// authToken: ログイン中のセッショントークン（例外の登録・解除に使う）。onExceptionChanged: 一覧を読み直す
interface CodescanRowProps {
  item: CodeFindingOut
  showRepo?: boolean
  authToken?: string
  onExceptionChanged?: () => void
}

export function CodescanRow({
  item, showRepo = true, authToken, onExceptionChanged,
}: CodescanRowProps) {
  const detectedDate = formatRowDate(item.detected_at)

  return (
    <ExpandableRow
      detail={
        <DetailRow colSpan={showRepo ? 7 : 6}>
            <p className="leading-relaxed whitespace-pre-wrap">{item.message}</p>
            {item.code_snippet && (
              <pre className="bg-canvas rounded-ui p-2 overflow-x-auto text-[11px] text-ink">
                {item.code_snippet}
              </pre>
            )}
            {item.cwe_ids.length > 0 && (
              <p className="flex flex-wrap items-center gap-1.5">
                <span className="text-ink-muted">CWE:</span>
                {item.cwe_ids.map(c => (
                  <span key={c} className="text-[10px] font-mono text-ink-muted">{c}</span>
                ))}
              </p>
            )}
            {item.owasp_categories.length > 0 && (
              <p className="flex flex-wrap items-center gap-1.5">
                <span className="text-ink-muted">OWASP:</span>
                {item.owasp_categories.map(o => (
                  <span key={o} className="text-[10px] font-mono text-ink-muted">{o}</span>
                ))}
              </p>
            )}
            {item.cvss_vector && (
              <p className="text-[10px] font-mono text-ink-muted">{item.cvss_vector}</p>
            )}
            {item.exception_key && (
              <ExceptionControl
                kind="code"
                repo={item.repo_full_name}
                findingKey={item.exception_key}
                exception={item.exception}
                authToken={authToken}
                onChanged={() => onExceptionChanged?.()}
              />
            )}
        </DetailRow>
      }
    >
      <td className="py-2.5 pr-3">
        <div className="flex items-center gap-1">
          <SeverityBadge severity={item.severity} classMap={SEVERITY_CLS} labels={SEVERITY_LABELS} />
          {item.exception && <ExceptionTag exception={item.exception} />}
        </div>
      </td>
      <td className="py-2.5 pr-3">
        <CvssBadge score={item.cvss_score} />
      </td>
      {showRepo && (
        <td className="py-2.5 pr-3">
          <p className="text-ink font-mono text-xs">{item.repo_full_name}</p>
        </td>
      )}
      <td className="py-2.5 pr-3">
        <p className="text-ink font-mono text-xs truncate max-w-[220px]">
          {item.file_path}:{item.line_start}
        </p>
      </td>
      <td className="py-2.5 pr-3">
        <div className="flex items-center gap-1.5">
          <ToolBadge tool={item.tool} />
          <p className="text-ink-muted font-mono text-[10px] truncate max-w-[180px]">
            {item.rule_id}
          </p>
        </div>
      </td>
      <td className="py-2.5 text-xs text-ink-muted tabular-nums whitespace-nowrap">
        {detectedDate}
      </td>
    </ExpandableRow>
  )
}
