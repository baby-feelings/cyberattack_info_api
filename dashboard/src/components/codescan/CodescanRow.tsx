import { useState } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
import { type CodeFindingOut } from '../../api/client'
import { SeverityBadge } from '../shared/VulnPanelParts'
import { ExceptionControl, ExceptionTag } from '../shared/ExceptionControl'

// 重要度バッジのスタイル（Semgrep の ERROR/WARNING/INFO 用）
const SEVERITY_CLS: Record<string, string> = {
  ERROR: 'bg-sev-alert/15 text-sev-alert border-sev-alert/30',
  WARNING: 'bg-sev-notice/15 text-sev-notice border-sev-notice/30',
  INFO: 'bg-sev-info/15 text-sev-info border-sev-info/30',
}

// 重要度の表示ラベル。ERRORはシステムエラーと紛らわしいため日本語表記にする
const SEVERITY_LABELS: Record<string, string> = {
  ERROR: '重大',
  WARNING: '警告',
  INFO: '情報',
}

// 検知ツール種別を示す小さなバッジ（Semgrep / Gitleaks〈Issue #219〉/ Zizmor〈Issue #397。
// GitHub Actions のワークフロー診断〉/ iac〈Issue #400。Firebase・Docker 等のインフラ設定の診断〉）。ツールごとに色を変える。未知のツールは名前のまま、地味な色で出す
const TOOL_BADGE: Record<string, { label: string; cls: string }> = {
  semgrep: { label: 'Semgrep', cls: 'bg-scan-code/15 text-scan-code border-scan-code/30' },
  crypto: { label: '暗号', cls: 'bg-scan-crypto/15 text-scan-crypto border-scan-crypto/30' },
  gitleaks: { label: 'Gitleaks', cls: 'bg-scan-secret/15 text-scan-secret border-scan-secret/30' },
  zizmor: { label: 'Zizmor', cls: 'bg-scan-actions/15 text-scan-actions border-scan-actions/30' },
  iac: { label: 'インフラ設定', cls: 'bg-scan-infra/15 text-scan-infra border-scan-infra/30' },
}
const UNKNOWN_TOOL_CLS = 'bg-line/40 text-ink-muted border-line'

function ToolBadge({ tool }: { tool: string }) {
  const badge = TOOL_BADGE[tool]
  return (
    <span
      className={`inline-block px-1.5 py-0.5 rounded-ui text-[10px] font-medium border ${badge?.cls ?? UNKNOWN_TOOL_CLS}`}
    >
      {badge?.label ?? tool}
    </span>
  )
}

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
          ? 'bg-sev-alert/20 text-sev-alert border border-sev-alert/40'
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
  const [open, setOpen] = useState(false)
  const detectedDate = new Date(item.detected_at).toLocaleDateString('ja-JP', {
    year: 'numeric', month: 'short', day: 'numeric',
  })

  return (
    <>
      <tr
        aria-expanded={open}
        className="hover:bg-line/40 transition-colors cursor-pointer"
        onClick={() => setOpen(o => !o)}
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
        <td className="py-2.5 pl-2 text-right">
          {open
            ? <ChevronUp size={12} className="text-ink-muted ml-auto" />
            : <ChevronDown size={12} className="text-ink-muted ml-auto" />}
        </td>
      </tr>

      {open && (
        <tr className="bg-line/30">
          <td colSpan={showRepo ? 7 : 6} className="px-4 py-3 text-xs text-ink-muted space-y-2">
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
          </td>
        </tr>
      )}
    </>
  )
}
