import { AUDIT_STATUS_VIEW } from './postureConfig'
import type { RepoAudit } from './model/RepoAudit'

// 「リポジトリ × 点検項目」の 1 マス
export function AuditCheckCell({ audit, column, isOpen, detailId, onToggle }: {
  audit: RepoAudit
  column: { key: string; label: string }
  isOpen: boolean
  detailId: string
  onToggle: () => void
}) {
  const check = audit.checkOf(column.key)
  // この項目が点検されていないリポジトリは「取得不可」（押せない）
  const view = AUDIT_STATUS_VIEW[check?.status.kind ?? 'unavailable']
  const cls = `inline-flex items-center gap-1 rounded-ui border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${view.cls}`
  return (
    <td className="px-3 py-2 border-b border-line">
      {check ? (
        <button
          type="button"
          aria-label={`${audit.repo} ${check.label} ${view.label}`}
          aria-expanded={isOpen}
          aria-controls={isOpen ? detailId : undefined}
          onClick={onToggle}
          className={`${cls} hover:brightness-125 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sev-info`}
        >
          <span aria-hidden="true">{view.glyph}</span>
          <span>{view.label}</span>
        </button>
      ) : (
        <span role="img" aria-label={`${audit.repo} ${column.label} ${view.label}`} className={cls}>
          <span aria-hidden="true">{view.glyph}</span>
          <span aria-hidden="true">{view.label}</span>
        </span>
      )}
    </td>
  )
}
