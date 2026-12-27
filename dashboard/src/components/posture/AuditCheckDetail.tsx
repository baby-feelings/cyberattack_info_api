import type { AuditCheck } from './model/AuditCheck'
import { AUDIT_STATUS_VIEW, POSTURE_TEXT } from './postureConfig'

// 点検項目の詳細と直し方
export function AuditCheckDetail({ id, repo, check, onClose }: {
  id: string
  repo: string
  check: AuditCheck
  onClose: () => void
}) {
  return (
    <div
      id={id}
      role="region"
      aria-label={`${repo} ${check.label}`}
      className="sticky left-0 w-[calc(100vw-3rem)] max-w-3xl m-2 rounded-ui border border-line bg-line/60 p-3 text-sm text-ink flex flex-col gap-1"
    >
      <div className="flex items-start justify-between gap-3">
        <p className="font-medium text-ink">
          {check.label}: {AUDIT_STATUS_VIEW[check.status.kind].label}
        </p>
        <button
          type="button"
          onClick={onClose}
          className="text-xs text-ink-muted hover:text-ink shrink-0"
        >
          {POSTURE_TEXT.audit.close}
        </button>
      </div>
      {check.detail && <p><span className="text-ink-muted">{POSTURE_TEXT.audit.detail}: </span>{check.detail}</p>}
      {check.fix && <p><span className="text-ink-muted">{POSTURE_TEXT.audit.fix}: </span>{check.fix}</p>}
    </div>
  )
}
