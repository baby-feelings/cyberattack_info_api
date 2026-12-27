import type { SlaReport } from '../../../api/client'
import { SLA_TEXT, SLA_TH as TH } from './slaConfig'
import { PromptHeading } from '../../shared/PromptHeading'
import { TONE_CLS } from '../../shared/tones'

// 影響判断の期限（CRITICAL・KEV）を超えて、解決も例外の登録も無い検知。判断の記録が要るもの
export function SlaTriageSection({ report }: { report: SlaReport }) {
  const t = SLA_TEXT.triage
  const items = report.triage_overdue
  return (
    <section className="space-y-2">
      <PromptHeading className="text-sm">{t.title}</PromptHeading>
      <p className="text-xs text-ink-muted" aria-label={t.label}>{t.rule(report.policy.triage_hours)}</p>
      {items.length === 0 ? (
        <p className="text-xs text-ink-muted">{t.empty}</p>
      ) : (
        <div className="overflow-x-auto -mx-1 px-1">
          <table aria-label={t.tableLabel} className="w-full text-sm min-w-[600px]">
            <thead>
              <tr className="border-b border-line">
                <th className={`${TH} w-24`}>{t.columns.severity}</th>
                <th className={`${TH} w-48`}>{t.columns.repo}</th>
                <th className={TH}>{t.columns.package}</th>
                <th className={`${TH} w-28`}>{t.columns.over}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {items.map(item => (
                <tr key={`${item.repo_full_name}-${item.package_name}-${item.installed_version}-${item.osv_id}`}>
                  <td className="py-2.5 pr-3 text-xs text-ink">
                    {item.severity ?? SLA_TEXT.overdue.unknownSeverity}
                    {item.is_kev && (
                      <span className={`ml-1 px-1 rounded-ui text-[9px] font-bold border whitespace-nowrap ${TONE_CLS.alertStrong}`}>
                        {SLA_TEXT.overdue.kev}
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 text-xs text-ink truncate max-w-[200px]">{item.repo_full_name}</td>
                  <td className="py-2.5 pr-3 text-xs text-ink">
                    {item.package_name}
                    <span className="text-ink-muted tabular-nums"> {item.installed_version}</span>
                    <p className="text-[10px] text-ink-muted">{item.osv_id}</p>
                  </td>
                  <td className="py-2.5 text-xs text-sev-alert font-semibold tabular-nums">{t.hoursOver(item.overdue_hours)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
