import { Timer } from 'lucide-react'
import type { SlaReport } from '../../../api/client'
import { EmptyState } from '../../shared/VulnPanelParts'
import { SLA_TEXT, SLA_TH as TH, mttrText } from './slaConfig'
import { OverdueBadge } from './SlaParts'
import { TONE_CLS } from '../../shared/tones'

// 対応状況（SLA）の表（期限超過・重大度別・リポジトリ別）
export function SlaOverdueTable({ report }: { report: SlaReport }) {
  const t = SLA_TEXT.overdue
  if (report.overdue.length === 0) {
    return <EmptyState icon={<Timer size={24} />} message={t.empty} />
  }
  return (
    <div className="overflow-x-auto -mx-1 px-1">
      <table aria-label={t.tableLabel} className="w-full text-sm min-w-[760px]">
        <thead>
          <tr className="border-b border-line">
            <th className={`${TH} w-20`}>{t.columns.severity}</th>
            <th className={`${TH} w-48`}>{t.columns.repo}</th>
            <th className={TH}>{t.columns.package}</th>
            <th className={`${TH} w-24`}>{t.columns.deadline}</th>
            <th className={`${TH} w-28`}>{t.columns.over}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {report.overdue.map(item => (
            <tr key={`${item.repo_full_name}-${item.package_name}-${item.installed_version}-${item.osv_id}`}>
              <td className="py-2.5 pr-3 text-xs text-ink">
                {item.severity ?? t.unknownSeverity}
                {item.is_malicious && <span className="ml-1" title={t.maliciousTitle}>🛑</span>}
                {item.is_kev && (
                  <span className={`ml-1 px-1 rounded-ui text-[9px] font-bold border whitespace-nowrap ${TONE_CLS.alertStrong}`}>
                    {t.kev}
                  </span>
                )}
              </td>
              <td className="py-2.5 pr-3 text-xs text-ink truncate max-w-[200px]">{item.repo_full_name}</td>
              <td className="py-2.5 pr-3 text-xs text-ink">
                {item.package_name}
                <span className="text-ink-muted tabular-nums"> {item.installed_version}</span>
                <p className="text-[10px] text-ink-muted">{item.osv_id}</p>
              </td>
              <td className="py-2.5 pr-3 text-xs text-ink-muted tabular-nums">{item.deadline_days} {SLA_TEXT.unit.days}</td>
              <td className="py-2.5 text-xs text-sev-alert font-semibold tabular-nums">{t.daysOver(item.overdue_days)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function SlaBySeverityTable({ report }: { report: SlaReport }) {
  const t = SLA_TEXT.bySeverity
  return (
    <div className="overflow-x-auto">
      <h3 className="text-xs font-semibold text-ink-muted mb-2">{t.title}</h3>
      <table aria-label={t.tableLabel} className="w-full text-sm">
        <thead>
          <tr className="border-b border-line">
            <th className={TH}>{t.columns.severity}</th>
            <th className={TH}>{t.columns.deadline}</th>
            <th className={TH}>{t.columns.open}</th>
            <th className={TH}>{t.columns.over}</th>
            <th className={TH}>{t.columns.mttr}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {report.by_severity.map(s => (
            <tr key={s.severity}>
              <td className="py-2 pr-3 text-xs text-ink">{s.severity}</td>
              <td className="py-2 pr-3 text-xs text-ink-muted tabular-nums">
                {s.deadline_days === null ? SLA_TEXT.noMttr : `${s.deadline_days} ${SLA_TEXT.unit.days}`}
              </td>
              <td className="py-2 pr-3 text-xs text-ink tabular-nums">{s.open}</td>
              <td className="py-2 pr-3 text-xs"><OverdueBadge count={s.overdue} /></td>
              <td className="py-2 text-xs text-ink-muted tabular-nums">{mttrText(s.mttr_days)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function SlaByRepoTable({ report }: { report: SlaReport }) {
  const t = SLA_TEXT.byRepo
  return (
    <div className="overflow-x-auto">
      <h3 className="text-xs font-semibold text-ink-muted mb-2">{t.title}</h3>
      <table aria-label={t.tableLabel} className="w-full text-sm">
        <thead>
          <tr className="border-b border-line">
            <th className={TH}>{t.columns.repo}</th>
            <th className={TH}>{t.columns.open}</th>
            <th className={TH}>{t.columns.over}</th>
            <th className={TH}>{t.columns.mttr}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {report.by_repo.map(r => (
            <tr key={r.repo_full_name}>
              <td className="py-2 pr-3 text-xs text-ink truncate max-w-[220px]">{r.repo_full_name}</td>
              <td className="py-2 pr-3 text-xs text-ink tabular-nums">{r.open}</td>
              <td className="py-2 pr-3 text-xs"><OverdueBadge count={r.overdue} /></td>
              <td className="py-2 text-xs text-ink-muted tabular-nums">{mttrText(r.mttr_days)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
