import type { SlaReport } from '../../api/client'
import { SLA_TEXT, mttrText } from './slaConfig'
import { Tile } from './SlaParts'

// 対応状況（SLA）の、概要（タイル・対応の速さと質・方針の注記）
export function SlaSummaryTiles({ report }: { report: SlaReport }) {
  const { summary } = report
  const count = (n: number) => `${n} ${SLA_TEXT.unit.count}`
  return (
    <div className="grid grid-cols-2 md:grid-cols-5 gap-3" aria-label={SLA_TEXT.summaryLabel}>
      <Tile label={SLA_TEXT.tile.overdue} value={count(summary.overdue)} tone={summary.overdue > 0 ? 'danger' : 'neutral'} />
      <Tile
        label={SLA_TEXT.tile.triageOverdue} value={count(summary.triage_overdue)}
        tone={summary.triage_overdue > 0 ? 'danger' : 'neutral'} hint={SLA_TEXT.tile.triageOverdueHint}
      />
      <Tile label={SLA_TEXT.tile.open} value={count(summary.open_with_deadline)} />
      <Tile label={SLA_TEXT.tile.resolved(report.mttr_window_days)} value={count(summary.resolved)} />
      <Tile label={SLA_TEXT.tile.mttr} value={mttrText(summary.mttr_days)} hint={SLA_TEXT.tile.mttrHint} />
    </div>
  )
}

// 対応の速さと質（中央値・未解決の最長・検証合格率）と、未解決の滞留の分布。
// 平均（MTTR）と並べて見ることで、外れ値に引かれていないか・滞留が増えていないかが分かる
export function SlaMetricsSection({ report }: { report: SlaReport }) {
  const { summary, aging, verification } = report
  const M = SLA_TEXT.metrics
  const days = (n: number | null) => (n === null ? M.noValue : `${n} ${SLA_TEXT.unit.days}`)
  const rate = verification.pass_rate === null ? M.noValue : `${verification.pass_rate}%`
  return (
    <section aria-label={M.label} className="space-y-3">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Tile label={M.median} value={days(summary.median_days)} hint={M.medianHint} />
        <Tile label={M.oldest} value={days(aging.oldest_days)} hint={M.oldestHint} />
        <Tile
          label={M.verification}
          value={rate}
          hint={`${M.verificationHint}。${M.verificationDetail(verification.passed, verification.failed)}`}
        />
      </div>
      <div>
        <p className="text-[11px] text-slate-500 mb-1.5">{M.agingLabel}</p>
        <ul className="flex flex-wrap gap-2">
          {aging.buckets.map(b => (
            <li
              key={b.label}
              className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300"
            >
              {b.label}
              <span className="ml-2 font-semibold tabular-nums">{b.count} {SLA_TEXT.unit.count}</span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  )
}

export function SlaPolicyNote({ report }: { report: SlaReport }) {
  const { policy } = report
  const days = SLA_TEXT.unit.days
  return (
    <p className="text-xs text-slate-500" aria-label={SLA_TEXT.policy.label}>
      {SLA_TEXT.policy.prefix} CRITICAL {policy.critical_days}{days} / HIGH {policy.high_days}{days} /
      MEDIUM {policy.medium_days}{days} / {SLA_TEXT.policy.kev} {policy.kev_days}{days}
      {policy.excluded_osv_ids.length > 0 && (
        <span>{SLA_TEXT.policy.excluded(policy.excluded_osv_ids.length)}</span>
      )}
    </p>
  )
}
