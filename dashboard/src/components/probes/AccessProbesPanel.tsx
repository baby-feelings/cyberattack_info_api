import { ReloadButton } from '../shared/ReloadButton'
import type { AccessProbeDay } from '../../api/accessProbes'
import { PROBES_TEXT } from './probesConfig'
import { topEntries } from './topEntries'
import { useAccessProbes } from './useAccessProbes'
import { PromptHeading } from '../shared/PromptHeading'
import { HEAD_ROW } from '../shared/tableStyles'

function TopList({ title, entries }: { title: string; entries: [string, number][] }) {
  return (
    <section aria-label={title} className="flex-1 min-w-[16rem]">
      <h3 className="text-xs font-medium text-ink-muted mb-1">{title}</h3>
      <ul className="text-sm text-ink flex flex-col gap-0.5">
        {entries.map(([key, count]) => (
          <li key={key} className="flex justify-between gap-3">
            {/* 外から来た文字列は、テキストとしてだけ出す（HTML として解釈しない） */}
            <span className="break-all">{key}</span>
            <span className="tabular-nums text-ink-muted">{count}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <div className="rounded-ui border border-line px-3 py-2">
      <div className="text-xs text-ink-muted">{label}</div>
      <div className={`text-xl tabular-nums ${tone ?? 'text-ink'}`}>{value}</div>
    </div>
  )
}

// 攻撃試行（探りアクセス）の日別集計。管理者だけが見られる
export function AccessProbesPanel({ authToken, onUnauthorized }: { authToken: string; onUnauthorized: () => void }) {
  const { state, reload } = useAccessProbes(authToken, onUnauthorized)
  const busy = state.status === 'loading'

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <PromptHeading as="h2" className="text-sm">{PROBES_TEXT.title}</PromptHeading>
        <ReloadButton onReload={reload} busy={busy} label={PROBES_TEXT.reload} />
      </div>
      <p className="text-xs text-ink-muted">{PROBES_TEXT.description}</p>
      {state.status === 'forbidden' && <p role="alert" className="text-sm text-sev-notice">{PROBES_TEXT.adminOnly}</p>}
      {state.status === 'error' && <p role="alert" className="text-sm text-sev-alert">{PROBES_TEXT.loadError}</p>}
      {state.status === 'ready' && state.days.length === 0 && <p className="text-sm text-ink-muted">{PROBES_TEXT.empty}</p>}
      {state.status === 'ready' && state.days.length > 0 && <ProbesBody days={state.days} />}
    </div>
  )
}

function ProbesBody({ days }: { days: AccessProbeDay[] }) {
  const sum = (pick: (d: AccessProbeDay) => number) => days.reduce((n, d) => n + pick(d), 0)
  const okHits = sum((d) => d.ok_hits)
  const reviewHits = sum((d) => d.review_hits ?? 0)
  return (
    <>
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
        <Stat label={PROBES_TEXT.summary.probes} value={sum((d) => d.probes)} />
        <Stat label={PROBES_TEXT.summary.total} value={sum((d) => d.total)} />
        <Stat label={PROBES_TEXT.summary.okHits} value={okHits} tone={okHits > 0 ? 'text-sev-alert' : undefined} />
        <Stat label={PROBES_TEXT.summary.reviewHits} value={reviewHits} tone={reviewHits > 0 ? 'text-sev-notice' : undefined} />
      </div>
      {okHits > 0 && <p role="alert" className="text-sm text-sev-alert">{PROBES_TEXT.okHitWarning}</p>}
      {reviewHits > 0 && <p role="alert" className="text-sm text-sev-notice">{PROBES_TEXT.reviewWarning}</p>}
      <div className="flex flex-wrap gap-6">
        <TopList title={PROBES_TEXT.topPaths} entries={topEntries(days, (d) => d.paths)} />
        <TopList title={PROBES_TEXT.topIps} entries={topEntries(days, (d) => d.ips)} />
      </div>
      <div className="relative overflow-x-auto">
        <table aria-label={PROBES_TEXT.title} className="min-w-full text-sm">
          <thead>
            <tr className={HEAD_ROW}>
              <th scope="col" className="px-3 py-2 font-medium">{PROBES_TEXT.columns.day}</th>
              <th scope="col" className="px-3 py-2 font-medium">{PROBES_TEXT.columns.total}</th>
              <th scope="col" className="px-3 py-2 font-medium">{PROBES_TEXT.columns.probes}</th>
              <th scope="col" className="px-3 py-2 font-medium">{PROBES_TEXT.columns.okHits}</th>
              <th scope="col" className="px-3 py-2 font-medium">{PROBES_TEXT.columns.reviewHits}</th>
            </tr>
          </thead>
          <tbody>
            {days.map((d) => (
              <tr key={d.day} className="border-t border-line">
                <td className="px-3 py-2 text-ink whitespace-nowrap">{d.day}</td>
                <td className="px-3 py-2 tabular-nums text-ink">{d.total}</td>
                <td className="px-3 py-2 tabular-nums text-ink">{d.probes}</td>
                <td className={`px-3 py-2 tabular-nums ${d.ok_hits > 0 ? 'text-sev-alert' : 'text-ink-muted'}`}>{d.ok_hits}</td>
                <td className={`px-3 py-2 tabular-nums ${d.review_hits ? 'text-sev-notice' : 'text-ink-muted'}`}>{d.review_hits ?? 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
