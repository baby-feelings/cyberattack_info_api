import {
  OVERVIEW_GROUP_LABEL, OVERVIEW_METRICS, OVERVIEW_TEXT, type OverviewGroup,
} from './overviewConfig'

// ログイン前の概要に出す、見本。ログインすると、どんな件数が並ぶかを、先に示す（初画面が空にならないように）。
// 数値は出さない（ログインしていないため不明）。押せないので、ボタンではなく、ただの枠にする
export function OverviewLockedPreview() {
  const groups = [...new Set(OVERVIEW_METRICS.map((m) => m.group))] as OverviewGroup[]
  return (
    <div data-testid="overview-locked-preview" className="flex flex-col gap-3">
      <p className="text-xs text-slate-400">{OVERVIEW_TEXT.lockedNote}</p>
      <div className="grid gap-6 md:grid-cols-3">
        {groups.map((group) => (
          <section key={group} aria-label={`${OVERVIEW_GROUP_LABEL[group]}（ログイン後に表示）`} className="flex flex-col gap-3">
            <h3 className="text-sm font-semibold text-slate-300">{OVERVIEW_GROUP_LABEL[group]}</h3>
            {OVERVIEW_METRICS.filter((m) => m.group === group).map((m) => (
              <div key={m.id} className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-4">
                <span className="block text-xs text-slate-400">{m.label}</span>
                <span aria-hidden="true" className="block text-2xl font-bold tabular-nums mt-1 text-slate-700">—</span>
              </div>
            ))}
          </section>
        ))}
      </div>
    </div>
  )
}
