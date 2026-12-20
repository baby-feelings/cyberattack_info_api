import {
  FORECAST_TEXT, LADDER_BANDS, LADDER_TONE_CLASS, OVERVIEW_GROUP_LABEL, OVERVIEW_METRICS, OVERVIEW_TEXT,
  type OverviewGroup,
} from './overviewConfig'
import { PromptHeading } from '../shared/PromptHeading'

// ログイン前の概要に出す、見本。ログインすると、どんな件数が並ぶかを、先に示す（初画面が空にならないように）。
// 数値は出さない（ログインしていないため不明）。押せないので、ボタンではなく、ただの枠にする
export function OverviewLockedPreview() {
  const groups = [...new Set(OVERVIEW_METRICS.map((m) => m.group))] as OverviewGroup[]
  return (
    <div data-testid="overview-locked-preview" className="flex flex-col gap-3">
      <p className="text-xs text-ink-muted">{OVERVIEW_TEXT.lockedNote}</p>
      {/* 予報と重要度の帯の枠（数値は出さない） */}
      <section aria-label={FORECAST_TEXT.heading} className="flex flex-col gap-2 border-b border-line pb-5">
        <PromptHeading className="text-sm text-ink-muted">{FORECAST_TEXT.heading}</PromptHeading>
        <span aria-hidden="true" className="block text-3xl md:text-4xl font-bold text-ink-muted">—</span>
      </section>
      <ul className="grid grid-cols-2 md:grid-cols-4 border border-dashed border-line">
        {LADDER_BANDS.map((band) => (
          <li key={band.key} className={`flex flex-col gap-1 p-3 border-l-2 ${LADDER_TONE_CLASS[band.tone].border}`}>
            <span className="text-xs text-ink-muted">{band.label}</span>
            <span aria-hidden="true" className="text-2xl font-bold font-mono text-ink-muted">—</span>
          </li>
        ))}
      </ul>
      <div className="grid gap-6 md:grid-cols-3">
        {groups.map((group) => (
          <section key={group} aria-label={`${OVERVIEW_GROUP_LABEL[group]}（ログイン後に表示）`} className="flex flex-col gap-3">
            <PromptHeading className="text-sm">{OVERVIEW_GROUP_LABEL[group]}</PromptHeading>
            {OVERVIEW_METRICS.filter((m) => m.group === group).map((m) => (
              <div key={m.id} className="rounded-ui border border-dashed border-line bg-surface/40 p-4">
                <span className="block text-xs text-ink-muted">{m.label}</span>
                <span aria-hidden="true" className="block text-2xl font-bold tabular-nums mt-1 text-ink-muted">—</span>
              </div>
            ))}
          </section>
        ))}
      </div>
    </div>
  )
}
