import { LADDER_TEXT, LADDER_TONE_CLASS } from './overviewConfig'
import type { LadderBandView } from './ThreatSnapshot'

// 重要度の帯（情報・警告・重大・悪用確認済み）。カードを並べず、罫線で区切った 1 本の帯にする
export function SeverityLadder({ bands }: { bands: LadderBandView[] }) {
  return (
    <section aria-label={LADDER_TEXT.heading} className="flex flex-col gap-2">
      <ul className="grid grid-cols-2 md:grid-cols-4 border border-line">
        {bands.map((band, i) => {
          const cls = LADDER_TONE_CLASS[band.tone]
          return (
            <li
              key={band.key}
              className={`flex flex-col gap-1 p-3 border-l-2 ${cls.border}${i >= 2 ? ' border-t border-t-line md:border-t-0' : ''}`}
            >
              <span className="text-xs text-ink-muted">{band.label}</span>
              <span className={`text-2xl font-bold tabular-nums font-mono ${cls.value}`}>
                {band.count === null ? LADDER_TEXT.unknown : `${band.count} ${LADDER_TEXT.unit}`}
              </span>
            </li>
          )
        })}
      </ul>
      <p className="text-xs text-ink-muted">{LADDER_TEXT.note}</p>
    </section>
  )
}
