import type { VulnerabilityOut } from '../../api/client'
import { PromptHeading } from '../shared/PromptHeading'
import { THREATS_TEXT } from './overviewConfig'

// 新しい脅威（CISA KEV の直近）。件名と日付だけを出す（自分への影響の判定は、ここでは出さない）。
// null は「取得できなかった」で、0 件とは区別する
export function ThreatList({ threats }: { threats: VulnerabilityOut[] | null }) {
  return (
    <section aria-label={THREATS_TEXT.heading} className="flex flex-col gap-2">
      <PromptHeading className="text-sm">{THREATS_TEXT.heading}</PromptHeading>
      {threats === null && <p className="text-xs text-ink-muted">{THREATS_TEXT.unavailable}</p>}
      {threats !== null && threats.length === 0 && <p className="text-xs text-ink-muted">{THREATS_TEXT.none}</p>}
      {threats !== null && threats.length > 0 && (
        <ul className="flex flex-col divide-y divide-line border-y border-line">
          {threats.map((t) => (
            <li key={t.cve_id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2 text-sm">
              <span className="font-mono text-xs text-ink-muted">{t.date_added}</span>
              <span className="font-mono text-xs text-sev-critical">{t.cve_id}</span>
              <span className="min-w-0 flex-1 text-ink">{t.vulnerability_name}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
