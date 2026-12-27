import { useState } from 'react'
import { ExternalLink } from 'lucide-react'
import { SCREEN_FETCH_SOURCE } from '../freshness/freshnessConfig'
import { SeverityBadge } from '../shared/Badge'
import { AlertKindIcon } from './AlertKindIcon'
import { AlertKind } from './model/AlertKind'
import type { AlertList } from './model/AlertList'
import {
  ALERT_SEVERITY_CLASS, ALERT_SEVERITY_RANK, POSTURE_TEXT, SECRET_ROTATION_GUIDE_URL,
} from './postureConfig'
import { PostureSection } from './PostureSection'
import type { Source } from './usePostureData'
import { HEAD_ROW } from '../shared/tableStyles'

// GitHub のセキュリティアラート（シークレット・Dependabot・コードスキャン）の一覧。
// kinds を指定すると、その種別のアラートだけを扱う（省略で全種別）
export function AlertsSection({ source, onRetry, kinds }: {
  source: Source<AlertList>
  onRetry: () => void
  kinds?: readonly string[]
}) {
  return (
    <PostureSection
      title={POSTURE_TEXT.alerts.title}
      crawlerType={SCREEN_FETCH_SOURCE.postureAlerts}
      source={source}
      onRetry={onRetry}
    >
      {(list) => <AlertsView list={kinds ? list.onlyKinds(kinds) : list} />}
    </PostureSection>
  )
}

const selectCls = 'rounded-ui bg-line border border-line px-2 py-1.5 text-sm text-ink'

function AlertsView({ list }: { list: AlertList }) {
  const [kind, setKind] = useState('')
  const [severity, setSeverity] = useState('')
  const rows = list.filter({ kind, severity }).sorted()
  const kinds = Object.keys(list.countsByKind())
  // シークレットの漏えいが 1 件でも出ているときは、失効の手順書へ辿れるようにする
  const hasSecret = kinds.includes('secret')
  const failures = list.failures()
  const skipped = list.notApplicableByRepo()

  return (
    <div className="flex flex-col gap-3">
      {list.count() === 0 ? (
        <p className="text-sm text-ink-muted">{POSTURE_TEXT.alerts.empty}</p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <select aria-label={POSTURE_TEXT.alerts.kind} value={kind} onChange={(e) => setKind(e.target.value)} className={selectCls}>
              <option value="">{POSTURE_TEXT.alerts.kind}: {POSTURE_TEXT.all}</option>
              {kinds.map((k) => <option key={k} value={k}>{AlertKind.of(k).label()}</option>)}
            </select>
            <select aria-label={POSTURE_TEXT.alerts.severity} value={severity} onChange={(e) => setSeverity(e.target.value)} className={selectCls}>
              <option value="">{POSTURE_TEXT.alerts.severity}: {POSTURE_TEXT.all}</option>
              {Object.keys(ALERT_SEVERITY_RANK).map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>

          <div className="relative overflow-x-auto">
            <table aria-label={POSTURE_TEXT.alerts.title} className="min-w-full text-sm">
              <thead>
                <tr className={HEAD_ROW}>
                  <th scope="col" className="px-3 py-2 font-medium">{POSTURE_TEXT.alerts.columns.severity}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{POSTURE_TEXT.alerts.columns.kind}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{POSTURE_TEXT.alerts.columns.repo}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{POSTURE_TEXT.alerts.columns.title}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{POSTURE_TEXT.alerts.columns.tool}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((alert) => {
                  const url = alert.safeUrl()
                  return (
                    <tr key={`${alert.kind.kind}-${alert.repo}-${alert.number}`} className="border-t border-line align-top">
                      <td className="px-3 py-2"><SeverityBadge severity={alert.severity} classMap={ALERT_SEVERITY_CLASS} /></td>
                      <td className="px-3 py-2">
                        <span className="inline-flex items-center gap-1.5 text-ink">
                          <AlertKindIcon name={alert.kind.icon()} />
                          <span className="whitespace-nowrap">{alert.kind.label()}</span>
                        </span>
                      </td>
                      <td className="px-3 py-2 text-ink whitespace-nowrap">{alert.repo}</td>
                      <td className="px-3 py-2 text-ink">
                        {url ? (
                          // 外部のページを新しいタブで開く。opener を渡さない
                          <a href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sev-info hover:underline">
                            {alert.title}
                            <ExternalLink size={12} aria-hidden="true" />
                            <span className="sr-only">{POSTURE_TEXT.alerts.opensInNewTab}</span>
                          </a>
                        ) : (
                          <span>{alert.title}</span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-ink-muted">{alert.tool() ?? '—'}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </>
      )}

      {hasSecret && (
        <p className="text-xs text-ink-muted">
          {/* 手順書は公開リポジトリの文書。新しいタブで開き、opener を渡さない */}
          <a href={SECRET_ROTATION_GUIDE_URL} target="_blank" rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-sev-info hover:underline">
            {POSTURE_TEXT.alerts.secretGuide}
            <ExternalLink size={12} aria-hidden="true" />
            <span className="sr-only">{POSTURE_TEXT.alerts.opensInNewTab}</span>
          </a>
        </p>
      )}

      {failures.length > 0 && (
        <div role="region" aria-label={POSTURE_TEXT.alerts.unavailableTitle} className="rounded-ui border border-line bg-line/40 p-3 text-xs text-ink-muted">
          <p className="font-medium text-ink mb-1">{POSTURE_TEXT.alerts.unavailableTitle}</p>
          <ul className="flex flex-col gap-0.5">
            {failures.map((u) => (
              <li key={`${u.kind}-${u.repo_full_name}`}>
                {u.repo_full_name} — {AlertKind.of(u.kind).label()}: {u.reason ?? POSTURE_TEXT.alerts.unknownReason}
              </li>
            ))}
          </ul>
        </div>
      )}

      {skipped.length > 0 && (
        <details aria-label={POSTURE_TEXT.alerts.notApplicableTitle} className="rounded-ui border border-line p-3 text-xs text-ink-muted">
          <summary className="cursor-pointer">
            {POSTURE_TEXT.alerts.notApplicableTitle}: {POSTURE_TEXT.alerts.notApplicableCount(skipped.length)}
          </summary>
          <p className="mt-2">{POSTURE_TEXT.alerts.notApplicableHint}</p>
          <ul className="mt-1 flex flex-col gap-0.5">
            {skipped.map(({ repo, kinds: skippedKinds }) => (
              <li key={repo}>{repo}（{skippedKinds.map((k) => AlertKind.of(k).label()).join('・')}）</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}
