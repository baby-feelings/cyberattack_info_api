import { ReloadButton } from '../shared/ReloadButton'
import { useOverviewData } from './useOverviewData'
import {
  FORECAST_ONCE_KEY, METRIC_STATE_CLASS, OVERVIEW_GROUP_LABEL, OVERVIEW_METRICS, OVERVIEW_TEXT, type NavTarget, type OverviewGroup,
} from './overviewConfig'
import { PromptHeading } from '../shared/PromptHeading'
import { useState } from 'react'
import { useThreatSnapshot } from './useThreatSnapshot'
import { ForecastBand } from './ForecastBand'
import { SeverityLadder } from './SeverityLadder'
import { ThreatList } from './ThreatList'
import { OnceFlag } from './OnceFlag'

// 概要: グループごとに、対応が必要な件数のカードを並べる。カードを押すと、該当のタブ・小タブへ移る
export function OverviewPanel({ authToken, onNavigate }: {
  authToken: string
  onNavigate: (target: NavTarget) => void
}) {
  // 予報と指標カードで同じ API を二重に取らないよう、共通の出所は予報側で取得して渡す
  const { snapshot, loading: snapshotLoading, reload: reloadSnapshot } = useThreatSnapshot(authToken)
  const { metrics, loading: metricsLoading, reload: reloadMetrics } = useOverviewData(authToken, snapshot.sharedMetrics())
  // 予報の動き（打たれるように出る）は、ブラウザのセッションで最初の 1 度だけ
  const [animate] = useState(() => new OnceFlag(FORECAST_ONCE_KEY).consume())
  const loading = metricsLoading || snapshotLoading
  const reload = () => { reloadMetrics(); reloadSnapshot() }
  const groups = [...new Set(OVERVIEW_METRICS.map((m) => m.group))] as OverviewGroup[]

  // 再読み込みのボタンは、読み込み中も出す（無効にして回す）。件数のカードだけを、骨組みに差し替える
  const reloadButton = (
    <div className="flex justify-end">
      <ReloadButton onReload={reload} busy={loading} label={OVERVIEW_TEXT.reload} />
    </div>
  )
  if (loading) {
    return (
      <div className="flex flex-col gap-3">
        {reloadButton}
        <div role="status" aria-label={OVERVIEW_TEXT.loading} className="h-40 rounded-ui bg-line/60 animate-pulse" />
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-6">
      {reloadButton}
      <ForecastBand forecast={snapshot.forecast()} animate={animate} />
      <SeverityLadder bands={snapshot.ladder()} />
      <div className="grid gap-6 md:grid-cols-3">
        {groups.map((group) => (
          <section key={group} aria-label={OVERVIEW_GROUP_LABEL[group]} className="flex flex-col gap-3">
            <PromptHeading className="text-sm">{OVERVIEW_GROUP_LABEL[group]}</PromptHeading>
            {metrics.filter((m) => OVERVIEW_METRICS.find((d) => d.id === m.id)?.group === group).map((m) => {
              const cls = METRIC_STATE_CLASS[m.state]
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => onNavigate(m.target)}
                  className={`text-left rounded-ui border ${cls.border} bg-surface p-4 hover:bg-line/70 transition-colors`}
                >
                  <span className="block text-xs text-ink-muted">{m.label}</span>
                  <span className={`block text-2xl font-bold tabular-nums mt-1 ${cls.value}`}>{m.display()}</span>
                </button>
              )
            })}
          </section>
        ))}
      </div>
      <ThreatList threats={snapshot.threats()} />
    </div>
  )
}
