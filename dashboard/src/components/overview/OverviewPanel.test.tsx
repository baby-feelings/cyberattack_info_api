import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { OverviewPanel } from './OverviewPanel'
import { OverviewMetric } from './OverviewMetric'
import { OVERVIEW_METRICS } from './overviewConfig'
import * as data from './useOverviewData'
import * as snapshotHook from './useThreatSnapshot'
import { ThreatSnapshot, type SnapshotInput } from './ThreatSnapshot'
import { FORECAST_TEXT, THREATS_TEXT } from './overviewConfig'

vi.mock('./useOverviewData')
vi.mock('./useThreatSnapshot')

const EMPTY: SnapshotInput = { depscan: null, codescan: null, overdue: null, recent: null }
function setSnapshot(input = EMPTY, loading = false, reload = vi.fn()) {
  vi.mocked(snapshotHook.useThreatSnapshot).mockReturnValue({ snapshot: new ThreatSnapshot(input), loading, reload })
  return reload
}
beforeEach(() => { sessionStorage.clear(); setSnapshot() })

function setMetrics(values: Record<string, number | null>, loading = false, reload = vi.fn()) {
  vi.mocked(data.useOverviewData).mockReturnValue({
    loading,
    reload,
    metrics: OVERVIEW_METRICS.map((d) => new OverviewMetric({ ...d, value: d.id in values ? values[d.id] : 0 })),
  })
}

describe('OverviewPanel', () => {
  it('shows counts and 不明 for a metric that could not be fetched', () => {
    setMetrics({ 'dep-open': 3, 'dep-overdue': null, 'code-audit': 81 })
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByRole('button', { name: /未解決の脆弱性/ })).toHaveTextContent('3 件')
    expect(screen.getByRole('button', { name: /対応期限を超過/ })).toHaveTextContent('不明')
    expect(screen.getByRole('button', { name: /リポジトリ設定の達成率/ })).toHaveTextContent('81%')
  })

  it('navigates to the tab and sub-tab of the pressed card', () => {
    setMetrics({})
    const onNavigate = vi.fn()
    render(<OverviewPanel authToken="t" onNavigate={onNavigate} />)
    fireEvent.click(screen.getByRole('button', { name: /対応期限を超過/ }))
    expect(onNavigate).toHaveBeenCalledWith({ tab: 'dependencies', subTab: 'sla' })
  })

  it('shows a loading state', () => {
    setMetrics({}, true)
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByRole('status', { name: '集計中' })).toBeInTheDocument()
  })

  it('reloads both the metrics and the snapshot when the reload button is pressed', () => {
    const reload = vi.fn()
    setMetrics({}, false, reload)
    const reloadSnapshot = setSnapshot(EMPTY, false, vi.fn())
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: '概要を再読み込み' }))
    expect(reload).toHaveBeenCalledTimes(1)
    expect(reloadSnapshot).toHaveBeenCalledTimes(1)
  })

  it('shows the forecast, the severity ladder and the new threats', () => {
    setMetrics({})
    setSnapshot({
      depscan: { total: 0, repos: [], severities: [], exploited_count: 0 },
      codescan: { total: 0, excepted_total: 0, repos: [], severities: [] },
      overdue: 0,
      recent: [{
        cve_id: 'CVE-2026-0001', vendor_project: 'V', product: 'P', vulnerability_name: 'Some RCE',
        description: 'd', required_action: null, date_added: '2026-12-19', epss_score: null,
        epss_percentile: null, epss_updated_at: null,
      }],
    })
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    // 最初の表示は文字ごとに分かれて出る（全文は、読み上げ用のラベルで探す）
    expect(screen.getByLabelText(FORECAST_TEXT.none)).toBeInTheDocument()
    expect(screen.getByRole('region', { name: '重要度の内訳' })).toBeInTheDocument()
    expect(screen.getByRole('region', { name: THREATS_TEXT.heading })).toHaveTextContent('Some RCE')
  })

  it('types the forecast only the first time in a session', () => {
    setMetrics({})
    const { unmount } = render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByLabelText(FORECAST_TEXT.unknown)).toHaveClass('forecast-typing')
    unmount()
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByText(FORECAST_TEXT.unknown)).not.toHaveClass('forecast-typing')
  })

  it('shows the loading state while only the snapshot is loading', () => {
    setMetrics({})
    setSnapshot(EMPTY, true)
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByRole('status', { name: '集計中' })).toBeInTheDocument()
  })

  it('keeps the reload button, disabled, while loading', () => {
    setMetrics({}, true)
    render(<OverviewPanel authToken="t" onNavigate={vi.fn()} />)
    expect(screen.getByRole('button', { name: '概要を再読み込み' })).toBeDisabled()
  })
})
