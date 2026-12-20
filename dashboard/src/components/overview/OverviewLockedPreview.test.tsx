import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { OverviewLockedPreview } from './OverviewLockedPreview'
import { FORECAST_TEXT, LADDER_BANDS, OVERVIEW_GROUP_LABEL, OVERVIEW_METRICS, OVERVIEW_TEXT } from './overviewConfig'

describe('OverviewLockedPreview', () => {
  it('shows every metric label as a sample, grouped, without any numbers', () => {
    render(<OverviewLockedPreview />)
    expect(screen.getByText(OVERVIEW_TEXT.lockedNote)).toBeInTheDocument()
    for (const metric of OVERVIEW_METRICS) {
      expect(screen.getByText(metric.label)).toBeInTheDocument()
    }
    // グループの見出しも出る
    for (const label of Object.values(OVERVIEW_GROUP_LABEL)) {
      expect(screen.getByRole('heading', { name: label })).toBeInTheDocument()
    }
  })

  it('also shows the forecast heading and the severity bands as an empty frame', () => {
    render(<OverviewLockedPreview />)
    expect(screen.getByRole('heading', { name: FORECAST_TEXT.heading })).toBeInTheDocument()
    for (const band of LADDER_BANDS) expect(screen.getByText(band.label)).toBeInTheDocument()
    // 数値は出さない（ログイン前は不明）
    expect(screen.queryByText(/\d+ 件/)).toBeNull()
  })

  it('is not interactive (no buttons, since the numbers are unknown before login)', () => {
    render(<OverviewLockedPreview />)
    expect(screen.queryAllByRole('button')).toHaveLength(0)
    // 値の代わりの記号は、読み上げから外す（指標の数＋重要度の帯の数＋予報の 1 つ）
    const dashes = screen.getAllByText('—')
    expect(dashes).toHaveLength(OVERVIEW_METRICS.length + LADDER_BANDS.length + 1)
    for (const dash of dashes) expect(dash).toHaveAttribute('aria-hidden', 'true')
  })
})
