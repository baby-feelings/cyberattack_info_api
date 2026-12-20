import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ForecastBand } from './ForecastBand'
import { Forecast } from './Forecast'
import { FORECAST_TEXT } from './overviewConfig'

const forecast = (values: (number | null)[]) =>
  new Forecast(values.map((value, i) => ({ id: `p${i}`, label: `p${i}`, value })))

describe('ForecastBand', () => {
  it('0 件のとき、予報の 1 文と数え方を出す（緑の強調）', () => {
    render(<ForecastBand forecast={forecast([0, 0])} animate={false} />)
    expect(screen.getByText(FORECAST_TEXT.none)).toHaveClass('text-accent')
    expect(screen.getByText(FORECAST_TEXT.basis)).toBeInTheDocument()
  })

  it('1 件以上のとき、合計と重大の色', () => {
    render(<ForecastBand forecast={forecast([2, 1])} animate={false} />)
    expect(screen.getByText(FORECAST_TEXT.some(3))).toHaveClass('text-sev-alert')
  })

  it('不明があるとき、0 件と言い切らない', () => {
    render(<ForecastBand forecast={forecast([0, null])} animate={false} />)
    expect(screen.getByText(FORECAST_TEXT.unknown)).toHaveClass('text-ink-muted')
    expect(screen.queryByText(FORECAST_TEXT.none)).toBeNull()
  })

  it('animate のときだけ、打たれる動きのクラスと文字数を付ける', () => {
    const { rerender } = render(<ForecastBand forecast={forecast([0])} animate />)
    const text = screen.getByText(FORECAST_TEXT.none)
    expect(text).toHaveClass('forecast-typing')
    expect(text.style.getPropertyValue('--chars')).toBe(String(FORECAST_TEXT.none.length))
    rerender(<ForecastBand forecast={forecast([0])} animate={false} />)
    expect(screen.getByText(FORECAST_TEXT.none)).not.toHaveClass('forecast-typing')
  })

  it('見出しの記号 > は読み上げない', () => {
    render(<ForecastBand forecast={forecast([0])} animate={false} />)
    expect(screen.getByRole('heading', { name: FORECAST_TEXT.heading })).toBeInTheDocument()
  })
})
