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

  it('animate のときだけ、1 文を文字ごとに分け、順番に出す（折り返しても切れない）', () => {
    const { rerender } = render(<ForecastBand forecast={forecast([0])} animate />)
    // 読み上げ用に、全文をラベルに持つ。1 文字ずつの要素は、読み上げから外す
    const text = screen.getByLabelText(FORECAST_TEXT.none)
    expect(text).toHaveClass('forecast-typing')
    expect(text.style.getPropertyValue('--chars')).toBe(String(FORECAST_TEXT.none.length))
    const chars = text.querySelectorAll('.forecast-char')
    expect(chars).toHaveLength(FORECAST_TEXT.none.length)
    expect([...chars].map((c) => c.textContent).join('')).toBe(FORECAST_TEXT.none)
    expect((chars[3] as HTMLElement).style.getPropertyValue('--i')).toBe('3')
    for (const c of chars) expect(c).toHaveAttribute('aria-hidden', 'true')
    rerender(<ForecastBand forecast={forecast([0])} animate={false} />)
    expect(screen.getByText(FORECAST_TEXT.none)).not.toHaveClass('forecast-typing')
  })

  it('見出しの記号 > は読み上げない', () => {
    render(<ForecastBand forecast={forecast([0])} animate={false} />)
    expect(screen.getByRole('heading', { name: FORECAST_TEXT.heading })).toBeInTheDocument()
  })
})
