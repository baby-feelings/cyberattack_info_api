import { describe, it, expect } from 'vitest'
import tokensCss from './tokens.css?raw'
import { parseCssTokens } from './contrast'
import { ChartPalette } from './chartColors'

// 画面のソース全体（テストと theme を除く）を文字列として読み、直書きの色が残っていないことを検査する
const sources = import.meta.glob(['../**/*.{ts,tsx}', '!../**/*.test.{ts,tsx}', '!../theme/**'], {
  query: '?raw', import: 'default', eager: true,
}) as Record<string, string>

describe('ChartPalette', () => {
  const tokens = parseCssTokens(tokensCss)

  it('色は var(--color-…) で返す', () => {
    expect(ChartPalette.color('alert')).toBe('var(--color-sev-alert)')
    expect(ChartPalette.color('accent')).toBe('var(--color-accent)')
  })

  it('重要度の名前から色を引ける（CRITICAL=重大、HIGH=高、MEDIUM=警告、LOW=情報）', () => {
    expect(ChartPalette.severity('CRITICAL')).toBe('var(--color-sev-alert)')
    expect(ChartPalette.severity('HIGH')).toBe('var(--color-sev-high)')
    expect(ChartPalette.severity('MEDIUM')).toBe('var(--color-sev-notice)')
    expect(ChartPalette.severity('LOW')).toBe('var(--color-sev-info)')
    expect(ChartPalette.severity('N/A')).toBe('var(--color-ink-muted)')
  })

  it('系列の色は、足りなくなったら先頭に戻る', () => {
    const n = ChartPalette.SERIES.length
    expect(ChartPalette.series(0)).toBe(ChartPalette.series(n))
    expect(new Set(ChartPalette.SERIES).size).toBe(n)
  })

  it('返す色は、すべて tokens.css に定義されている', () => {
    const used = [...ChartPalette.SERIES, ChartPalette.grid, ChartPalette.tick, ChartPalette.muted]
    for (const value of used) {
      const name = /^var\((--[\w-]+)\)$/.exec(value)?.[1]
      expect(name, value).toBeDefined()
      expect(tokens).toHaveProperty(name as string)
    }
  })

  it('ソースに #rrggbb の直書きが残っていない（色はトークンから使う）', () => {
    const offenders = Object.entries(sources)
      .filter(([, src]) => /#[0-9a-fA-F]{6}\b/.test(src))
      .map(([path]) => path)
    expect(offenders).toEqual([])
  })
})
