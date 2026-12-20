import { describe, it, expect } from 'vitest'
import tokensCss from './tokens.css?raw'
import fontsCss from './fonts.css?raw'
import { ContrastRatio, parseCssTokens } from './contrast'
import { CONTRAST_PAIRS } from './contrastPairs'

describe('ContrastRatio', () => {
  it('黒と白は 21、同じ色は 1', () => {
    expect(ContrastRatio.between('#000000', '#ffffff')).toBeCloseTo(21, 5)
    expect(ContrastRatio.between('#336699', '#336699')).toBeCloseTo(1, 5)
  })

  it('前景と背景を入れ替えても同じ値', () => {
    expect(ContrastRatio.between('#3DDC97', '#0A0F14')).toBeCloseTo(
      ContrastRatio.between('#0A0F14', '#3DDC97'), 8)
  })
})

describe('色のトークン（tokens.css）', () => {
  const tokens = parseCssTokens(tokensCss)

  it('--color-* を読み取れる', () => {
    expect(tokens['--color-canvas']).toBe('#0A0F14')
  })

  it.each(CONTRAST_PAIRS)('$foreground と $background のコントラストが $min:1 以上', (pair) => {
    const fg = tokens[`--color-${pair.foreground}`]
    const bg = tokens[`--color-${pair.background}`]
    expect(fg, `${pair.foreground} が定義されていること`).toBeDefined()
    expect(bg, `${pair.background} が定義されていること`).toBeDefined()
    expect(ContrastRatio.between(fg, bg)).toBeGreaterThanOrEqual(pair.min)
  })

  it('組の中の色名は、すべてトークンに定義されている', () => {
    for (const pair of CONTRAST_PAIRS) {
      expect(tokens).toHaveProperty(`--color-${pair.foreground}`)
      expect(tokens).toHaveProperty(`--color-${pair.background}`)
    }
  })
})

describe('書体のトークン（fonts.css）', () => {
  it('日本語の書体の後ろに、フォールバックを持つ', () => {
    const tokens = parseCssTokens(fontsCss)
    expect(tokens['--font-sans']).toMatch(/BIZ UDPGothic.*sans-serif/)
    expect(tokens['--font-mono']).toMatch(/BIZ UDGothic.*monospace/)
  })
})
