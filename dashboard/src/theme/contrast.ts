/** WCAG 2.x のコントラスト比を求める（色の組が読みやすいかを、テストで検査するための部品）。 */
export class ContrastRatio {
  /** 2 色（`#rrggbb`）のコントラスト比。前景と背景は入れ替えても同じ値。 */
  static between(foreground: string, background: string): number {
    const a = ContrastRatio.luminance(foreground)
    const b = ContrastRatio.luminance(background)
    const [lighter, darker] = a >= b ? [a, b] : [b, a]
    return (lighter + 0.05) / (darker + 0.05)
  }

  /** 相対輝度（sRGB → 線形 → 重み付き和）。 */
  private static luminance(hex: string): number {
    const match = /^#([0-9a-f]{6})$/i.exec(hex.trim())
    if (!match) throw new Error(`色は #rrggbb で書いてください: ${hex}`)
    const [r, g, b] = [0, 2, 4].map((i) => {
      const channel = parseInt(match[1].slice(i, i + 2), 16) / 255
      return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
    })
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
  }
}

/** CSS のカスタムプロパティ（`--name: value;`）を、名前→値の辞書にする。 */
export function parseCssTokens(css: string): Record<string, string> {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '')
  const tokens: Record<string, string> = {}
  for (const m of withoutComments.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) {
    tokens[m[1]] = m[2].trim()
  }
  return tokens
}
