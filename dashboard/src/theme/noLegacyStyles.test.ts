import { describe, expect, it } from 'vitest'

// 画面のソース全体（テストと theme を除く）を文字列として読み、旧い見た目の指定が戻っていないことを検査する
const sources = import.meta.glob(['../**/*.{ts,tsx}', '!../**/*.test.{ts,tsx}', '!../theme/**'], {
  query: '?raw', import: 'default', eager: true,
}) as Record<string, string>

// 旧い見た目の指定。設計書の「角丸をやめる・字間の広い大文字の見出しをやめる・色はトークンから」に対応する
const LEGACY_PATTERNS: Record<string, RegExp> = {
  '大きな角丸（rounded-2xl・rounded-3xl）': /\brounded-(2xl|3xl)\b/,
  '字間の広い大文字の見出し（uppercase・tracking-wide(r|st)）': /\b(uppercase|tracking-(wider|widest))\b/,
  // Tailwind の色名の直指定（slate-900 など）。色は theme/tokens.css のトークンを使う
  'Tailwind の色名の直指定': /\b(bg|text|border|ring|from|to|via|fill|stroke)-(slate|gray|zinc|neutral|red|amber|yellow|green|emerald|blue|sky|indigo|violet|purple|pink|orange|teal|cyan)-\d{2,3}\b/,
}

// 該当するファイルを返す（空なら、旧い指定は残っていない）
function filesMatching(pattern: RegExp): string[] {
  return Object.entries(sources).filter(([, text]) => pattern.test(text)).map(([path]) => path)
}

describe('旧い見た目の指定', () => {
  it('検査の対象のソースが読めている（空振りで通らない）', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50)
  })

  for (const [name, pattern] of Object.entries(LEGACY_PATTERNS)) {
    it(`${name}が残っていない`, () => {
      expect(filesMatching(pattern)).toEqual([])
    })
  }
})
