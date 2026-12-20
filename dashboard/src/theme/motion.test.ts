import { describe, expect, it } from 'vitest'
import motionCss from './motion.css?raw'

describe('motion.css', () => {
  it('動きは 1 つだけ（@keyframes は forecast-type のみ）', () => {
    expect([...motionCss.matchAll(/@keyframes\s+([\w-]+)/g)].map((m) => m[1])).toEqual(['forecast-type'])
  })

  it('動きを減らす設定のとき、アニメーションを止める', () => {
    expect(motionCss).toMatch(/prefers-reduced-motion:\s*reduce[\s\S]*animation:\s*none/)
  })

  it('文字ごとに順番に出す（幅の切り抜きは使わない。折り返した文が切れるため）', () => {
    expect(motionCss).toMatch(/\.forecast-char/)
    expect(motionCss).not.toMatch(/clip-path/)
  })

  it('1 度だけ再生する', () => {
    expect(motionCss).toMatch(/forecast-type[^;]*\b1\b/)
  })
})
