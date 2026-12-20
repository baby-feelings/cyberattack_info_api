import { describe, expect, it } from 'vitest'
import { Forecast } from './Forecast'
import { FORECAST_TEXT } from './overviewConfig'

const part = (id: string, value: number | null) => ({ id, label: id, value })

describe('Forecast', () => {
  it('すべて 0 件なら「対応が必要なものはありません」（ok）', () => {
    const f = new Forecast([part('a', 0), part('b', 0)])
    expect(f.tone).toBe('ok')
    expect(f.total).toBe(0)
    expect(f.headline()).toBe(FORECAST_TEXT.none)
  })

  it('1 件以上あれば、合計を出す（attention）', () => {
    const f = new Forecast([part('a', 2), part('b', 1)])
    expect(f.tone).toBe('attention')
    expect(f.total).toBe(3)
    expect(f.headline()).toBe(FORECAST_TEXT.some(3))
  })

  it('取得できない値があるとき、0 件と言い切らない（unknown）', () => {
    const f = new Forecast([part('a', 0), part('b', null)])
    expect(f.hasUnknown).toBe(true)
    expect(f.tone).toBe('unknown')
    expect(f.headline()).toBe(FORECAST_TEXT.unknown)
  })

  it('一部が不明でも、分かっている分が 1 件以上なら attention。注記で不明を伝える', () => {
    const f = new Forecast([part('a', 1), part('b', null)])
    expect(f.tone).toBe('attention')
    expect(f.total).toBe(1)
    expect(f.note()).toBe(FORECAST_TEXT.partial)
  })

  it('内訳（0 件でない分）の注記を返す', () => {
    const f = new Forecast([{ id: 'a', label: '依存', value: 2 }, { id: 'b', label: '期限', value: 0 }])
    expect(f.note()).toBe(FORECAST_TEXT.basis)
  })
})
