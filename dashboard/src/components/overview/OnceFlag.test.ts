import { beforeEach, describe, expect, it } from 'vitest'
import { OnceFlag } from './OnceFlag'

describe('OnceFlag', () => {
  beforeEach(() => sessionStorage.clear())

  it('最初の 1 回だけ true を返し、2 回目からは false', () => {
    const flag = new OnceFlag('k')
    expect(flag.consume()).toBe(true)
    expect(flag.consume()).toBe(false)
  })

  it('キーが違えば、別々に数える', () => {
    expect(new OnceFlag('a').consume()).toBe(true)
    expect(new OnceFlag('b').consume()).toBe(true)
  })

  it('同じキーなら、別のインスタンスでも 1 回だけ', () => {
    expect(new OnceFlag('k').consume()).toBe(true)
    expect(new OnceFlag('k').consume()).toBe(false)
  })

  it('保存先が使えないときは、動きを出さない（false）', () => {
    const original = Storage.prototype.getItem
    Storage.prototype.getItem = () => { throw new Error('denied') }
    try {
      expect(new OnceFlag('k').consume()).toBe(false)
    } finally {
      Storage.prototype.getItem = original
    }
  })
})
