import { describe, expect, it } from 'vitest'
import { countBySeverity } from './countBySeverity'

describe('countBySeverity', () => {
  const stats = [{ severity: 'CRITICAL', count: 2 }, { severity: 'HIGH', count: 5 }]

  it('指定した重要度の件数を返す', () => {
    expect(countBySeverity(stats, 'HIGH')).toBe(5)
  })

  it('該当なし・取得前は 0 を返す', () => {
    expect(countBySeverity(stats, 'LOW')).toBe(0)
    expect(countBySeverity(undefined, 'HIGH')).toBe(0)
  })
})
